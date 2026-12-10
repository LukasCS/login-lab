// The application that lets the provider sign people in (the "relying party"), as a small web site:
//   /            who is signed in
//   /login       starts a sign-in: sends the browser to the provider
//   /callback    the provider sends the browser back here with a code
//   /api/session signs in with an ID token directly (what a backend does for its phone app)
//   /refresh     gets new tokens with the refresh token
//   /logout
// Five of its checks can be switched off, to show what each is for.

import { cookie, escapeHtml, form, type Handler, json, page, redirect, type Req, type Res, setCookie } from './http.ts';
import { decode, pkceChallenge, random, verifySignature } from './jwt.ts';
import { withQuery } from './provider.ts';

export interface ClientDefences {
  checkState: boolean; // the answer must carry the state this browser session sent
  usePkce: boolean; // send a PKCE challenge, redeem the code with the verifier
  checkNonce: boolean; // the ID token must carry the nonce this browser session sent
  pinAlgorithm: boolean; // accept only RS256, whatever the token's own header says
  checkAudience: boolean; // the ID token must be issued for this application
}

export interface AppOptions {
  origin: string; // where the app lives, e.g. https://app.lab.test
  name: string;
  clientId: string;
  clientSecret?: string;
  issuer: string;
  scope?: string;
  defences: ClientDefences;
  fetch: Handler; // how the app reaches the provider
  now?: () => number;
}

interface Pending {
  state: string;
  nonce: string;
  verifier: string;
}
interface Session {
  pending?: Pending;
  user?: { sub: string; name?: string; email?: string };
  tokens?: { access: string; refresh?: string; id: string };
}

export class LoginRefused extends Error {}

export class App {
  defences: ClientDefences;
  readonly origin: string;
  readonly redirectUri: string;
  readonly sessions = new Map<string, Session>();
  private readonly options: AppOptions;
  private readonly now: () => number;
  private provider?: { authorization_endpoint: string; token_endpoint: string; userinfo_endpoint: string; jwks_uri: string; issuer: string };

  constructor(options: AppOptions) {
    this.options = options;
    this.defences = options.defences;
    this.origin = options.origin;
    this.redirectUri = `${options.origin}/callback`;
    this.now = options.now ?? (() => Math.floor(Date.now() / 1000));
  }

  readonly handle: Handler = async (request) => {
    const url = new URL(request.url);
    const [id, session, fresh] = this.session(request);
    const answer = await this.route(request, url, session);
    if (fresh && !answer.headers['set-cookie']) answer.headers['set-cookie'] = setCookie('app_session', id, this.origin.startsWith('https:'));
    return answer;
  };

  private session(request: Req): [string, Session, boolean] {
    const id = cookie(request, 'app_session');
    const known = id ? this.sessions.get(id) : undefined;
    if (id && known) return [id, known, false];
    const created = random(24);
    const session: Session = {};
    this.sessions.set(created, session);
    return [created, session, true];
  }

  private async route(request: Req, url: URL, session: Session): Promise<Res> {
    try {
      if (request.method === 'GET' && url.pathname === '/') return this.home(session);
      if (request.method === 'GET' && url.pathname === '/login') return redirect(await this.begin(session));
      if (request.method === 'GET' && url.pathname === '/callback') {
        await this.finish(session, url.searchParams);
        return redirect(`${this.origin}/`);
      }
      if (request.method === 'POST' && url.pathname === '/api/session') {
        session.user = await this.acceptIdToken(form(request).get('id_token') ?? '', 'direct');
        return json(200, { signedInAs: session.user });
      }
      if (request.method === 'POST' && url.pathname === '/refresh') {
        await this.refresh(session);
        return redirect(`${this.origin}/`);
      }
      if (request.method === 'POST' && url.pathname === '/logout') {
        delete session.user;
        delete session.tokens;
        return redirect(`${this.origin}/`);
      }
      return page(404, 'Not found', '<h1>Not found</h1>');
    } catch (error) {
      if (!(error instanceof LoginRefused)) throw error;
      delete session.pending;
      if (url.pathname === '/api/session') return json(401, { error: error.message });
      return page(400, 'Sign-in refused', `<h1>Sign-in refused</h1><p>${escapeHtml(error.message)}</p><p><a href="${this.origin}/">Back</a></p>`);
    }
  }

  private home(session: Session): Res {
    const { name } = this.options;
    if (!session.user) {
      return page(200, name, `<h1>${escapeHtml(name)}</h1><p>Nobody is signed in.</p><p><a href="${this.origin}/login">Sign in with the lab's provider</a></p>`);
    }
    const claims = session.tokens ? decode(session.tokens.id).claims : {};
    return page(
      200,
      name,
      `<h1>${escapeHtml(name)}</h1><p>Signed in as <strong id="who">${escapeHtml(session.user.name ?? session.user.sub)}</strong>${session.user.email ? ` (${escapeHtml(session.user.email)})` : ''}.</p>
       <p class="small">The ID token said: <code>${escapeHtml(JSON.stringify(claims))}</code></p>
       <form method="post" action="${this.origin}/refresh">${session.tokens?.refresh ? '<button class="quiet">Get new tokens</button>' : ''}</form>
       <form method="post" action="${this.origin}/logout"><button>Sign out</button></form>`,
    );
  }

  private async discover() {
    if (!this.provider) {
      const answer = await this.options.fetch({ method: 'GET', url: `${this.options.issuer}/.well-known/openid-configuration`, headers: {} });
      this.provider = JSON.parse(answer.body);
      if (this.provider!.issuer !== this.options.issuer) throw new LoginRefused('The provider describes itself under another address than the one configured.');
    }
    return this.provider!;
  }

  /** Starts a sign-in for this browser session and answers the provider address to send the browser to. */
  async begin(session: Session): Promise<string> {
    const provider = await this.discover();
    session.pending = { state: random(16), nonce: random(16), verifier: random(32) };
    return withQuery(provider.authorization_endpoint, {
      response_type: 'code',
      client_id: this.options.clientId,
      redirect_uri: this.redirectUri,
      scope: this.options.scope ?? 'openid profile email',
      state: session.pending.state,
      nonce: session.pending.nonce,
      ...(this.defences.usePkce ? { code_challenge: await pkceChallenge(session.pending.verifier), code_challenge_method: 'S256' } : {}),
    });
  }

  /** The browser came back from the provider. Either the session is signed in afterwards, or LoginRefused. */
  async finish(session: Session, answer: URLSearchParams): Promise<void> {
    const provider = await this.discover();
    const pending = session.pending;
    delete session.pending; // an answer is taken once
    if (this.defences.checkState && (!pending || answer.get('state') !== pending.state)) {
      throw new LoginRefused('state: this answer does not belong to a sign-in that this browser started here.');
    }
    if (answer.get('error')) throw new LoginRefused(`The provider said: ${answer.get('error')} (${answer.get('error_description') ?? 'no reason given'}).`);
    if (answer.get('iss') && answer.get('iss') !== provider.issuer) throw new LoginRefused('iss: this answer comes from another provider.');

    const body = new URLSearchParams({ grant_type: 'authorization_code', code: answer.get('code') ?? '', redirect_uri: this.redirectUri, client_id: this.options.clientId });
    if (this.options.clientSecret) body.set('client_secret', this.options.clientSecret);
    if (this.defences.usePkce && pending) body.set('code_verifier', pending.verifier);
    const tokens = await this.tokenRequest(body);
    const user = await this.acceptIdToken(tokens.id_token, { nonce: pending?.nonce });
    const info = await this.options.fetch({ method: 'GET', url: provider.userinfo_endpoint, headers: { authorization: `Bearer ${tokens.access_token}` } });
    const details = info.status === 200 ? JSON.parse(info.body) : {};
    // The user info answer must be about the same person as the ID token (OpenID Connect Core, 5.3.2).
    if (details.sub !== undefined && details.sub !== user.sub) throw new LoginRefused('The user info is about another person than the ID token.');
    session.user = { ...user, ...details };
    session.tokens = { access: tokens.access_token, refresh: tokens.refresh_token, id: tokens.id_token };
  }

  async refresh(session: Session): Promise<void> {
    if (!session.tokens?.refresh) throw new LoginRefused('There is no refresh token in this session.');
    const body = new URLSearchParams({ grant_type: 'refresh_token', refresh_token: session.tokens.refresh, client_id: this.options.clientId });
    if (this.options.clientSecret) body.set('client_secret', this.options.clientSecret);
    try {
      const tokens = await this.tokenRequest(body);
      session.tokens = { access: tokens.access_token, refresh: tokens.refresh_token ?? session.tokens.refresh, id: tokens.id_token };
    } catch (error) {
      delete session.user; // the provider withdrew the login: sign in again
      delete session.tokens;
      throw error;
    }
  }

  private async tokenRequest(body: URLSearchParams): Promise<{ access_token: string; id_token: string; refresh_token?: string }> {
    const provider = await this.discover();
    const answer = await this.options.fetch({ method: 'POST', url: provider.token_endpoint, headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: body.toString() });
    const tokens = JSON.parse(answer.body);
    if (answer.status !== 200) throw new LoginRefused(`The provider refused: ${tokens.error} (${tokens.error_description}).`);
    return tokens;
  }

  /**
   * Decides whether an ID token proves who somebody is. The heart of the client side.
   * `expected` is the nonce of the sign-in this browser session started, or 'direct' at /api/session,
   * where no browser sign-in exists to compare with.
   */
  async acceptIdToken(token: string, expected: { nonce: string | undefined } | 'direct'): Promise<{ sub: string }> {
    const provider = await this.discover();
    let parsed;
    try {
      parsed = decode(token);
    } catch {
      throw new LoginRefused('The ID token cannot be read.');
    }
    const { header, claims } = parsed;
    if (this.defences.pinAlgorithm && header.alg !== 'RS256') throw new LoginRefused(`alg: the token says "${header.alg}", only RS256 is accepted.`);
    if (header.alg === 'none') {
      // Reached only with pinAlgorithm off: a library that believes the token's own header and sees
      // "no signature needed". Several real libraries did exactly this.
    } else {
      const keys = JSON.parse((await this.options.fetch({ method: 'GET', url: provider.jwks_uri, headers: {} })).body).keys;
      if (!(await verifySignature(parsed, keys))) throw new LoginRefused('The signature of the ID token is not the provider\'s.');
    }
    if (claims.iss !== provider.issuer) throw new LoginRefused('iss: the ID token was issued by somebody else.');
    const audience = Array.isArray(claims.aud) ? claims.aud : [claims.aud];
    if (this.defences.checkAudience && !audience.includes(this.options.clientId)) throw new LoginRefused(`aud: the ID token was issued for "${audience.join(', ')}", not for this application.`);
    if (typeof claims.exp !== 'number' || claims.exp <= this.now()) throw new LoginRefused('exp: the ID token has expired.');
    if (this.defences.checkNonce && expected !== 'direct' && (expected.nonce === undefined || claims.nonce !== expected.nonce)) {
      throw new LoginRefused('nonce: the ID token does not belong to a sign-in that this browser started here.');
    }
    if (typeof claims.sub !== 'string') throw new LoginRefused('sub: the ID token names nobody.');
    return { sub: claims.sub };
  }
}
