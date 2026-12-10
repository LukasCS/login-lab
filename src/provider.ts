// The OpenID provider of the lab: the server that knows the users and signs the tokens.
// Authorization code flow with PKCE (RFC 6749, RFC 7636, OpenID Connect Core 1.0), refresh tokens with
// rotation (RFC 9700, section 4.14). Four of its checks can be switched off, to show what each is for.

import { cookie, escapeHtml, form, type Handler, json, page, redirect, type Req, type Res, setCookie } from './http.ts';
import { pkceChallenge, random, sign, type SigningKey } from './jwt.ts';

export interface ProviderDefences {
  exactRedirect: boolean; // the redirect address must be exactly a registered one
  requirePkce: boolean; // a client without a secret must send a PKCE challenge
  singleUseCodes: boolean; // a code works once; a second use also revokes what the first use got
  rotateRefresh: boolean; // every refresh gives a new refresh token; an old one coming back revokes the family
}

export interface ClientRegistration {
  id: string;
  name: string;
  redirectUris: string[];
  secret?: string; // absent: a public client (a browser or phone app that cannot keep a secret)
}

export interface User {
  sub: string;
  username: string;
  password: string;
  name: string;
  email: string;
}

export interface ProviderOptions {
  issuer: string;
  key: SigningKey;
  clients: ClientRegistration[];
  users: User[];
  defences: ProviderDefences;
  now?: () => number; // seconds
}

interface Grant {
  family: string; // everything issued from one login and consent
  clientId: string;
  sub: string;
  scope: string;
  nonce?: string;
  authTime: number;
}
interface Code extends Grant {
  redirectUri: string;
  challenge?: string;
  expires: number;
  used: boolean;
}

export const CODE_SECONDS = 60;
export const ACCESS_SECONDS = 300;
export const ID_TOKEN_SECONDS = 300;

export class Provider {
  readonly issuer: string;
  defences: ProviderDefences;
  private readonly key: SigningKey;
  private readonly clients: Map<string, ClientRegistration>;
  private readonly users: User[];
  private readonly now: () => number;
  private readonly sessions = new Map<string, { sub: string; authTime: number }>();
  private readonly tickets = new Map<string, { query: string; session: string }>();
  private readonly codes = new Map<string, Code>();
  private readonly access = new Map<string, Grant & { expires: number }>();
  private readonly refresh = new Map<string, Grant & { spent: boolean }>();
  private readonly revoked = new Set<string>(); // families

  constructor(options: ProviderOptions) {
    this.issuer = options.issuer.replace(/\/$/, '');
    this.key = options.key;
    this.clients = new Map(options.clients.map((client) => [client.id, client]));
    this.users = options.users;
    this.defences = options.defences;
    this.now = options.now ?? (() => Math.floor(Date.now() / 1000));
  }

  readonly handle: Handler = async (request) => {
    const url = new URL(request.url);
    const path = url.pathname.slice(new URL(this.issuer).pathname.replace(/\/$/, '').length);
    if (request.method === 'GET' && path === '/.well-known/openid-configuration') return json(200, this.metadata(), { 'cache-control': 'max-age=300' });
    if (request.method === 'GET' && path === '/jwks') return json(200, { keys: [this.key.publicJwk] }, { 'cache-control': 'max-age=300' });
    if (request.method === 'GET' && path === '/authorize') return this.authorize(request, url.searchParams);
    if (request.method === 'POST' && path === '/login') return this.login(request);
    if (request.method === 'POST' && path === '/consent') return this.consent(request);
    if (request.method === 'POST' && path === '/token') return this.token(request);
    if (path === '/userinfo') return this.userinfo(request);
    return page(404, 'Not found', '<h1>Not found</h1><p>The provider has no page at this address.</p>');
  };

  metadata() {
    return {
      issuer: this.issuer,
      authorization_endpoint: `${this.issuer}/authorize`,
      token_endpoint: `${this.issuer}/token`,
      userinfo_endpoint: `${this.issuer}/userinfo`,
      jwks_uri: `${this.issuer}/jwks`,
      response_types_supported: ['code'],
      grant_types_supported: ['authorization_code', 'refresh_token'],
      subject_types_supported: ['public'],
      id_token_signing_alg_values_supported: ['RS256'],
      scopes_supported: ['openid', 'profile', 'email', 'offline_access'],
      token_endpoint_auth_methods_supported: ['none', 'client_secret_post', 'client_secret_basic'],
      code_challenge_methods_supported: ['S256'],
      authorization_response_iss_parameter_supported: true,
    };
  }

  private redirectAllowed(client: ClientRegistration, uri: string): boolean {
    if (this.defences.exactRedirect) return client.redirectUris.includes(uri);
    // The mistake this switch shows: comparing only the beginning of the address.
    return client.redirectUris.some((registered) => uri.startsWith(new URL(registered).origin));
  }

  private authorize(request: Req, query: URLSearchParams): Res {
    const client = this.clients.get(query.get('client_id') ?? '');
    const redirectUri = query.get('redirect_uri') ?? '';
    // Until client and address are known to be good, nobody is sent anywhere: the answer is a page.
    if (!client) return page(400, 'Unknown application', '<h1>Unknown application</h1><p>No application is registered under this <code>client_id</code>.</p>');
    if (!this.redirectAllowed(client, redirectUri)) {
      return page(400, 'Address not registered', `<h1>Address not registered</h1><p><code>${escapeHtml(redirectUri)}</code> is not a registered address of ${escapeHtml(client.name)}. Nobody was sent there.</p>`);
    }
    const back = (error: string, description: string) => redirect(withQuery(redirectUri, { error, error_description: description, state: query.get('state'), iss: this.issuer }));
    if (query.get('response_type') !== 'code') return back('unsupported_response_type', 'Only response_type=code is supported.');
    if (!(query.get('scope') ?? '').split(' ').includes('openid')) return back('invalid_scope', 'The scope must contain openid.');
    const challenge = query.get('code_challenge');
    if (challenge && query.get('code_challenge_method') !== 'S256') return back('invalid_request', 'code_challenge_method must be S256.');
    if (!challenge && this.defences.requirePkce && !client.secret) return back('invalid_request', 'This application must use PKCE: code_challenge is missing.');

    const sessionId = cookie(request, 'op_session') ?? '';
    const session = this.sessions.get(sessionId);
    if (!session) return this.loginPage(`/authorize?${query}`);

    const ticket = random(16);
    this.tickets.set(ticket, { query: query.toString(), session: sessionId });
    const user = this.users.find((candidate) => candidate.sub === session.sub)!;
    const wants = (query.get('scope') ?? '').split(' ').filter((scope) => scope !== 'openid');
    return page(
      200,
      `Sign in to ${client.name}`,
      `<h1>${escapeHtml(client.name)} wants to know who you are</h1>
       <p>You are signed in as <strong>${escapeHtml(user.name)}</strong>. It will learn that${wants.length ? `, and: ${escapeHtml(wants.join(', '))}` : ''}.</p>
       <p class="small">You will be sent to <code>${escapeHtml(new URL(redirectUri).host)}</code>.</p>
       <form method="post" action="${this.issuer}/consent"><input type="hidden" name="ticket" value="${ticket}">
       <button name="decision" value="allow">Allow</button><button class="quiet" name="decision" value="deny">Deny</button></form>`,
    );
  }

  private loginPage(returnTo: string, problem = ''): Res {
    return page(
      problem ? 401 : 200,
      'Sign in',
      `<h1>Sign in</h1>${problem ? `<p role="alert"><strong>${escapeHtml(problem)}</strong></p>` : ''}
       <form method="post" action="${this.issuer}/login"><input type="hidden" name="return" value="${escapeHtml(returnTo)}">
       <label>Name <input name="username" autocomplete="username" required></label>
       <label>Password <input name="password" type="password" autocomplete="current-password" required></label>
       <button>Sign in</button></form>
       <p class="small">The lab has two people: <code>ana</code> / <code>ana-pass</code> and <code>mallory</code> / <code>mallory-pass</code>.</p>`,
    );
  }

  private login(request: Req): Res {
    const fields = form(request);
    const returnTo = fields.get('return') ?? '';
    // Only back to the own authorize page: a login form must not become a way to send people anywhere.
    if (!returnTo.startsWith('/authorize?')) return page(400, 'Bad request', '<h1>Bad request</h1><p>This sign-in did not start at the provider.</p>');
    const user = this.users.find((candidate) => candidate.username === fields.get('username') && candidate.password === fields.get('password'));
    if (!user) return this.loginPage(returnTo, 'Name or password is wrong.');
    const session = random(24);
    this.sessions.set(session, { sub: user.sub, authTime: this.now() });
    return redirect(`${this.issuer}${returnTo}`, { 'set-cookie': setCookie('op_session', session, this.issuer.startsWith('https:')) });
  }

  private consent(request: Req): Res {
    const fields = form(request);
    const ticket = this.tickets.get(fields.get('ticket') ?? '');
    const sessionId = cookie(request, 'op_session') ?? '';
    const session = this.sessions.get(sessionId);
    // The ticket belongs to one session: a form sent from another site, or by somebody else, does nothing.
    if (!ticket || !session || ticket.session !== sessionId) return page(400, 'Bad request', '<h1>Bad request</h1><p>This consent form is not yours or was used already.</p>');
    this.tickets.delete(fields.get('ticket')!);
    const query = new URLSearchParams(ticket.query);
    const redirectUri = query.get('redirect_uri')!;
    if (fields.get('decision') !== 'allow') {
      return redirect(withQuery(redirectUri, { error: 'access_denied', error_description: 'The person said no.', state: query.get('state'), iss: this.issuer }));
    }
    const code = random(24);
    this.codes.set(code, {
      family: random(12),
      clientId: query.get('client_id')!,
      sub: session.sub,
      scope: query.get('scope')!,
      nonce: query.get('nonce') ?? undefined,
      authTime: session.authTime,
      redirectUri,
      challenge: query.get('code_challenge') ?? undefined,
      expires: this.now() + CODE_SECONDS,
      used: false,
    });
    return redirect(withQuery(redirectUri, { code, state: query.get('state'), iss: this.issuer }));
  }

  private async token(request: Req): Promise<Res> {
    const fields = form(request);
    const refuse = (error: string, description: string, status = 400) => json(status, { error, error_description: description });
    let clientId = fields.get('client_id') ?? '';
    let secret = fields.get('client_secret') ?? undefined;
    const basic = /^Basic (.+)$/.exec(request.headers.authorization ?? '');
    if (basic) [clientId, secret] = atob(basic[1]).split(':').map(decodeURIComponent);
    const client = this.clients.get(clientId);
    if (!client || (client.secret && client.secret !== secret)) return refuse('invalid_client', 'Unknown application or wrong secret.', 401);

    if (fields.get('grant_type') === 'authorization_code') {
      const code = this.codes.get(fields.get('code') ?? '');
      if (!code || code.clientId !== client.id) return refuse('invalid_grant', 'This code is unknown.');
      if (code.used && this.defences.singleUseCodes) {
        this.revoked.add(code.family); // somebody has a copy of the code: what the first use got is withdrawn
        return refuse('invalid_grant', 'This code was used before. Everything issued from it is revoked.');
      }
      if (code.expires <= this.now()) return refuse('invalid_grant', 'This code has expired.');
      if (code.redirectUri !== fields.get('redirect_uri')) return refuse('invalid_grant', 'redirect_uri differs from the one the code was issued for.');
      if (code.challenge) {
        const verifier = fields.get('code_verifier');
        if (!verifier || (await pkceChallenge(verifier)) !== code.challenge) return refuse('invalid_grant', 'PKCE: code_verifier is missing or does not fit the challenge.');
      }
      code.used = true;
      return json(200, await this.issue(code));
    }

    if (fields.get('grant_type') === 'refresh_token') {
      const token = fields.get('refresh_token') ?? '';
      const grant = this.refresh.get(token);
      if (!grant || grant.clientId !== client.id || this.revoked.has(grant.family)) return refuse('invalid_grant', 'This refresh token is unknown or revoked.');
      if (grant.spent) {
        this.revoked.add(grant.family); // an old refresh token came back: two parties hold this login
        return refuse('invalid_grant', 'This refresh token was used before. The whole login is revoked.');
      }
      if (this.defences.rotateRefresh) grant.spent = true;
      return json(200, await this.issue(grant, this.defences.rotateRefresh ? undefined : token));
    }
    return refuse('unsupported_grant_type', 'Use authorization_code or refresh_token.');
  }

  private async issue(grant: Grant, keepRefresh?: string) {
    const now = this.now();
    const { family, clientId, sub, scope, nonce, authTime } = grant;
    const accessToken = random(24);
    this.access.set(accessToken, { family, clientId, sub, scope, authTime, expires: now + ACCESS_SECONDS });
    const idToken = await sign({ iss: this.issuer, sub, aud: clientId, exp: now + ID_TOKEN_SECONDS, iat: now, auth_time: authTime, ...(nonce ? { nonce } : {}) }, this.key);
    let refreshToken = keepRefresh;
    if (!refreshToken && scope.split(' ').includes('offline_access')) {
      refreshToken = random(24);
      this.refresh.set(refreshToken, { family, clientId, sub, scope, authTime, spent: false });
    }
    return { token_type: 'Bearer', access_token: accessToken, expires_in: ACCESS_SECONDS, id_token: idToken, scope, ...(refreshToken ? { refresh_token: refreshToken } : {}) };
  }

  private userinfo(request: Req): Res {
    const token = /^Bearer (.+)$/.exec(request.headers.authorization ?? '')?.[1] ?? '';
    const grant = this.access.get(token);
    if (!grant || grant.expires <= this.now() || this.revoked.has(grant.family)) {
      return json(401, { error: 'invalid_token' }, { 'www-authenticate': 'Bearer error="invalid_token"' });
    }
    const user = this.users.find((candidate) => candidate.sub === grant.sub)!;
    const scopes = grant.scope.split(' ');
    return json(200, { sub: user.sub, ...(scopes.includes('profile') ? { name: user.name } : {}), ...(scopes.includes('email') ? { email: user.email } : {}) });
  }
}

export function withQuery(address: string, values: Record<string, string | null | undefined>): string {
  const url = new URL(address);
  for (const [key, value] of Object.entries(values)) if (value != null) url.searchParams.set(key, value);
  return url.toString();
}
