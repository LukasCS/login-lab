// Seven attacks on a sign-in, each played out against the lab's own provider and app. Nothing here is a
// recording: an attack runs against whatever defences are switched on, and it works or it does not.

import { b64urlJson, decode, pkceChallenge, random } from './jwt.ts';
import type { Step } from './net.ts';
import { withQuery } from './provider.ts';
import { ANA, APP, type DefenceKey, type Defences, DEFENCES, ALL_OFF, ISSUER, makeWorld, MALLORY, QUIZ, reads, throughProvider, TRAP, type World } from './world.ts';

export interface Outcome {
  worked: boolean; // true: the attacker got what they wanted
  ending: string; // one sentence: what the attacker got, or what stopped them
  steps: Step[];
}

export interface Attack {
  id: string;
  name: string;
  story: string;
  fix: DefenceKey; // the defence made for exactly this
  run(defences: Defences): Promise<Outcome>;
}

const MALLORY_NAME = 'Mallory';
const done = (world: World, worked: boolean, ending: string): Outcome => ({ worked, ending, steps: world.network.steps });
const toCallback = (url: string) => url.startsWith(`${APP}/callback`);

/** Mallory talks to the provider's token endpoint herself. */
async function redeem(world: World, fields: Record<string, string>) {
  const answer = await world.network.send(MALLORY_NAME, { method: 'POST', url: `${ISSUER}/token`, headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams(fields).toString() });
  return { status: answer.status, body: JSON.parse(answer.body) as Record<string, string> };
}

/** Whose data does this access token open? */
async function whoIs(world: World, accessToken: string): Promise<string | undefined> {
  const answer = await world.network.send(MALLORY_NAME, { method: 'GET', url: `${ISSUER}/userinfo`, headers: { authorization: `Bearer ${accessToken}` } });
  return answer.status === 200 ? (JSON.parse(answer.body).name ?? JSON.parse(answer.body).sub) : undefined;
}

async function signedInAs(world: World, browser: World['ana']): Promise<string | undefined> {
  const home = await browser.open(`${APP}/`);
  return /id="who">([^<]*)</.exec(home.answer.body)?.[1];
}

export const ATTACKS: Attack[] = [
  {
    id: 'login-csrf',
    name: 'You are signed in as somebody else',
    story:
      'Mallory starts a sign-in with her own account and keeps the last link for herself. She gets Ana’s browser to open it (a picture in a mail is enough). If the app takes the answer, Ana is now signed in as Mallory without noticing: every note she writes lands in Mallory’s account.',
    fix: 'checkState',
    async run(defences) {
      const world = await makeWorld(defences);
      const mine = await throughProvider(world.mallory, MALLORY, `${APP}/login`, toCallback);
      world.network.note(MALLORY_NAME, 'keeps the link with her own code instead of opening it, and plants it in a page Ana will look at', { link: mine.url });
      const arrival = await world.ana.open(mine.url);
      const who = await signedInAs(world, world.ana);
      if (who === MALLORY.name) return done(world, true, 'Ana’s browser is signed in to Lab Notes as Mallory.');
      return done(world, false, `Lab Notes refused the planted answer: ${reads(arrival.answer).replace(/^Sign-in refused /, '').replace(/ Back$/, '')}`);
    },
  },
  {
    id: 'code-interception',
    name: 'The code is read on its way back',
    story:
      'Ana signs in. On the way back to the app, the code passes somewhere Mallory can read: another app on the phone registered for the same address, a proxy, a log. Lab Notes is a public app with no secret, so the code alone is enough to fetch the tokens. Mallory is faster than the app.',
    fix: 'usePkce',
    async run(defences) {
      const world = await makeWorld(defences);
      const back = await throughProvider(world.ana, ANA, `${APP}/login`, toCallback);
      const code = new URL(back.url).searchParams.get('code');
      if (!code) return done(world, false, `No code was ever issued: ${new URL(back.url).searchParams.get('error_description')}`);
      world.network.note(MALLORY_NAME, 'reads the code before Lab Notes receives it', { code });
      const tokens = await redeem(world, { grant_type: 'authorization_code', code, redirect_uri: `${APP}/callback`, client_id: 'lab-notes' });
      if (tokens.status !== 200) return done(world, false, `The provider did not give Mallory tokens: ${tokens.body.error_description}`);
      const who = await whoIs(world, tokens.body.access_token);
      return done(world, who === ANA.name, `Mallory holds tokens for ${who}.`);
    },
  },
  {
    id: 'redirect-trick',
    name: 'The code is sent to a look-alike address',
    story:
      `Mallory owns ${new URL(TRAP).host}, which begins like the app’s address. She sends Ana a real link to the real provider for the real app, with her own site as the place to return to. Ana sees the usual sign-in and the usual question. A provider that compares only the beginning of the address sends the code to Mallory.`,
    fix: 'exactRedirect',
    async run(defences) {
      const world = await makeWorld(defences);
      const verifier = random(32);
      const link = withQuery(`${ISSUER}/authorize`, { response_type: 'code', client_id: 'lab-notes', redirect_uri: `${TRAP}/callback`, scope: 'openid profile email', state: 'x', code_challenge: await pkceChallenge(verifier), code_challenge_method: 'S256' });
      world.network.note(MALLORY_NAME, 'mails Ana a link to the real provider, with her own site as the return address', { link });
      const end = await throughProvider(world.ana, ANA, link);
      const caught = world.trapped.map((url) => new URL(url).searchParams.get('code')).find(Boolean);
      if (!caught) return done(world, false, `The provider sent nobody to Mallory’s site: ${reads(end.answer)}`);
      // PKCE does not help here: Mallory wrote the request, so the challenge is hers.
      const tokens = await redeem(world, { grant_type: 'authorization_code', code: caught, redirect_uri: `${TRAP}/callback`, client_id: 'lab-notes', code_verifier: verifier });
      if (tokens.status !== 200) return done(world, false, `The provider did not give Mallory tokens: ${tokens.body.error_description}`);
      const who = await whoIs(world, tokens.body.access_token);
      return done(world, who === ANA.name, `Mallory’s site received the code and holds tokens for ${who}.`);
    },
  },
  {
    id: 'alg-none',
    name: 'A token that says "no signature needed"',
    story:
      'Lab Notes also accepts an ID token directly, the way a backend does for its phone app. Mallory writes a token herself: Ana’s identifier inside, and a header that claims the algorithm "none". A verifier that believes the header checks nothing.',
    fix: 'pinAlgorithm',
    async run(defences) {
      const world = await makeWorld(defences);
      const now = world.now.seconds;
      const forged = `${b64urlJson({ alg: 'none', typ: 'JWT' })}.${b64urlJson({ iss: ISSUER, sub: ANA.sub, aud: 'lab-notes', iat: now, exp: now + 300 })}.`;
      world.network.note(MALLORY_NAME, 'writes an ID token for Ana by hand, with no signature', { header: '{"alg":"none"}', sub: ANA.sub });
      const answer = await world.mallory.submit(`${APP}/api/session`, { id_token: forged });
      if (answer.answer.status !== 200) return done(world, false, `Lab Notes refused the token: ${JSON.parse(answer.answer.body).error}`);
      const who = await signedInAs(world, world.mallory);
      return done(world, true, `Mallory’s browser is signed in to Lab Notes as ${who ?? ANA.sub}.`);
    },
  },
  {
    id: 'audience-confusion',
    name: 'A real token, issued for another app',
    story:
      'Mallory runs a harmless quiz that also uses the lab’s provider. Ana signs in to the quiz. The quiz now holds a genuine ID token about Ana: signed by the provider, not expired, but issued for the quiz. Mallory hands it to Lab Notes.',
    fix: 'checkAudience',
    async run(defences) {
      const world = await makeWorld(defences);
      await throughProvider(world.ana, ANA, `${QUIZ}/login`);
      const token = [...world.quiz.sessions.values()].find((session) => session.tokens)?.tokens?.id;
      if (!token) return done(world, false, 'Ana could not sign in to the quiz, so there is no token to reuse.');
      world.network.note(MALLORY_NAME, 'takes the ID token her quiz received for Ana', { aud: String(decode(token).claims.aud), sub: String(decode(token).claims.sub) });
      const answer = await world.mallory.submit(`${APP}/api/session`, { id_token: token });
      if (answer.answer.status !== 200) return done(world, false, `Lab Notes refused the token: ${JSON.parse(answer.answer.body).error}`);
      return done(world, true, `Mallory’s browser is signed in to Lab Notes as ${(await signedInAs(world, world.mallory)) ?? ANA.sub}.`);
    },
  },
  {
    id: 'code-replay',
    name: 'An old code is used again',
    story:
      'Ana signed in a moment ago. The address she came back on, code included, is still in the browser history, in a proxy log, in a "Referer" header. Mallory finds it and sends the code to the provider a second time.',
    fix: 'singleUseCodes',
    async run(defences) {
      const world = await makeWorld(defences);
      await throughProvider(world.ana, ANA, `${APP}/login`);
      const used = world.ana.history.map((url) => new URL(url)).find((url) => toCallback(url.href) && url.searchParams.get('code'));
      if (!used) return done(world, false, 'Ana could not sign in, so there is no code to find.');
      world.network.note(MALLORY_NAME, 'finds the address Ana came back on in a log, with the code that was already used', { code: used.searchParams.get('code')! });
      const tokens = await redeem(world, { grant_type: 'authorization_code', code: used.searchParams.get('code')!, redirect_uri: `${APP}/callback`, client_id: 'lab-notes' });
      if (tokens.status !== 200) return done(world, false, `The provider did not give Mallory tokens: ${tokens.body.error_description}`);
      const who = await whoIs(world, tokens.body.access_token);
      return done(world, who === ANA.name, `Mallory holds tokens for ${who}.`);
    },
  },
  {
    id: 'refresh-theft',
    name: 'A stolen refresh token that never dies',
    story:
      'A refresh token lets an app stay signed in for weeks. Mallory copies Ana’s from the app’s storage and uses it. The question is what happens next: does anybody notice that two parties now hold the same login?',
    fix: 'rotateRefresh',
    async run(defences) {
      const world = await makeWorld(defences);
      await throughProvider(world.ana, ANA, `${APP}/login`);
      const stolen = [...world.app.sessions.values()].find((session) => session.tokens)?.tokens?.refresh;
      if (!stolen) return done(world, false, 'Ana could not sign in, so there is no refresh token to steal.');
      world.network.note(MALLORY_NAME, 'copies the refresh token from the storage of Ana’s app', { refresh_token: stolen });
      const mine = await redeem(world, { grant_type: 'refresh_token', refresh_token: stolen, client_id: 'lab-notes' });
      if (mine.status !== 200) return done(world, false, `The provider did not give Mallory tokens: ${mine.body.error_description}`);
      world.now.seconds += 240;
      world.network.note("Ana's browser", 'four minutes later Ana’s app refreshes its tokens, as it does every few minutes');
      const hers = await world.ana.submit(`${APP}/refresh`, {});
      const who = await whoIs(world, mine.body.access_token);
      if (who === ANA.name) return done(world, true, 'Both Ana and Mallory go on refreshing. Nobody notices, and Mallory stays in for as long as she likes.');
      return done(world, false, `The provider saw the old refresh token come back and revoked the whole login. Mallory’s tokens are dead; Ana has to sign in again (${hers.answer.status === 400 ? 'her app told her so' : 'her app still works'}).`);
    },
  },
];

/** The sign-in as it should go, for the first part of the playground. */
export async function honestLogin(defences: Defences): Promise<Outcome & { idToken?: string }> {
  const world = await makeWorld(defences);
  await throughProvider(world.ana, ANA, `${APP}/login`);
  const who = await signedInAs(world, world.ana);
  const idToken = [...world.app.sessions.values()].find((session) => session.tokens)?.tokens?.id;
  return { ...done(world, who === ANA.name, who ? `Ana is signed in to Lab Notes as ${who}.` : 'Ana could not sign in.'), idToken };
}

export interface Matrix {
  rows: { attack: Attack; cells: { defence: DefenceKey; stops: boolean }[]; withNothing: boolean; withEverything: boolean }[];
  loginWorksWith: Record<string, boolean>; // can Ana still sign in when only this defence is on?
}

/**
 * Every attack against every defence alone: which switch stops what. 7 x 9 runs, plus the controls.
 * A defence that alone locks everybody out (the provider requires PKCE, the app does not send it) stops
 * nothing in this table: an attack that fails because nobody can sign in is not a defence at work.
 */
export async function matrix(): Promise<Matrix> {
  const only = (key: DefenceKey): Defences => ({ ...ALL_OFF, [key]: true });
  const everything = Object.fromEntries(DEFENCES.map(({ key }) => [key, true])) as unknown as Defences;
  const loginWorksWith: Record<string, boolean> = {};
  for (const { key } of DEFENCES) loginWorksWith[key] = (await honestLogin(only(key))).worked;
  const rows = [];
  for (const attack of ATTACKS) {
    const cells = [];
    for (const { key } of DEFENCES) cells.push({ defence: key, stops: loginWorksWith[key] && !(await attack.run(only(key))).worked });
    rows.push({ attack, cells, withNothing: (await attack.run(ALL_OFF)).worked, withEverything: (await attack.run(everything)).worked });
  }
  return { rows, loginWorksWith };
}
