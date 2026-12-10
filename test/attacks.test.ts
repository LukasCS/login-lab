import assert from 'node:assert/strict';
import { test } from 'node:test';
import { ATTACKS, honestLogin, matrix } from '../src/attacks.ts';
import { decode } from '../src/jwt.ts';
import { ALL_OFF, ALL_ON, DEFENCES, type Defences } from '../src/world.ts';

test('with every defence on, Ana signs in and every attack fails', async () => {
  const login = await honestLogin(ALL_ON);
  assert.equal(login.ending, 'Ana is signed in to Lab Notes as Ana Rojas.');
  const claims = decode(login.idToken!).claims;
  assert.deepEqual([claims.iss, claims.sub, claims.aud], ['https://id.lab.test', 'user-ana', 'lab-notes']);
  for (const attack of ATTACKS) {
    const outcome = await attack.run(ALL_ON);
    assert.equal(outcome.worked, false, `${attack.id}: ${outcome.ending}`);
  }
});

test('with every defence off, Ana still signs in and every attack works', async () => {
  assert.equal((await honestLogin(ALL_OFF)).worked, true);
  for (const attack of ATTACKS) {
    const outcome = await attack.run(ALL_OFF);
    assert.equal(outcome.worked, true, `${attack.id}: ${outcome.ending}`);
  }
});

test('each attack is stopped by the one defence made for it, and the ending says how', async () => {
  const endings: Record<string, RegExp> = {
    'login-csrf': /^Lab Notes refused the planted answer: state: this answer does not belong to a sign-in that this browser started here\.$/,
    'code-interception': /^The provider did not give Mallory tokens: PKCE: code_verifier is missing or does not fit the challenge\.$/,
    'redirect-trick': /^The provider sent nobody to Mallory’s site: Address not registered https:\/\/app\.lab\.test\.evil\.test\/callback is not a registered address of Lab Notes\. Nobody was sent there\.$/,
    'alg-none': /^Lab Notes refused the token: alg: the token says "none", only RS256 is accepted\.$/,
    'audience-confusion': /^Lab Notes refused the token: aud: the ID token was issued for "evil-quiz", not for this application\.$/,
    'code-replay': /^The provider did not give Mallory tokens: This code was used before\. Everything issued from it is revoked\.$/,
    'refresh-theft': /^The provider saw the old refresh token come back and revoked the whole login\. Mallory’s tokens are dead; Ana has to sign in again \(her app told her so\)\.$/,
  };
  for (const attack of ATTACKS) {
    const outcome = await attack.run({ ...ALL_OFF, [attack.fix]: true } as Defences);
    assert.equal(outcome.worked, false, attack.id);
    assert.match(outcome.ending, endings[attack.id], attack.id);
  }
});

test('the table of which defence stops which attack', async () => {
  const table = await matrix();
  const stops = Object.fromEntries(table.rows.map((row) => [row.attack.id, row.cells.filter((cell) => cell.stops).map((cell) => cell.defence)]));
  assert.deepEqual(stops, {
    // State is made for it; a nonce or PKCE bind the answer to the browser session as well.
    'login-csrf': ['checkState', 'usePkce', 'checkNonce'],
    // The verifier never left the app.
    'code-interception': ['usePkce'],
    // PKCE does not help: the attacker wrote the request.
    'redirect-trick': ['exactRedirect'],
    'alg-none': ['pinAlgorithm'],
    'audience-confusion': ['checkAudience'],
    'code-replay': ['usePkce', 'singleUseCodes'],
    'refresh-theft': ['rotateRefresh'],
  });
  assert.ok(table.rows.every((row) => row.withNothing && !row.withEverything));
  // A provider that requires PKCE locks out an app that does not use it. That counts as stopping nothing.
  assert.deepEqual(Object.entries(table.loginWorksWith).filter(([, works]) => !works).map(([key]) => key), ['requirePkce']);
  assert.equal(DEFENCES.length, 9);
});

test('a run writes down every message, and no password', async () => {
  const outcome = await honestLogin(ALL_ON);
  const texts = outcome.steps.filter((step) => step.kind === 'request').map((step) => `${step.from} > ${step.to}: ${step.text}`);
  assert.deepEqual(texts, [
    "Ana's browser > Lab Notes: GET https://app.lab.test/login",
    'Lab Notes > Provider: GET https://id.lab.test/.well-known/openid-configuration',
    "Ana's browser > Provider: GET https://id.lab.test/authorize",
    "Ana's browser > Provider: POST https://id.lab.test/login",
    "Ana's browser > Provider: GET https://id.lab.test/authorize",
    "Ana's browser > Provider: POST https://id.lab.test/consent",
    "Ana's browser > Lab Notes: GET https://app.lab.test/callback",
    'Lab Notes > Provider: POST https://id.lab.test/token',
    'Lab Notes > Provider: GET https://id.lab.test/jwks',
    'Lab Notes > Provider: GET https://id.lab.test/userinfo',
    "Ana's browser > Lab Notes: GET https://app.lab.test/",
    "Ana's browser > Lab Notes: GET https://app.lab.test/",
  ]);
  assert.ok(!JSON.stringify(outcome.steps).includes('ana-pass'));
  const authorize = outcome.steps.find((step) => step.text.endsWith('/authorize'))!.detail!;
  assert.deepEqual(Object.keys(authorize).sort(), ['client_id', 'code_challenge', 'code_challenge_method', 'nonce', 'redirect_uri', 'response_type', 'scope', 'state']);
});
