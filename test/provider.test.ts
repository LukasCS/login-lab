// The provider and the app, checked against the rules of the specifications, defences on.
import assert from 'node:assert/strict';
import { test } from 'node:test';
import type { Res } from '../src/http.ts';
import { b64urlJson, decode, pkceChallenge, sign, verifySignature } from '../src/jwt.ts';
import { Browser } from '../src/net.ts';
import { ACCESS_SECONDS, CODE_SECONDS, Provider, withQuery } from '../src/provider.ts';
import { ALL_ON, ANA, APP, ISSUER, labKey, makeWorld, MALLORY, reads, throughProvider, type World } from '../src/world.ts';

const VERIFIER = 'a-verifier-that-is-long-enough-to-be-one-0123456789';
const request = async (more: Record<string, string | null> = {}) =>
  withQuery(`${ISSUER}/authorize`, { response_type: 'code', client_id: 'lab-notes', redirect_uri: `${APP}/callback`, scope: 'openid profile email offline_access', state: 's1', nonce: 'n1', code_challenge: await pkceChallenge(VERIFIER), code_challenge_method: 'S256', ...more });
const post = (world: World, path: string, fields: Record<string, string>, headers: Record<string, string> = {}) =>
  world.network.send('test', { method: 'POST', url: `${ISSUER}${path}`, headers, body: new URLSearchParams(fields).toString() });
const body = (answer: Res) => JSON.parse(answer.body);
/** Ana signs in and allows; the journey stops before the app is asked, so the test holds the code. */
const codeFor = async (world: World, more: Record<string, string | null> = {}) => {
  const end = await throughProvider(world.ana, ANA, await request(more), (url) => url.startsWith(APP));
  return new URL(end.url).searchParams;
};
const redeem = (world: World, code: string, more: Record<string, string> = {}) =>
  post(world, '/token', { grant_type: 'authorization_code', code, redirect_uri: `${APP}/callback`, client_id: 'lab-notes', code_verifier: VERIFIER, ...more });

test('the provider describes itself, and its key verifies its tokens', async () => {
  const world = await makeWorld(ALL_ON);
  const meta = body(await world.network.send('test', { method: 'GET', url: `${ISSUER}/.well-known/openid-configuration`, headers: {} }));
  assert.equal(meta.issuer, ISSUER);
  assert.deepEqual([meta.response_types_supported, meta.code_challenge_methods_supported, meta.id_token_signing_alg_values_supported], [['code'], ['S256'], ['RS256']]);
  const keys = body(await world.network.send('test', { method: 'GET', url: meta.jwks_uri, headers: {} })).keys;
  assert.deepEqual(Object.keys(keys[0]).sort(), ['alg', 'e', 'kid', 'kty', 'n', 'use']); // nothing private

  const answer = await codeFor(world);
  assert.deepEqual([answer.get('state'), answer.get('iss')], ['s1', ISSUER]);
  const tokens = body(await redeem(world, answer.get('code')!));
  assert.deepEqual(Object.keys(tokens).sort(), ['access_token', 'expires_in', 'id_token', 'refresh_token', 'scope', 'token_type']);
  const id = decode(tokens.id_token);
  assert.deepEqual(id.header, { alg: 'RS256', typ: 'JWT', kid: 'lab-key-1' });
  assert.deepEqual(id.claims, { iss: ISSUER, sub: 'user-ana', aud: 'lab-notes', exp: world.now.seconds + 300, iat: world.now.seconds, auth_time: world.now.seconds, nonce: 'n1' });
  assert.equal(await verifySignature(id, keys), true);
  const changed = decode(`${tokens.id_token.split('.')[0]}.${b64urlJson({ ...id.claims, sub: 'user-mallory' })}.${id.signature}`);
  assert.equal(await verifySignature(changed, keys), false, 'a changed token keeps its old signature, which no longer fits');
  const foreign = decode(await sign(id.claims, { ...(await labKey()), kid: 'another-key' }));
  assert.equal(await verifySignature(foreign, keys), false, 'a key the provider does not publish');
});

test('a bad request is answered with a page until client and address are proven, and with a redirect after', async () => {
  const world = await makeWorld(ALL_ON);
  const open = async (more: Record<string, string | null>) => world.ana.open(await request(more));
  const unknown = await open({ client_id: 'nobody' });
  assert.deepEqual([unknown.answer.status, unknown.answer.headers.location], [400, undefined]);
  for (const address of [`${APP}/callback/`, `${APP}/other`, 'https://app.lab.test.evil.test/callback', `${APP}/callback?x=1`, 'http://app.lab.test/callback']) {
    const refused = await open({ redirect_uri: address });
    assert.deepEqual([refused.answer.status, refused.answer.headers.location], [400, undefined], address);
  }
  const error = async (more: Record<string, string | null>) => new URL((await world.ana.open(await request(more), () => true)).url).searchParams;
  assert.deepEqual([(await error({ response_type: 'token' })).get('error'), (await error({ response_type: 'token' })).get('state')], ['unsupported_response_type', 's1']);
  assert.equal((await error({ scope: 'profile' })).get('error'), 'invalid_scope');
  assert.equal((await error({ code_challenge_method: 'plain' })).get('error'), 'invalid_request');
  assert.match((await error({ code_challenge: null, code_challenge_method: null })).get('error_description')!, /must use PKCE/);
});

test('signing in: wrong password, a login form that sends nowhere else, a consent form that is nobody else’s', async () => {
  const world = await makeWorld(ALL_ON);
  const wrong = await world.ana.submit(`${ISSUER}/login`, { username: 'ana', password: 'guess', return: '/authorize?x=1' });
  assert.deepEqual([wrong.answer.status, reads(wrong.answer).includes('Name or password is wrong.'), wrong.answer.headers['set-cookie']], [401, true, undefined]);
  for (const target of ['https://evil.test/', '//evil.test/', '/authorize/../x', '']) {
    const refused = await world.ana.submit(`${ISSUER}/login`, { username: 'ana', password: 'ana-pass', return: target });
    assert.equal(refused.answer.status, 400, target);
  }
  const consent = await world.ana.open(await request()).then((at) => world.ana.submit(`${ISSUER}/login`, { username: 'ana', password: 'ana-pass', return: /name="return" value="([^"]*)"/.exec(at.answer.body)![1].replace(/&amp;/g, '&') }));
  assert.match(reads(consent.answer), /Lab Notes wants to know who you are You are signed in as Ana Rojas\. It will learn that, and: profile, email, offline_access\. You will be sent to app\.lab\.test\./);
  const ticket = /name="ticket" value="([^"]*)"/.exec(consent.answer.body)![1];
  // Mallory, signed in herself, sends Ana's ticket: refused. So does a browser with no session.
  await throughProvider(world.mallory, MALLORY, await request(), () => true);
  assert.equal((await world.mallory.submit(`${ISSUER}/consent`, { ticket, decision: 'allow' })).answer.status, 400);
  assert.equal((await new Browser(world.network, 'stranger').submit(`${ISSUER}/consent`, { ticket, decision: 'allow' })).answer.status, 400);
  const denied = await world.ana.submit(`${ISSUER}/consent`, { ticket, decision: 'deny' }, () => true);
  assert.deepEqual([new URL(denied.url).searchParams.get('error'), new URL(denied.url).searchParams.get('code')], ['access_denied', null]);
  assert.equal((await world.ana.submit(`${ISSUER}/consent`, { ticket, decision: 'allow' })).answer.status, 400, 'a ticket works once');
});

test('the token endpoint refuses everything that does not fit the code exactly', async () => {
  const world = await makeWorld(ALL_ON);
  const refused = async (more: Record<string, string>, moveClock = 0) => {
    const code = (await codeFor(world)).get('code')!;
    world.now.seconds += moveClock;
    const answer = await redeem(world, code, more);
    return [answer.status, body(answer).error, answer.headers['cache-control']];
  };
  assert.deepEqual(await refused({ code_verifier: 'another-verifier-of-the-same-length-0123456789abcd' }), [400, 'invalid_grant', 'no-store']);
  assert.deepEqual(await refused({ code_verifier: '' }), [400, 'invalid_grant', 'no-store']);
  assert.deepEqual(await refused({ redirect_uri: `${APP}/other` }), [400, 'invalid_grant', 'no-store']);
  assert.deepEqual(await refused({ client_id: 'evil-quiz' }), [400, 'invalid_grant', 'no-store']);
  assert.deepEqual(await refused({ client_id: 'nobody' }), [401, 'invalid_client', 'no-store']);
  assert.deepEqual(await refused({}, CODE_SECONDS), [400, 'invalid_grant', 'no-store']);
  assert.equal((await redeem(world, 'made-up')).status, 400);
  assert.equal(body(await post(world, '/token', { grant_type: 'password', client_id: 'lab-notes' })).error, 'unsupported_grant_type');

  const code = (await codeFor(world)).get('code')!;
  const first = body(await redeem(world, code));
  assert.equal(body(await redeem(world, code)).error, 'invalid_grant');
  const info = await world.network.send('test', { method: 'GET', url: `${ISSUER}/userinfo`, headers: { authorization: `Bearer ${first.access_token}` } });
  assert.equal(info.status, 401, 'the second use of the code revoked what the first use received');
});

test('an application with a secret must show it, in the body or in the header', async () => {
  const provider = new Provider({ issuer: ISSUER, key: await labKey(), users: [ANA], defences: ALL_ON, clients: [{ id: 'backend', name: 'Backend', redirectUris: [`${APP}/callback`], secret: 's3cret:with/odd chars' }] });
  const ask = async (fields: Record<string, string>, headers: Record<string, string> = {}) =>
    JSON.parse((await provider.handle({ method: 'POST', url: `${ISSUER}/token`, headers, body: new URLSearchParams({ grant_type: 'authorization_code', code: 'x', ...fields }).toString() })).body).error;
  assert.equal(await ask({ client_id: 'backend' }), 'invalid_client');
  assert.equal(await ask({ client_id: 'backend', client_secret: 'wrong' }), 'invalid_client');
  assert.equal(await ask({ client_id: 'backend', client_secret: 's3cret:with/odd chars' }), 'invalid_grant'); // past the door: now the code is the problem
  const basic = `Basic ${btoa(`backend:${encodeURIComponent('s3cret:with/odd chars')}`)}`;
  assert.equal(await ask({}, { authorization: basic }), 'invalid_grant');
  assert.equal(await ask({}, { authorization: `Basic ${btoa('backend:wrong')}` }), 'invalid_client');
});

test('user info follows the scopes, and an access token ends', async () => {
  const world = await makeWorld(ALL_ON);
  const info = async (token: string) => world.network.send('test', { method: 'GET', url: `${ISSUER}/userinfo`, headers: { authorization: `Bearer ${token}` } });
  const full = body(await redeem(world, (await codeFor(world)).get('code')!));
  assert.deepEqual(body(await info(full.access_token)), { sub: 'user-ana', name: 'Ana Rojas', email: 'ana@lab.test' });
  const small = body(await redeem(world, (await codeFor(world, { scope: 'openid' })).get('code')!));
  assert.deepEqual(body(await info(small.access_token)), { sub: 'user-ana' });
  assert.equal(small.refresh_token, undefined, 'no offline_access, no refresh token');
  assert.equal((await info('made-up')).status, 401);
  assert.equal((await world.network.send('test', { method: 'GET', url: `${ISSUER}/userinfo`, headers: {} })).headers['www-authenticate'], 'Bearer error="invalid_token"');
  world.now.seconds += ACCESS_SECONDS;
  assert.equal((await info(full.access_token)).status, 401);
});

test('refresh tokens rotate, and an old one coming back ends the login for everybody who holds it', async () => {
  const world = await makeWorld(ALL_ON);
  const refresh = (token: string) => post(world, '/token', { grant_type: 'refresh_token', refresh_token: token, client_id: 'lab-notes' });
  const first = body(await redeem(world, (await codeFor(world)).get('code')!));
  const second = body(await refresh(first.refresh_token));
  assert.notEqual(second.refresh_token, first.refresh_token);
  assert.equal(decode(second.id_token).claims.sub, 'user-ana');
  assert.equal(decode(second.id_token).claims.nonce, undefined, 'a nonce belongs to one sign-in, not to its refreshes');
  const third = body(await refresh(second.refresh_token));
  assert.equal(body(await refresh(first.refresh_token)).error, 'invalid_grant'); // the old one comes back
  assert.equal(body(await refresh(third.refresh_token)).error, 'invalid_grant'); // the newest is dead too
  const info = await world.network.send('test', { method: 'GET', url: `${ISSUER}/userinfo`, headers: { authorization: `Bearer ${third.access_token}` } });
  assert.equal(info.status, 401);
  assert.equal(body(await post(world, '/token', { grant_type: 'refresh_token', refresh_token: first.refresh_token, client_id: 'evil-quiz' })).error, 'invalid_grant');
});

test('the app: one answer per sign-in, errors of the provider shown, expired tokens refused', async () => {
  const world = await makeWorld(ALL_ON);
  const back = await throughProvider(world.ana, ANA, `${APP}/login`, (url) => url.startsWith(`${APP}/callback`));
  assert.equal((await world.ana.open(back.url)).answer.status, 200); // signed in
  const again = await world.ana.open(back.url); // the same answer a second time
  assert.match(reads(again.answer), /^Sign-in refused state: this answer does not belong/);

  await world.mallory.open(`${APP}/login`, () => true);
  const state = [...world.app.sessions.values()].at(-1)!.pending!.state;
  const said = await world.mallory.open(`${APP}/callback?error=access_denied&error_description=The+person+said+no.&state=${state}`);
  assert.match(reads(said.answer), /Sign-in refused The provider said: access_denied \(The person said no\.\)\./);

  const old = await sign({ iss: ISSUER, sub: 'user-ana', aud: 'lab-notes', iat: 0, exp: world.now.seconds }, await labKey());
  const expired = await world.mallory.submit(`${APP}/api/session`, { id_token: old });
  assert.deepEqual([expired.answer.status, JSON.parse(expired.answer.body).error], [401, 'exp: the ID token has expired.']);
  const other = await sign({ iss: 'https://id.evil.test', sub: 'user-ana', aud: 'lab-notes', iat: 0, exp: world.now.seconds + 60 }, await labKey());
  assert.match(JSON.parse((await world.mallory.submit(`${APP}/api/session`, { id_token: other })).answer.body).error, /^iss: /);
  assert.equal((await world.mallory.submit(`${APP}/api/session`, { id_token: 'not a token' })).answer.status, 401);
});
