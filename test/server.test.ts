// The lab on real sockets: a sign-in over HTTP, driven by fetch with a cookie jar, redirects followed by hand.
import assert from 'node:assert/strict';
import { after, before, test } from 'node:test';
import { startLab } from '../src/server.ts';

let lab: Awaited<ReturnType<typeof startLab>>;
before(async () => {
  lab = await startLab({ providerPort: 4155, appPort: 4156 });
});
after(() => lab.close());

function browser() {
  const jar = new Map<string, string>();
  return async (url: string, fields?: Record<string, string>): Promise<Response> => {
    const answer = await fetch(url, {
      method: fields ? 'POST' : 'GET',
      redirect: 'manual',
      headers: { cookie: [...jar].map(([name, value]) => `${name}=${value}`).join('; '), ...(fields ? { 'content-type': 'application/x-www-form-urlencoded' } : {}) },
      body: fields ? new URLSearchParams(fields) : undefined,
    });
    for (const cookie of answer.headers.getSetCookie()) jar.set(cookie.split('=')[0], cookie.split(';')[0].split('=').slice(1).join('='));
    return answer;
  };
}

test('a whole sign-in over real HTTP, with cookies a script cannot read', async () => {
  const go = browser();
  const start = await go(`${lab.origin}/login`);
  assert.equal(start.status, 302);
  assert.match(start.headers.get('set-cookie')!, /^app_session=[\w-]+; Path=\/; HttpOnly; SameSite=Lax$/);
  const authorize = new URL(start.headers.get('location')!);
  assert.equal(authorize.origin, lab.issuer);
  assert.equal(authorize.searchParams.get('code_challenge_method'), 'S256');

  const loginPage = await go(authorize.href);
  const returnTo = /name="return" value="([^"]*)"/.exec(await loginPage.text())![1].replace(/&amp;/g, '&');
  const signedIn = await go(`${lab.issuer}/login`, { username: 'ana', password: 'ana-pass', return: returnTo });
  assert.match(signedIn.headers.get('set-cookie')!, /^op_session=[\w-]+; Path=\/; HttpOnly; SameSite=Lax$/);
  const consent = await go(signedIn.headers.get('location')!);
  const ticket = /name="ticket" value="([^"]*)"/.exec(await consent.text())![1];
  const allowed = await go(`${lab.issuer}/consent`, { ticket, decision: 'allow' });
  const callback = allowed.headers.get('location')!;
  assert.ok(callback.startsWith(`${lab.origin}/callback?code=`));

  assert.equal((await go(callback)).headers.get('location'), `${lab.origin}/`);
  const home = await (await go(`${lab.origin}/`)).text();
  assert.match(home, /Signed in as <strong id="who">Ana Rojas<\/strong> \(ana@lab\.test\)/);

  assert.equal((await go(`${lab.origin}/refresh`, {})).status, 302);
  assert.match(await (await go(`${lab.origin}/`)).text(), /Ana Rojas/);
  await go(`${lab.origin}/logout`, {});
  assert.match(await (await go(`${lab.origin}/`)).text(), /Nobody is signed in/);

  // Another browser that got hold of the callback address gets nothing from it.
  const thief = await browser()(callback);
  assert.equal(thief.status, 400);
});

test('every page forbids framing and sends no Referer; odd requests are turned away', async () => {
  for (const url of [`${lab.origin}/`, `${lab.issuer}/authorize?client_id=lab-notes`, `${lab.issuer}/jwks`]) {
    const answer = await fetch(url, { redirect: 'manual' });
    assert.deepEqual([answer.headers.get('x-frame-options'), answer.headers.get('referrer-policy'), answer.headers.get('x-content-type-options')], ['DENY', 'no-referrer', 'nosniff'], url);
  }
  assert.equal((await fetch(`${lab.issuer}/token`, { method: 'DELETE' })).status, 405);
  assert.equal((await fetch(`${lab.issuer}/token`, { method: 'POST', body: 'x'.repeat(20_000) })).status, 413);
  assert.equal((await fetch(`${lab.issuer}/nothing`)).status, 404);
  const meta = await (await fetch(`${lab.issuer}/.well-known/openid-configuration`)).json();
  assert.equal(meta.token_endpoint, `${lab.issuer}/token`);
});
