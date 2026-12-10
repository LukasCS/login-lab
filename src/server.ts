// The same provider and app as in the playground, on real sockets:
//   node src/server.ts        provider on http://127.0.0.1:4055, the app "Lab Notes" on http://127.0.0.1:4056
// Open the app, press "Sign in", and the browser really travels between the two.

import { createServer, type IncomingMessage, type Server, type ServerResponse } from 'node:http';
import { App } from './client.ts';
import type { Handler, Req } from './http.ts';
import { generateKey } from './jwt.ts';
import { Provider } from './provider.ts';
import { ALL_ON, ANA, type Defences, MALLORY } from './world.ts';

const MAX_BODY = 16 * 1024;

/** Lets a handler of the lab answer real HTTP requests. */
function serve(origin: string, handle: Handler): Server {
  return createServer(async (incoming: IncomingMessage, outgoing: ServerResponse) => {
    try {
      const chunks: Buffer[] = [];
      let size = 0;
      for await (const chunk of incoming) {
        size += (chunk as Buffer).length;
        if (size > MAX_BODY) {
          outgoing.writeHead(413).end('Too large.');
          return;
        }
        chunks.push(chunk as Buffer);
      }
      if (incoming.method !== 'GET' && incoming.method !== 'POST') {
        outgoing.writeHead(405, { allow: 'GET, POST' }).end();
        return;
      }
      const headers: Record<string, string> = {};
      for (const [name, value] of Object.entries(incoming.headers)) if (typeof value === 'string') headers[name] = value;
      const request: Req = { method: incoming.method, url: `${origin}${incoming.url ?? '/'}`, headers, body: Buffer.concat(chunks).toString('utf8') };
      const answer = await handle(request);
      outgoing.writeHead(answer.status, {
        ...answer.headers,
        // For every page of both sites: not inside a frame (a hidden consent page is a click away from
        // "Allow"), no guessing of content types, and no address with a code in a Referer header.
        'x-frame-options': 'DENY',
        'content-security-policy': "frame-ancestors 'none'",
        'x-content-type-options': 'nosniff',
        'referrer-policy': 'no-referrer',
      });
      outgoing.end(answer.body);
    } catch (error) {
      console.error(error);
      if (!outgoing.headersSent) outgoing.writeHead(500);
      outgoing.end('The lab made a mistake.');
    }
  });
}

/** How the app reaches the provider when both are real servers. */
const overHttp: Handler = async (request) => {
  const answer = await fetch(request.url, { method: request.method, headers: request.headers, body: request.method === 'POST' ? request.body : undefined, redirect: 'manual' });
  return { status: answer.status, headers: Object.fromEntries(answer.headers), body: await answer.text() };
};

export async function startLab(options: { providerPort?: number; appPort?: number; defences?: Defences } = {}) {
  const { providerPort = 4055, appPort = 4056, defences = ALL_ON } = options;
  const issuer = `http://127.0.0.1:${providerPort}`;
  const origin = `http://127.0.0.1:${appPort}`;
  const provider = new Provider({ issuer, key: await generateKey('lab-key-1'), users: [ANA, MALLORY], defences, clients: [{ id: 'lab-notes', name: 'Lab Notes', redirectUris: [`${origin}/callback`] }] });
  const app = new App({ origin, name: 'Lab Notes', clientId: 'lab-notes', issuer, scope: 'openid profile email offline_access', defences, fetch: overHttp });
  const servers = [serve(issuer, provider.handle), serve(origin, app.handle)];
  await Promise.all([new Promise<void>((done) => servers[0].listen(providerPort, '127.0.0.1', done)), new Promise<void>((done) => servers[1].listen(appPort, '127.0.0.1', done))]);
  return { issuer, origin, close: () => Promise.all(servers.map((server) => new Promise((done) => server.close(done)))) };
}

if (import.meta.main) {
  const lab = await startLab();
  console.log(`Lab Notes (the app):  ${lab.origin}\nThe provider:         ${lab.issuer}/.well-known/openid-configuration\nPeople: ana / ana-pass, mallory / mallory-pass. Stop with Ctrl+C.`);
}
