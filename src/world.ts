// The cast of the lab: one provider, the app that trusts it, two people, and what the attacker owns.

import { App, type ClientDefences } from './client.ts';
import { page } from './http.ts';
import { generateKey, type SigningKey } from './jwt.ts';
import { type Arrived, Browser, Network } from './net.ts';
import { Provider, type ProviderDefences, type User } from './provider.ts';

export type Defences = ProviderDefences & ClientDefences;
export type DefenceKey = keyof Defences;

export const DEFENCES: { key: DefenceKey; side: 'provider' | 'app'; name: string; what: string }[] = [
  { key: 'checkState', side: 'app', name: 'Check state', what: 'The app takes an answer only when it carries the random state this browser session sent.' },
  { key: 'usePkce', side: 'app', name: 'Use PKCE', what: 'The app sends the hash of a secret with the request and the secret itself when it redeems the code.' },
  { key: 'checkNonce', side: 'app', name: 'Check nonce', what: 'The ID token must carry the random nonce this browser session sent.' },
  { key: 'pinAlgorithm', side: 'app', name: 'Pin the algorithm', what: 'The app accepts RS256 signatures only, whatever the token says about itself.' },
  { key: 'checkAudience', side: 'app', name: 'Check audience', what: 'The app accepts an ID token only when it was issued for this app.' },
  { key: 'exactRedirect', side: 'provider', name: 'Exact redirect address', what: 'The provider sends codes only to an address that is registered letter for letter.' },
  { key: 'requirePkce', side: 'provider', name: 'Require PKCE', what: 'The provider refuses requests of public apps that come without a PKCE challenge.' },
  { key: 'singleUseCodes', side: 'provider', name: 'Codes work once', what: 'A second use of a code fails and revokes what the first use received.' },
  { key: 'rotateRefresh', side: 'provider', name: 'Rotate refresh tokens', what: 'Every refresh gives a new refresh token; an old one coming back revokes the login.' },
];

const all = (value: boolean): Defences => Object.fromEntries(DEFENCES.map(({ key }) => [key, value])) as unknown as Defences;
export const ALL_ON = all(true);
export const ALL_OFF = all(false);

export const ISSUER = 'https://id.lab.test';
export const APP = 'https://app.lab.test';
export const QUIZ = 'https://quiz.evil.test';
export const TRAP = 'https://app.lab.test.evil.test'; // begins like the app's address and belongs to the attacker

export const ANA: User = { sub: 'user-ana', username: 'ana', password: 'ana-pass', name: 'Ana Rojas', email: 'ana@lab.test' };
export const MALLORY: User = { sub: 'user-mallory', username: 'mallory', password: 'mallory-pass', name: 'Mallory', email: 'mallory@evil.test' };

let sharedKey: Promise<SigningKey> | undefined;
/** Making an RSA key takes a moment, and the lab makes many worlds: they share one key. */
export const labKey = (): Promise<SigningKey> => (sharedKey ??= generateKey('lab-key-1'));

export interface World {
  network: Network;
  provider: Provider;
  app: App; // "Lab Notes", the app under attack: a public client
  quiz: App; // "Evil Quiz", a properly registered app that the attacker runs
  trapped: string[]; // addresses the attacker's trap site was asked for
  ana: Browser;
  mallory: Browser;
  now: { seconds: number };
}

export async function makeWorld(defences: Defences): Promise<World> {
  const network = new Network();
  const now = { seconds: 1_800_000_000 };
  const clock = () => now.seconds;
  const provider = new Provider({
    issuer: ISSUER,
    key: await labKey(),
    users: [ANA, MALLORY],
    clients: [
      { id: 'lab-notes', name: 'Lab Notes', redirectUris: [`${APP}/callback`] },
      { id: 'evil-quiz', name: 'Which Mushroom Are You?', redirectUris: [`${QUIZ}/callback`] },
    ],
    defences,
    now: clock,
  });
  const app = new App({ origin: APP, name: 'Lab Notes', clientId: 'lab-notes', issuer: ISSUER, scope: 'openid profile email offline_access', defences, fetch: network.as('Lab Notes'), now: clock });
  // The attacker's own app plays by the rules: nothing about it is broken, it is only run by the wrong person.
  const quiz = new App({ origin: QUIZ, name: 'Which Mushroom Are You?', clientId: 'evil-quiz', issuer: ISSUER, defences: ALL_ON, fetch: network.as('Evil Quiz'), now: clock });
  const trapped: string[] = [];
  network.mount(ISSUER, 'Provider', provider.handle);
  network.mount(APP, 'Lab Notes', app.handle);
  network.mount(QUIZ, 'Evil Quiz', quiz.handle);
  network.mount(TRAP, "Mallory's site", async (request) => {
    trapped.push(request.url);
    return page(200, 'Lab Notes', '<h1>Lab Notes</h1><p>Something went wrong. Please try again later.</p>');
  });
  return { network, provider, app, quiz, trapped, ana: new Browser(network, "Ana's browser"), mallory: new Browser(network, "Mallory's browser"), now };
}

const hidden = (html: string, name: string): string | undefined => new RegExp(`name="${name}" value="([^"]*)"`).exec(html)?.[1]?.replace(/&amp;/g, '&');

/**
 * What a person does at the provider: type name and password when asked, press Allow when asked.
 * Goes on until a page comes that asks for neither, or until `stopBefore` cuts the journey.
 */
export async function throughProvider(browser: Browser, user: User, start: Arrived | string, stopBefore?: (url: string) => boolean): Promise<Arrived> {
  let at = typeof start === 'string' ? await browser.open(start, stopBefore) : start;
  for (let pages = 0; pages < 4 && !at.stopped; pages++) {
    const returnTo = hidden(at.answer.body, 'return');
    const ticket = hidden(at.answer.body, 'ticket');
    if (at.answer.status === 200 && returnTo && at.answer.body.includes('name="password"')) {
      at = await browser.submit(`${ISSUER}/login`, { username: user.username, password: user.password, return: returnTo }, stopBefore);
    } else if (at.answer.status === 200 && ticket) {
      at = await browser.submit(`${ISSUER}/consent`, { ticket, decision: 'allow' }, stopBefore);
    } else break;
  }
  return at;
}

/** The text of a page without its markup: what the person reads. */
export const reads = (answer: { body: string }): string =>
  answer.body
    .replace(/<style>.*?<\/style>/s, '')
    .replace(/<title>.*?<\/title>/s, '')
    .replace(/<[^>]+>/g, ' ')
    .replace(/&quot;/g, '"')
    .replace(/&#39;/g, "'")
    .replace(/&amp;/g, '&')
    .replace(/\s+/g, ' ')
    .replace(/ ([.,)])/g, '$1') // the space a closing tag left before a full stop
    .trim();
