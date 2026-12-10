// The playground page. It draws; everything that happens comes from src/ (the same files the server runs).

import { ATTACKS, type Attack, honestLogin, matrix, type Outcome } from '../src/attacks.ts';
import { decode } from '../src/jwt.ts';
import type { Step } from '../src/net.ts';
import { ALL_ON, type DefenceKey, type Defences, DEFENCES } from '../src/world.ts';

const defences: Defences = { ...ALL_ON };
const $ = (id: string) => document.getElementById(id)!;

type Child = Node | string | null | false | undefined;
function h(tag: string, props: Record<string, string> = {}, ...children: Child[]): HTMLElement {
  const element = document.createElement(tag);
  for (const [key, value] of Object.entries(props)) element.setAttribute(key, value);
  element.append(...children.filter((child): child is Node | string => child != null && child !== false));
  return element;
}

const CLAIMS: Record<string, string> = {
  iss: 'who signed this token: the provider',
  sub: 'who it is about: Ana, as the provider names her',
  aud: 'for which app it was issued. Another app must not accept it',
  exp: 'until when it is valid (seconds since 1970)',
  iat: 'when it was issued',
  auth_time: 'when Ana typed her password',
  nonce: 'the random value this browser session sent: ties the token to this sign-in',
};
const SHORT = 46;
const WHO: Record<string, string> = { "Ana's browser": 'ana', 'Lab Notes': 'app', Provider: 'provider', Mallory: 'mallory', "Mallory's browser": 'mallory', "Mallory's site": 'mallory', 'Evil Quiz': 'mallory' };

/** The messages of a run as a list a person can read from top to bottom. */
function drawSteps(steps: Step[]): HTMLElement {
  const list = h('ol', { class: 'steps' });
  for (const step of steps) {
    const who = step.kind === 'note' ? h('span', { class: 'who' }, step.from) : h('span', { class: 'who' }, step.from, h('span', { class: 'arrow', 'aria-label': 'to' }, ' → '), step.to);
    const item = h('li', { class: `step ${step.kind} by-${WHO[step.from] ?? 'other'}` }, who, h(step.kind === 'note' ? 'span' : 'code', { class: 'what' }, step.text));
    const shown = Object.entries(step.detail ?? {}).filter(([, value]) => value !== '');
    if (shown.length) {
      const facts = h('dl', {});
      for (const [key, value] of shown) {
        const cut = value.length > SHORT ? `${value.slice(0, SHORT)}…` : value;
        facts.append(h('dt', {}, key), h('dd', value.length > SHORT ? { title: value } : {}, cut));
      }
      item.append(facts);
    }
    list.append(item);
  }
  return list;
}

function drawToken(token: string): HTMLElement {
  const { header, claims, signature } = decode(token);
  const rows = Object.entries(claims).map(([key, value]) => h('tr', {}, h('th', { scope: 'row' }, key), h('td', {}, h('code', {}, JSON.stringify(value))), h('td', {}, CLAIMS[key] ?? '')));
  return h(
    'div',
    { class: 'token' },
    h('h3', {}, 'The ID token, opened'),
    h('p', {}, 'Three parts with dots between them. The first says how it is signed: ', h('code', {}, JSON.stringify(header)), '. The second is the statement:'),
    h('div', { class: 'scroll', tabindex: '0', role: 'region', 'aria-label': 'Table: the claims of the ID token' }, h('table', {}, h('thead', {}, h('tr', {}, h('th', { scope: 'col' }, 'Claim'), h('th', { scope: 'col' }, 'Value'), h('th', { scope: 'col' }, 'What it means'))), h('tbody', {}, ...rows))),
    h('p', {}, `The third is the signature, ${signature.length} characters. The app checked it with the provider’s public key, then checked iss, aud, exp and nonce.`),
  );
}

function drawDefences(): void {
  for (const defence of DEFENCES) {
    const box = h('input', { type: 'checkbox', id: `d-${defence.key}` }) as HTMLInputElement;
    box.checked = defences[defence.key];
    box.addEventListener('change', () => {
      defences[defence.key] = box.checked;
      count();
    });
    $(`side-${defence.side}`).append(h('label', { class: 'switch', for: box.id }, box, h('span', {}, h('strong', {}, defence.name), h('span', { class: 'soft' }, ` ${defence.what}`))));
  }
  const setAll = (value: boolean) => {
    for (const { key } of DEFENCES) {
      defences[key] = value;
      ($(`d-${key}`) as HTMLInputElement).checked = value;
    }
    count();
  };
  $('all-on').addEventListener('click', () => setAll(true));
  $('all-off').addEventListener('click', () => setAll(false));
  count();
}

function count(): void {
  const on = DEFENCES.filter(({ key }) => defences[key]).length;
  $('count').textContent = `${on} of ${DEFENCES.length} on`;
}

const nameOf = (key: DefenceKey) => DEFENCES.find((defence) => defence.key === key)!.name;

function drawVerdict(out: HTMLElement, outcome: Outcome): void {
  out.replaceChildren(
    h('p', { class: `verdict ${outcome.worked ? 'worked' : 'stopped'}` }, h('strong', {}, outcome.worked ? 'The attack worked. ' : 'Stopped. '), outcome.ending),
    h('details', {}, h('summary', {}, `All ${outcome.steps.length} messages`), drawSteps(outcome.steps)),
  );
}

function drawAttacks(): void {
  const results = new Map<string, boolean>();
  const score = () => {
    const worked = [...results.values()].filter(Boolean).length;
    $('score').textContent = results.size ? `${worked} of ${results.size} attacks worked` : '';
  };
  const run = async (attack: Attack, out: HTMLElement) => {
    const outcome = await attack.run({ ...defences });
    results.set(attack.id, outcome.worked);
    drawVerdict(out, outcome);
    score();
  };
  const outs = new Map<string, HTMLElement>();
  for (const attack of ATTACKS) {
    const out = h('div', { class: 'out', 'aria-live': 'polite' });
    outs.set(attack.id, out);
    const button = h('button', { type: 'button', class: 'go small' }, 'Run this attack');
    button.addEventListener('click', () => run(attack, out));
    $('attack-list').append(h('article', { class: 'card', id: attack.id }, h('h3', {}, attack.name), h('p', {}, attack.story), h('p', { class: 'soft' }, 'Made to stop it: ', h('strong', {}, nameOf(attack.fix))), button, out));
  }
  $('run-all').addEventListener('click', async () => {
    for (const attack of ATTACKS) await run(attack, outs.get(attack.id)!);
  });
}

async function drawTable(): Promise<void> {
  $('table-out').replaceChildren(h('p', { class: 'soft' }, 'Running 77 attacks…'));
  const result = await matrix();
  const head = h('tr', {}, h('th', { scope: 'col' }, 'Attack'), ...DEFENCES.map((defence) => h('th', { scope: 'col', class: 'turned' }, h('span', {}, defence.name))));
  const rows = result.rows.map((row) =>
    h(
      'tr',
      {},
      h('th', { scope: 'row' }, row.attack.name),
      ...row.cells.map((cell) => h('td', cell.stops ? { class: cell.defence === row.attack.fix ? 'stops made' : 'stops' } : {}, cell.stops ? 'stops it' : h('span', { class: 'sr' }, 'does not stop it'))),
    ),
  );
  const locked = DEFENCES.filter(({ key }) => !result.loginWorksWith[key]).map(({ name }) => name);
  const controls = result.rows.every((row) => row.withNothing && !row.withEverything);
  $('table-out').replaceChildren(
    h('div', { class: 'scroll', tabindex: '0', role: 'region', 'aria-label': 'Table: which defence stops which attack' }, h('table', { class: 'matrix' }, h('thead', {}, head), h('tbody', {}, ...rows))),
    h('p', {}, controls ? 'Controls: with nothing switched on all seven attacks work, with everything on none does.' : 'Controls failed: look at the tests.'),
    h('p', {}, 'Darker cells are the defence made for that attack. State, nonce and PKCE overlap: each ties the answer to the browser session that asked. Nothing overlaps with the exact redirect address, the pinned algorithm or the audience check: leave one out and that door is open.'),
    locked.length ? h('p', {}, `“${locked.join('”, “')}” stops nothing alone. Alone it locks everybody out, because the app does not send what the provider demands. It is the provider making sure that no app forgets “Use PKCE”.`) : '',
  );
}

$('run-flow').addEventListener('click', async () => {
  const outcome = await honestLogin({ ...defences });
  $('flow-out').replaceChildren(
    h('p', { class: `verdict ${outcome.worked ? 'fine' : 'worked'}` }, h('strong', {}, outcome.worked ? 'Signed in. ' : 'It did not work. '), outcome.ending, outcome.worked ? '' : ' Look at section 2: the provider demands something the app does not send.'),
    drawSteps(outcome.steps),
    outcome.idToken ? drawToken(outcome.idToken) : '',
  );
});
$('run-table').addEventListener('click', drawTable);
drawDefences();
drawAttacks();
document.documentElement.dataset.ready = 'yes';
