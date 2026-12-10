// A pretend network for the playground and the tests: web sites are handlers under an origin, browsers
// keep cookies and follow redirects, and every message is written down so it can be shown afterwards.

import type { Handler, Req, Res } from './http.ts';

export interface Step {
  from: string;
  to: string;
  kind: 'request' | 'response' | 'note';
  text: string;
  detail?: Record<string, string>; // the parameters worth reading
}

export class Network {
  readonly steps: Step[] = [];
  private readonly sites = new Map<string, { name: string; handle: Handler }>();

  mount(origin: string, name: string, handle: Handler): void {
    this.sites.set(origin, { name, handle });
  }

  note(who: string, text: string, detail?: Record<string, string>): void {
    this.steps.push({ from: who, to: who, kind: 'note', text, detail });
  }

  /** Sends one request and writes down both directions. */
  readonly send = async (from: string, request: Req): Promise<Res> => {
    const url = new URL(request.url);
    const site = this.sites.get(url.origin);
    const to = site?.name ?? url.host;
    const detail = Object.fromEntries([...url.searchParams, ...new URLSearchParams(request.body ?? '')].map(([key, value]) => [key, key === 'password' ? '(hidden)' : value]));
    this.steps.push({ from, to, kind: 'request', text: `${request.method} ${url.origin}${url.pathname}`, detail });
    const answer = site ? await site.handle(request) : { status: 502, headers: {}, body: 'No such site.' };
    const location = answer.headers.location;
    const type = answer.headers['content-type'] ?? '';
    const shown: Record<string, string> = {};
    if (location) for (const [key, value] of new URL(location).searchParams) shown[key] = value;
    else if (type.includes('json')) for (const [key, value] of Object.entries(JSON.parse(answer.body))) shown[key] = typeof value === 'string' ? value : JSON.stringify(value);
    else if (type.includes('html')) shown.page = /<title>(.*?)<\/title>/.exec(answer.body)?.[1] ?? '';
    const text = location ? `${answer.status} go to ${new URL(location).origin}${new URL(location).pathname}` : `${answer.status}`;
    this.steps.push({ from: to, to: from, kind: 'response', text, detail: shown });
    return answer;
  };

  /** The way a server reaches another server: the same network, under the server's own name. */
  as(name: string): Handler {
    return (request) => this.send(name, request);
  }
}

export interface Arrived {
  url: string; // where the browser ended up
  answer: Res;
  stopped: boolean; // true when the journey was cut before `url` was requested
}

export class Browser {
  readonly history: string[] = [];
  private readonly jar = new Map<string, Map<string, string>>(); // origin -> cookies
  private readonly network: Network;
  readonly name: string;

  constructor(network: Network, name: string) {
    this.network = network;
    this.name = name;
  }

  open(url: string, stopBefore?: (url: string) => boolean): Promise<Arrived> {
    return this.go({ method: 'GET', url, headers: {} }, stopBefore);
  }

  submit(url: string, fields: Record<string, string>, stopBefore?: (url: string) => boolean): Promise<Arrived> {
    const request: Req = { method: 'POST', url, headers: { 'content-type': 'application/x-www-form-urlencoded' }, body: new URLSearchParams(fields).toString() };
    return this.go(request, stopBefore);
  }

  private async go(first: Req, stopBefore?: (url: string) => boolean): Promise<Arrived> {
    let request = first;
    for (let hops = 0; hops < 12; hops++) {
      const origin = new URL(request.url).origin;
      const cookies = [...(this.jar.get(origin) ?? [])].map(([name, value]) => `${name}=${value}`).join('; ');
      if (cookies) request.headers.cookie = cookies;
      this.history.push(request.url);
      const answer = await this.network.send(this.name, request);
      const set = answer.headers['set-cookie'];
      if (set) {
        const [name, ...value] = set.split(';')[0].split('=');
        if (!this.jar.has(origin)) this.jar.set(origin, new Map());
        this.jar.get(origin)!.set(name, value.join('='));
      }
      if (answer.status !== 302) return { url: request.url, answer, stopped: false };
      const next = answer.headers.location;
      if (stopBefore?.(next)) return { url: next, answer, stopped: true };
      request = { method: 'GET', url: next, headers: {} };
    }
    throw new Error('Too many redirects.');
  }
}
