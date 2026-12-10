// The small part of HTTP that the lab needs. The provider and the app are functions from a request to a
// response, so the same code answers a real socket (src/server.ts) and the pretend network of the
// playground (src/net.ts).

export interface Req {
  method: 'GET' | 'POST';
  url: string; // absolute
  headers: Record<string, string>; // names in lower case
  body?: string; // a form: a=1&b=2
}

export interface Res {
  status: number;
  headers: Record<string, string>; // names in lower case; at most one set-cookie
  body: string;
}

export type Handler = (request: Req) => Promise<Res>;

export const redirect = (location: string, headers: Record<string, string> = {}): Res => ({ status: 302, headers: { location, ...headers }, body: '' });

export const json = (status: number, value: unknown, headers: Record<string, string> = {}): Res => ({
  status,
  headers: { 'content-type': 'application/json', 'cache-control': 'no-store', ...headers },
  body: JSON.stringify(value),
});

export const escapeHtml = (text: string): string => text.replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]!);

export function page(status: number, title: string, body: string, headers: Record<string, string> = {}): Res {
  const html = `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>${escapeHtml(title)}</title><style>body{font:17px/1.5 system-ui,sans-serif;max-width:34rem;margin:3rem auto;padding:0 1rem;background:#f6f4ee;color:#1d1c1a}main{background:#fff;border:1px solid #d8d3c7;border-radius:12px;padding:1.5rem}label{display:block;margin:.7rem 0}input{display:block;width:100%;font:inherit;padding:.5rem;margin-top:.25rem;box-sizing:border-box}button{font:inherit;font-weight:700;min-height:44px;padding:.5rem 1.2rem;margin:.6rem .6rem 0 0;border-radius:8px;border:2px solid #7a2e0e;background:#7a2e0e;color:#fff;cursor:pointer}button.quiet{background:#fff;color:#7a2e0e}code{background:#eee9dd;padding:0 .3em;border-radius:4px}.small{color:#55524b;font-size:.9rem}</style></head><body><main>${body}</main></body></html>`;
  return { status, headers: { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store', ...headers }, body: html };
}

export function cookie(request: Req, name: string): string | undefined {
  for (const part of (request.headers.cookie ?? '').split(';')) {
    const [key, ...rest] = part.trim().split('=');
    if (key === name) return rest.join('=');
  }
  return undefined;
}

export const setCookie = (name: string, value: string, secure: boolean): string => `${name}=${value}; Path=/; HttpOnly; SameSite=Lax${secure ? '; Secure' : ''}`;

export const form = (request: Req): URLSearchParams => new URLSearchParams(request.method === 'POST' ? (request.body ?? '') : '');
