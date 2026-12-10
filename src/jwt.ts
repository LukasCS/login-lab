// Signed tokens (JWT, RS256), base64url and the PKCE hash, on the Web Crypto API that Node and browsers share.

const encoder = new TextEncoder();
const decoder = new TextDecoder();

export function b64url(bytes: Uint8Array | ArrayBuffer): string {
  const view = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let binary = '';
  for (const byte of view) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function fromB64url(text: string): Uint8Array<ArrayBuffer> {
  const binary = atob(text.replace(/-/g, '+').replace(/_/g, '/'));
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

export const b64urlJson = (value: unknown): string => b64url(encoder.encode(JSON.stringify(value)));

/** Random text that cannot be guessed: codes, tokens, state, nonce, PKCE verifier. */
export function random(bytes = 32): string {
  return b64url(crypto.getRandomValues(new Uint8Array(bytes)));
}

/** The PKCE challenge for a verifier: base64url(SHA-256(verifier)), RFC 7636. */
export async function pkceChallenge(verifier: string): Promise<string> {
  return b64url(await crypto.subtle.digest('SHA-256', encoder.encode(verifier)));
}

const RS256 = { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' } as const;

export interface SigningKey {
  kid: string;
  privateKey: CryptoKey;
  publicJwk: JsonWebKey & { kid: string; use: 'sig'; alg: 'RS256' };
}

export async function generateKey(kid: string): Promise<SigningKey> {
  const pair = await crypto.subtle.generateKey({ ...RS256, modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]) }, true, ['sign', 'verify']);
  const { kty, n, e } = await crypto.subtle.exportKey('jwk', pair.publicKey);
  return { kid, privateKey: pair.privateKey, publicJwk: { kty, n, e, kid, use: 'sig', alg: 'RS256' } };
}

export type Claims = Record<string, unknown>;

export async function sign(claims: Claims, key: SigningKey): Promise<string> {
  const input = `${b64urlJson({ alg: 'RS256', typ: 'JWT', kid: key.kid })}.${b64urlJson(claims)}`;
  return `${input}.${b64url(await crypto.subtle.sign(RS256, key.privateKey, encoder.encode(input)))}`;
}

export interface Decoded {
  header: { alg?: string; kid?: string; typ?: string };
  claims: Claims;
  signingInput: string;
  signature: string;
}

/** Splits a token and reads its two JSON parts. Says nothing about whether the token is genuine. */
export function decode(token: string): Decoded {
  const parts = token.split('.');
  if (parts.length !== 3) throw new Error('A token has three parts separated by dots.');
  const read = (part: string) => JSON.parse(decoder.decode(fromB64url(part)));
  return { header: read(parts[0]), claims: read(parts[1]), signingInput: `${parts[0]}.${parts[1]}`, signature: parts[2] };
}

/** True when one of the keys signed this token with RS256. */
export async function verifySignature(token: Decoded, keys: JsonWebKey[]): Promise<boolean> {
  const jwk = (keys as (JsonWebKey & { kid?: string })[]).find((key) => key.kid === token.header.kid);
  if (!jwk || !token.signature) return false;
  const key = await crypto.subtle.importKey('jwk', { kty: jwk.kty, n: jwk.n, e: jwk.e }, RS256, false, ['verify']);
  return crypto.subtle.verify(RS256, key, fromB64url(token.signature), encoder.encode(token.signingInput));
}
