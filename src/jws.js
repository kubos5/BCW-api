// Firme JWS compatte (RFC 7515): la conferma di BCW+, le richieste a Apple e Google e le
// transazioni firmate da Apple.

import { fromBase64, fromBase64URL, toBase64URL } from './crypto.js';

const encoder = new TextEncoder();
const decoder = new TextDecoder();

const ALGORITHMS = {
  ES256: { key: { name: 'ECDSA', namedCurve: 'P-256' }, sign: { name: 'ECDSA', hash: 'SHA-256' } },
  RS256: { key: { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, sign: { name: 'RSASSA-PKCS1-v1_5' } },
};

/** Chiave privata PKCS#8: un file PEM (come il .p8 di Apple) o il solo base64. */
export async function importPrivateKey(text, alg, extractable = false) {
  const base64 = String(text).replace(/\\n/g, '\n').replace(/-----[^-]+-----/g, '').replace(/\s+/g, '');
  return crypto.subtle.importKey('pkcs8', fromBase64(base64), ALGORITHMS[alg].key, extractable, ['sign']);
}

const encodePart = (value) => toBase64URL(encoder.encode(JSON.stringify(value)));

export async function signJWS(header, payload, key) {
  const data = `${encodePart(header)}.${encodePart(payload)}`;
  const signature = await crypto.subtle.sign(ALGORITHMS[header.alg].sign, key, encoder.encode(data));
  return `${data}.${toBase64URL(new Uint8Array(signature))}`;
}

/** Legge un JWS senza controllarne la firma; `null` se non è un JWS. */
export function decodeJWS(token) {
  const parts = String(token ?? '').split('.');
  if (parts.length !== 3) return null;
  try {
    const [header, payload] = parts.slice(0, 2).map((part) => JSON.parse(decoder.decode(fromBase64URL(part))));
    if (!header || typeof header !== 'object' || !payload || typeof payload !== 'object') return null;
    return { header, payload, data: encoder.encode(`${parts[0]}.${parts[1]}`), signature: fromBase64URL(parts[2]) };
  } catch {
    return null;
  }
}

/** Firma ES256 di un JWS già letto, con la chiave pubblica in formato SPKI. */
export async function verifyES256(jws, spki) {
  const { key, sign } = ALGORITHMS.ES256;
  const publicKey = await crypto.subtle.importKey('spki', spki, key, false, ['verify']);
  return crypto.subtle.verify(sign, publicKey, jws.signature, jws.data);
}

/** Impronta di una chiave pubblica P-256 (RFC 7638), usata come `kid`. */
export async function keyThumbprint(jwk) {
  const canonical = JSON.stringify({ crv: jwk.crv, kty: jwk.kty, x: jwk.x, y: jwk.y });
  return toBase64URL(new Uint8Array(await crypto.subtle.digest('SHA-256', encoder.encode(canonical))));
}
