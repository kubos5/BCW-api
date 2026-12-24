// Catena dei certificati con cui Apple firma le transazioni (`x5c` nell'intestazione del JWS).

import { X509Certificate } from 'node:crypto';
import { fromBase64, toHex } from './crypto.js';

/** SHA-256 di "Apple Root CA - G3" (https://www.apple.com/certificateauthority/). */
export const APPLE_ROOT_G3 = '63343abfb89a6a03ebb57e9b3f5fa7be7c4f5c756f3017b3a8c488c3653e9179';

// Estensioni che distinguono i certificati dell'App Store dagli altri rilasciati sotto la stessa
// radice, come quelli di Apple Pay, la cui chiave privata è in mano agli sviluppatori.
const INTERMEDIATE_OID = '2a864886f76364060201'; // 1.2.840.113635.100.6.2.1
const LEAF_OID = '2a864886f76364060b01'; // 1.2.840.113635.100.6.11.1

/** Elemento DER che comincia a `offset`: tipo, inizio e fine del contenuto. */
function element(bytes, offset) {
  const tag = bytes[offset];
  let length = bytes[offset + 1];
  let start = offset + 2;
  if (length & 0x80) {
    const size = length & 0x7f;
    if (size < 1 || size > 4) throw new Error('Lunghezza DER non valida.');
    length = 0;
    for (let i = 0; i < size; i++) length = length * 256 + bytes[start + i];
    start += size;
  }
  const end = start + length;
  if (!Number.isInteger(end) || end > bytes.length) throw new Error('DER incompleto.');
  return { tag, start, end };
}

function elements(bytes, { start, end }) {
  const out = [];
  for (let offset = start; offset < end;) {
    const item = element(bytes, offset);
    if (item.end > end) throw new Error('DER incompleto.');
    out.push(item);
    offset = item.end;
  }
  return out;
}

/** Identificatori (in esadecimale) delle estensioni di un certificato, che `X509Certificate` non espone. */
export function extensionOIDs(der) {
  const [tbs] = elements(der, element(der, 0));
  const wrapper = elements(der, tbs).find((item) => item.tag === 0xa3);
  if (!wrapper) return [];
  const [list] = elements(der, wrapper);
  return elements(der, list).map((extension) => {
    const [oid] = elements(der, extension);
    return toHex(der.subarray(oid.start, oid.end));
  });
}

const isValidAt = (certificate, date) => Date.parse(certificate.validFrom) <= date && date <= Date.parse(certificate.validTo);

/**
 * Controlla la catena `x5c` (foglia, intermedio, radice in base64) fino alla radice con impronta
 * `root` e restituisce la chiave pubblica della foglia (SPKI); `null` se qualcosa non torna.
 * I certificati devono valere nel momento della firma (`signedAt`): una transazione può essere
 * stata firmata prima che Apple cambiasse certificato.
 */
export function verifyChain(x5c, { root, signedAt }) {
  if (!Array.isArray(x5c) || x5c.length !== 3 || !x5c.every((c) => typeof c === 'string')) return null;
  try {
    const chain = x5c.map((text) => new X509Certificate(fromBase64(text)));
    const [leaf, intermediate, top] = chain;
    if (top.fingerprint256.replaceAll(':', '').toLowerCase() !== root) return null;
    if (!chain.every((certificate) => isValidAt(certificate, signedAt))) return null;
    if (!intermediate.ca || leaf.ca) return null;
    if (!leaf.checkIssued(intermediate) || !intermediate.checkIssued(top)) return null;
    if (!leaf.verify(intermediate.publicKey) || !intermediate.verify(top.publicKey)) return null;
    if (!extensionOIDs(new Uint8Array(intermediate.raw)).includes(INTERMEDIATE_OID)) return null;
    if (!extensionOIDs(new Uint8Array(leaf.raw)).includes(LEAF_OID)) return null;
    return leaf.publicKey.export({ format: 'der', type: 'spki' });
  } catch {
    return null;
  }
}
