// Un'Apple finta: radice, intermedio e foglia generati al momento, con le stesse estensioni dei
// certificati veri, per firmare transazioni e avvisi senza chiavi nel repository.

import { createHash, generateKeyPairSync, sign } from 'node:crypto';

const der = (tag, ...parts) => {
  const body = Buffer.concat(parts.map((p) => Buffer.from(p)));
  const length = body.length < 0x80 ? [body.length]
    : body.length < 0x100 ? [0x81, body.length] : [0x82, body.length >> 8, body.length & 0xff];
  return Buffer.concat([Buffer.from([tag, ...length]), body]);
};
const oid = (text) => {
  const [a, b, ...rest] = text.split('.').map(Number);
  const bytes = [a * 40 + b];
  for (const n of rest) {
    const part = [n & 0x7f];
    for (let v = n >> 7; v; v >>= 7) part.unshift((v & 0x7f) | 0x80);
    bytes.push(...part);
  }
  return der(0x06, bytes);
};
const sequence = (...parts) => der(0x30, ...parts);
const name = (text) => sequence(der(0x31, sequence(oid('2.5.4.3'), der(0x0c, Buffer.from(text)))));
const time = (ms) => der(0x18, Buffer.from(`${new Date(ms).toISOString().replace(/[-:T]|\.\d+/g, '')}`));
const ECDSA_SHA256 = sequence(oid('1.2.840.10045.4.3.2'));
const extension = (id, value) => sequence(oid(id), der(0x04, value));

export const INTERMEDIATE_OID = '1.2.840.113635.100.6.2.1';
export const LEAF_OID = '1.2.840.113635.100.6.11.1';

let serial = 1;

function certificate({ subject, issuer, signer, publicKey, ca = false, marker, notBefore, notAfter }) {
  const extensions = [extension('2.5.29.19', ca ? sequence(der(0x01, [0xff])) : sequence())];
  if (marker) extensions.push(extension(marker, der(0x05)));
  const tbs = sequence(
    der(0xa0, der(0x02, [2])), der(0x02, [serial++]), ECDSA_SHA256, name(issuer),
    sequence(time(notBefore), time(notAfter)), name(subject),
    publicKey.export({ format: 'der', type: 'spki' }), der(0xa3, sequence(...extensions)),
  );
  const signature = sign('sha256', tbs, signer);
  return sequence(tbs, ECDSA_SHA256, der(0x03, [0], signature));
}

const base64URL = (value) => Buffer.from(value).toString('base64url');

export function fakeApple({
  start = 1_700_000_000_000, end = 1_900_000_000_000, leafMarker = LEAF_OID, intermediateMarker = INTERMEDIATE_OID,
} = {}) {
  const [root, intermediate, leaf] = ['P-384', 'P-384', 'P-256'].map((namedCurve) => generateKeyPairSync('ec', { namedCurve }));
  const dates = { notBefore: start, notAfter: end };
  const chain = [
    certificate({ subject: 'Foglia', issuer: 'Intermedio', signer: intermediate.privateKey, publicKey: leaf.publicKey, marker: leafMarker, ...dates }),
    certificate({ subject: 'Intermedio', issuer: 'Radice', signer: root.privateKey, publicKey: intermediate.publicKey, ca: true, marker: intermediateMarker, ...dates }),
    certificate({ subject: 'Radice', issuer: 'Radice', signer: root.privateKey, publicKey: root.publicKey, ca: true, ...dates }),
  ];
  const signJWS = (payload) => {
    const header = { alg: 'ES256', x5c: chain.map((c) => c.toString('base64')) };
    const data = `${base64URL(JSON.stringify(header))}.${base64URL(JSON.stringify(payload))}`;
    return `${data}.${base64URL(sign('sha256', Buffer.from(data), { key: leaf.privateKey, dsaEncoding: 'ieee-p1363' }))}`;
  };
  return { chain, signJWS, root: createHash('sha256').update(chain[2]).digest('hex') };
}
