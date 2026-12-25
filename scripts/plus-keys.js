// Genera le due chiavi che firmano le conferme di BCW+: quella in uso e una di riserva. Le chiavi
// pubbliche (stampate) vanno in tutte le app; le private restano nella cartella plus-keys, che
// git ignora. Uso: npm run plus:keys

import { existsSync, mkdirSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { toBase64 } from '../src/crypto.js';
import { keyThumbprint } from '../src/jws.js';

const directory = fileURLToPath(new URL('../plus-keys/', import.meta.url));
if (existsSync(directory)) {
  console.error(`La cartella ${directory} esiste già: spostala prima di generare altre chiavi.`);
  process.exit(1);
}
mkdirSync(directory, { mode: 0o700 });

for (const name of ['in-uso', 'riserva']) {
  const pair = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
  const encoded = async (format, key) => toBase64(new Uint8Array(await crypto.subtle.exportKey(format, key)));
  const pem = (await encoded('pkcs8', pair.privateKey)).match(/.{1,64}/g).join('\n');
  writeFileSync(`${directory}${name}.pem`, `-----BEGIN PRIVATE KEY-----\n${pem}\n-----END PRIVATE KEY-----\n`, { mode: 0o600 });
  console.log(`Chiave pubblica ${name}`);
  console.log(`  kid:  ${await keyThumbprint(await crypto.subtle.exportKey('jwk', pair.publicKey))}`);
  console.log(`  spki: ${await encoded('spki', pair.publicKey)}\n`);
}

console.log(`Le chiavi private sono in ${directory}
Imposta quella in uso con:
  npx wrangler secret put PLUS_SIGNING_KEY < plus-keys/in-uso.pem
poi sposta la cartella in un posto sicuro (non nel repository): senza queste chiavi, le app già
installate non accetterebbero più nessuna conferma.`);
