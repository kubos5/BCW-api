// Strumenti comuni alle prove: database in memoria, Classeviva finto e richieste all'API.

import assert from 'node:assert/strict';
import { fileURLToPath } from 'node:url';
import { createApp } from '../src/app.js';
import { SQLiteD1 } from '../server/sqlite.js';

const MIGRATIONS = fileURLToPath(new URL('../migrations', import.meta.url));
const KEY = Buffer.alloc(32, 7).toString('base64');

/** Classeviva finto: due studenti e un genitore con due figli. */
export const people = {
  'mario.rossi': { password: 'segreta1', ident: 'S1234567X', firstName: 'MARIO', lastName: 'ROSSI' },
  'anna.bianchi': { password: 'segreta2', ident: 'S7654321Y', firstName: 'ANNA', lastName: 'BIANCHI' },
  genitore: {
    password: 'segreta3',
    choices: [
      { ident: 'G1111111A', name: 'Luca Verdi', school: 'Liceo' },
      { ident: 'G2222222B', name: 'Sara Verdi', school: 'Liceo' },
    ],
  },
};

function fakeClassevivaFetch(calls = []) {
  return async (url, init = {}) => {
    calls.push(url);
    const { pathname } = new URL(url);
    if (pathname.endsWith('/auth/login')) {
      const body = JSON.parse(init.body);
      const person = people[body.uid];
      if (!person || person.password !== body.pass) {
        return Response.json({ error: '422 Unprocessable Entity', message: 'wrong credentials' }, { status: 422 });
      }
      if (person.choices && !body.ident) return Response.json({ choices: person.choices });
      const ident = body.ident ?? person.ident;
      return Response.json({ ident, firstName: person.firstName ?? 'LUCA', lastName: person.lastName ?? 'VERDI', token: `tok-${ident}` });
    }
    const card = /\/students\/(\d+)\/card$/.exec(pathname);
    if (card) {
      const token = new Headers(init.headers).get('Z-Auth-Token');
      if (!token || token.replace(/\D/g, '') !== card[1]) return Response.json({ error: 'forbidden' }, { status: 403 });
      return Response.json({ card: { ident: token.slice(4), firstName: 'X', lastName: 'Y' } });
    }
    if (pathname.includes('/students/')) return Response.json({ ok: true, path: pathname, method: init.method ?? 'GET' });
    return new Response('not found', { status: 404 });
  };
}

export function setup({ env = {}, clock, stores, appleRoot } = {}) {
  const db = new SQLiteD1();
  db.migrate(MIGRATIONS);
  const calls = [];
  let time = clock ?? 1_800_000_000_000;
  const classeviva = fakeClassevivaFetch(calls);
  // `stores` risponde al posto dei negozi di BCW+ (vedi plus.test.js); il resto va a Classeviva.
  const fetch = async (url, init) => (await stores?.(url, init)) ?? classeviva(url, init);
  const now = () => time;
  const handle = createApp({ fetch, now, ...(appleRoot && { appleRoot }) });
  const fullEnv = { DB: db, CREDENTIALS_KEY: KEY, PASSWORD_ITERATIONS: '10000', ...env };
  const call = async (method, path, { body, token, headers = {}, raw } = {}) => {
    const init = { method, headers: { ...headers } };
    if (token) init.headers.Authorization = `Bearer ${token}`;
    if (raw !== undefined) init.body = raw;
    else if (body !== undefined) {
      init.body = JSON.stringify(body);
      init.headers['Content-Type'] = 'application/json';
    }
    const response = await handle(new Request(`https://api.test${path}`, init), fullEnv);
    const type = response.headers.get('Content-Type') ?? '';
    const data = type.includes('json') ? await response.json() : new Uint8Array(await response.arrayBuffer());
    return { status: response.status, data, headers: response.headers };
  };
  return { db, env: fullEnv, call, calls, fetch, now, advance: (ms) => { time += ms; } };
}

export async function registered(call, username = 'giulia', password = 'password-bcw') {
  const r = await call('POST', '/auth/register', { body: { username, password } });
  assert.equal(r.status, 201, JSON.stringify(r.data));
  return r.data.token;
}
