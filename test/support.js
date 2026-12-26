// Strumenti comuni alle prove: database in memoria, Classeviva finto e richieste all'API.

import assert from 'node:assert/strict';
import { fileURLToPath } from 'node:url';
import { createApp } from '../src/app.js';
import { studentId } from '../src/classeviva.js';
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

/** Le API nuove (`rest/w1` e l'accesso al sito), con le sessioni nei cookie. */
function fakeSite() {
  const sessions = new Map();
  const auth = (fields) => Response.json({ data: { auth: { verified: false, loggedIn: false, errors: [], accountInfo: [], errCod: [], ...fields }, pfolio: false }, error: [] });
  const signedIn = (ident, person) => {
    const id = `sessione-${ident}`;
    sessions.set(id, ident);
    const accountInfo = { type: ident[0], id: Number(studentId(ident)), nome: person.firstName ?? 'LUCA', cognome: person.lastName ?? 'VERDI', cid: 'PGXX0000' };
    const response = auth({ verified: true, loggedIn: true, accountInfo });
    response.headers.append('Set-Cookie', `PHPSESSID=${id}; path=/; secure; HttpOnly`);
    response.headers.append('Set-Cookie', `webidentity=${ident}; path=/`);
    return response;
  };
  return (url, init) => {
    const { pathname, searchParams } = new URL(url);
    const headers = new Headers(init.headers);
    const session = /PHPSESSID=([^;]+)/.exec(headers.get('Cookie') ?? '')?.[1];
    if (pathname.endsWith('/AuthApi4.php')) {
      const form = new URLSearchParams(init.body);
      if (searchParams.get('a') === 'aLoginSam') {
        const person = sessions.get(session);
        if (!person?.choices?.some((c) => c.ident === form.get('uid'))) return Response.json({ error: ['211/session error'] });
        return signedIn(form.get('uid'), person);
      }
      const person = people[form.get('uid')];
      if (!person || person.password !== form.get('pwd')) return auth({ errors: ['Identificativo o password errati'], errCod: ['EWS-001'] });
      if (!person.choices) return signedIn(person.ident, person);
      sessions.set(session, person);
      return auth({ verified: true });
    }
    if (!pathname.startsWith('/rest/w1/')) return null;
    // Con il token delle API vecchie rispondono 401: è il caso peggiore, non si sa se lo accettino.
    const ident = sessions.get(session);
    if (typeof ident !== 'string') return Response.json({ statusCode: 401, error: '252:CvvRestApi/invalid auth token' }, { status: 401 });
    if (pathname.endsWith('/misc/whoami')) return Response.json({ id: studentId(ident), account_type: ident[0], nome: 'X', cognome: 'Y' });
    const card = /\/students\/(\d+)\/card$/.exec(pathname);
    if (card && card[1] !== String(Number(studentId(ident)))) return Response.json({ statusCode: 403 }, { status: 403 });
    const person = Object.values(people).find((p) => p.ident === ident);
    if (card) return Response.json({ card: { ident, usrType: ident[0], firstName: person?.firstName ?? 'LUCA', lastName: person?.lastName ?? 'VERDI' } });
    return Response.json({ path: pathname, method: init.method ?? 'GET', type: headers.get('Content-Type'), body: init.body == null ? null : String(typeof init.body === 'string' ? init.body : new TextDecoder().decode(init.body)) });
  };
}

function fakeClassevivaFetch(calls = []) {
  const site = fakeSite();
  return async (url, init = {}) => {
    calls.push(url);
    const { pathname } = new URL(url);
    const answer = site(url, init);
    if (answer) return answer;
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
  // `stores` risponde al posto dei negozi di BCW+ (vedi plus.test.js) o di una parte di Classeviva
  // (vedi classeviva.test.js); il resto va a Classeviva.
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
