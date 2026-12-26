// Prove di ciò che passa da Classeviva: accesso e profili con le API nuove (`rest/w1`), ripiego su
// quelle vecchie (`rest/v1`) e proxy per la versione web.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { registered, setup } from './support.js';

const MARIO = { username: 'mario.rossi', password: 'segreta1' };
const PARENT = { username: 'genitore', password: 'segreta3' };
const isSite = (url) => url.includes('/auth-p7/') || url.includes('/rest/w1/');
const isOld = (url) => url.includes('/rest/v1/');
/** La pagina con cui il CDN di Classeviva blocca una richiesta. */
const blocked = () => new Response('<HTML>Access Denied</HTML>', { status: 403, headers: { 'Content-Type': 'text/html' } });

test('abbinamento con le API nuove', async () => {
  const { call, calls } = setup();
  const token = await registered(call);
  const added = await call('POST', '/accounts', { token, body: MARIO });
  assert.equal(added.status, 201);
  assert.equal(added.data.account.ident, 'S1234567X');
  assert.equal(added.data.account.name, 'Mario Rossi');
  assert.ok(calls.length > 0 && calls.every(isSite), calls.join(' '));
});

test('password sbagliata: un solo tentativo su Classeviva', async () => {
  const { call, calls } = setup();
  const token = await registered(call);
  const r = await call('POST', '/accounts', { token, body: { ...MARIO, password: 'no' } });
  assert.equal(r.status, 422);
  assert.equal(r.data.error, 'classeviva_wrong_credentials');
  assert.equal(calls.length, 1);
});

test('genitore: elenco dei profili dalle API vecchie, scelta con le nuove', async () => {
  const { call, calls } = setup();
  const token = await registered(call);
  const choice = await call('POST', '/accounts', { token, body: PARENT });
  assert.equal(choice.data.error, 'needs_profile_choice');
  assert.deepEqual(choice.data.choices.map((c) => c.ident), ['G1111111A', 'G2222222B']);
  assert.ok(calls.some(isOld));

  calls.length = 0;
  const child = await call('POST', '/accounts', { token, body: { ...PARENT, ident: 'G2222222B' } });
  assert.equal(child.status, 201);
  assert.equal(child.data.account.ident, 'G2222222B');
  assert.ok(calls.every(isSite), calls.join(' '));
});

test('se le API nuove non rispondono si usano le vecchie, con lo stesso profilo', async () => {
  const failures = {
    'pagina del CDN': blocked,
    'rete assente': () => { throw new TypeError('fetch failed'); },
    'rifiuto con un codice sconosciuto': () => Response.json({ data: { auth: { verified: false, loggedIn: false, errCod: ['EWS-999'] } } }),
    'accesso senza profilo': () => Response.json({ data: { auth: { verified: true, loggedIn: true, accountInfo: [] } } }),
  };
  for (const [name, failure] of Object.entries(failures)) {
    let broken = false;
    const { call, calls } = setup({ stores: (url) => (broken && isSite(url) ? failure() : null) });
    const token = await registered(call);
    const first = await call('POST', '/accounts', { token, body: MARIO });
    broken = true;
    calls.length = 0;
    const again = await call('POST', '/accounts', { token, body: MARIO });
    assert.equal(again.status, 200, name);
    assert.equal(again.data.account.id, first.data.account.id, `${name}: non si duplica`);
    assert.ok(calls.length > 0 && calls.every(isOld), name);
    const wrong = await call('POST', '/accounts', { token, body: { ...MARIO, password: 'no' } });
    assert.equal(wrong.data.error, 'classeviva_wrong_credentials', name);
  }
});

test('scheda mancante: decidono le API vecchie', async () => {
  const { call } = setup({
    stores: (url) => {
      if (url.includes('/rest/w1/')) return blocked();
      if (!url.includes('/auth-p7/')) return null;
      return Response.json({ data: { auth: { verified: true, loggedIn: true, accountInfo: { type: 'S', id: 1234567 } } } });
    },
  });
  const token = await registered(call);
  assert.equal((await call('POST', '/accounts', { token, body: MARIO })).data.account.ident, 'S1234567X');
});

test('Classeviva irraggiungibile', async () => {
  const { call } = setup({ stores: () => { throw new TypeError('fetch failed'); } });
  const token = await registered(call);
  const r = await call('POST', '/accounts', { token, body: MARIO });
  assert.equal(r.status, 502);
  assert.equal(r.data.error, 'classeviva_unavailable');
});

test('lato Classeviva con la sessione delle API nuove', async () => {
  let broken = false;
  const { call, calls } = setup({ stores: (url) => (broken && isSite(url) ? blocked() : null) });
  const token = await registered(call, 'primo');
  await call('POST', '/accounts', { token, body: MARIO });
  const login = await call('POST', '/site-login', { body: { uid: MARIO.username, pwd: MARIO.password } });
  const headers = { 'X-Classeviva-Ident': 's1234567x', 'X-Classeviva-Session': login.data.session };

  calls.length = 0;
  const links = await call('GET', '/classeviva/links', { headers });
  assert.equal(links.status, 200, JSON.stringify(links.data));
  assert.equal(links.data.ident, 'S1234567X');
  assert.deepEqual(links.data.links.map((l) => l.username), ['primo']);
  assert.deepEqual(calls, ['https://web.spaggiari.eu/rest/w1/misc/whoami']);

  // La sessione di Anna non vale per Mario, nemmeno scrivendo il suo codice nei cookie o come genitore.
  const anna = (await call('POST', '/site-login', { body: { uid: 'anna.bianchi', pwd: 'segreta2' } })).data.session;
  const forged = anna.replace(/webidentity=[^;]+/, 'webidentity=S1234567X');
  assert.notEqual(forged, anna);
  for (const [ident, session] of [['S1234567X', anna], ['S1234567X', forged], ['G7654321Y', anna], ['S1234567X', 'PHPSESSID=inventata'], ['S1234567X', 'webidentity=S1234567X'], ['', anna]]) {
    const r = await call('DELETE', '/classeviva/links', { headers: { 'X-Classeviva-Ident': ident, 'X-Classeviva-Session': session } });
    assert.equal(r.status, 401, `${ident} ${session}`);
  }

  broken = true;
  const down = await call('GET', '/classeviva/links', { headers });
  assert.equal(down.status, 502, 'un blocco del CDN non è un rifiuto');
  broken = false;
  assert.equal((await call('DELETE', '/classeviva/links', { headers })).data.removed, 1);
});

test('lato Classeviva con il token: lo conferma chi lo accetta', async () => {
  const headers = { 'X-Classeviva-Ident': 'S1234567X', 'X-Classeviva-Token': 'tok-S1234567X' };
  // API nuove che accettano il token: basta `whoami`.
  const accepted = setup({
    stores: (url) => (url.endsWith('/w1/misc/whoami') ? Response.json({ id: '1234567', account_type: 'S' }) : null),
  });
  assert.equal((await accepted.call('GET', '/classeviva/links', { headers })).status, 200);
  assert.ok(!accepted.calls.some(isOld));
  // `whoami` di un altro profilo non conferma: decide la scheda delle API vecchie.
  const other = { ...headers, 'X-Classeviva-Ident': 'S7654321Y' };
  assert.equal((await accepted.call('GET', '/classeviva/links', { headers: other })).status, 401);
  // API nuove che non lo accettano o non rispondono.
  assert.equal((await setup().call('GET', '/classeviva/links', { headers })).status, 200);
  assert.equal((await setup({ stores: (url) => (isSite(url) ? blocked() : null) }).call('GET', '/classeviva/links', { headers })).status, 200);
});

test('proxy: accesso al sito', async () => {
  const { call } = setup();
  const ok = await call('POST', '/api/site-login', { body: { uid: MARIO.username, pwd: MARIO.password, ident: 'S1234567X' }, headers: { Origin: 'https://app.test' } });
  assert.equal(ok.status, 200);
  assert.equal(ok.headers.get('X-BCW-Proxy'), '1');
  assert.equal(ok.headers.get('Access-Control-Allow-Origin'), 'https://app.test');
  assert.equal(ok.data.loggedIn, true);
  assert.match(ok.data.session, /PHPSESSID=sessione-S1234567X/);

  assert.deepEqual((await call('POST', '/site-login', { body: { uid: MARIO.username, pwd: 'no' } })).data, { loggedIn: false, session: null });
  const child = await call('POST', '/site-login', { body: { uid: PARENT.username, pwd: PARENT.password, ident: 'G2222222B' } });
  assert.match(child.data.session, /webidentity=G2222222B/);
  assert.equal((await call('POST', '/site-login', { body: { uid: PARENT.username, pwd: PARENT.password } })).data.loggedIn, false);

  assert.equal((await call('GET', '/site-login')).status, 405);
  assert.equal((await call('POST', '/site-login', { raw: 'non json' })).status, 400);
  assert.equal((await setup({ stores: blocked }).call('POST', '/site-login', { body: { uid: 'a', pwd: 'b' } })).status, 502);
});

test('proxy: API nuove', async () => {
  const seen = [];
  const { call } = setup({
    stores: (url, init) => {
      seen.push({ url, ...init, headers: new Headers(init.headers) });
      if (url.endsWith('/rinnovo')) return Response.json({}, { headers: { 'Set-Cookie': 'PHPSESSID=nuova; path=/' } });
      if (url.endsWith('/attach/CF/1/1')) return new Response(null, { status: 302, headers: { Location: 'https://cdndoc.spaggiari.eu/file?firma=1' } });
      if (url.startsWith('https://cdndoc.')) return new Response('pdf', { headers: { 'Content-Type': 'application/pdf', 'Content-Disposition': 'attachment; filename="c.pdf"', 'Set-Cookie': 'PHPSESSID=altra' } });
      if (url.endsWith('/scaduta')) return new Response('<html>', { status: 302, headers: { Location: '/home/app/default/login.php' } });
      return null;
    },
  });
  const session = (await call('POST', '/site-login', { body: { uid: MARIO.username, pwd: MARIO.password } })).data.session;
  const headers = { 'X-BCW-Session': session };

  const grades = await call('GET', '/w1/students/1234567/grades26', { headers });
  assert.equal(grades.data.path, '/rest/w1/students/1234567/grades26');
  assert.equal(grades.headers.get('X-BCW-Session'), session);
  assert.equal(seen.at(-1).headers.get('Z-Dev-Apikey'), null);

  assert.equal((await call('GET', '/w1/rinnovo', { headers })).headers.get('X-BCW-Session'), session.replace(/PHPSESSID=[^;]+/, 'PHPSESSID=nuova'));

  // Con il token delle API vecchie, senza sessione.
  assert.equal((await call('GET', '/w1/students/1234567/periods', { headers: { 'Z-Auth-Token': 'tok' } })).status, 401);
  assert.equal(seen.at(-1).headers.get('Z-Auth-Token'), 'tok');
  assert.equal(seen.at(-1).headers.get('Cookie'), null);

  // Moduli, JSON (quello vuoto diventa un corpo vuoto) e cancellazioni.
  const done = await call('POST', '/w1/students/1234567/homeworks/setHomeworkMarkedDone/NEWDC/9', {
    raw: 'homeworkMarkedDone=true', headers: { ...headers, 'Content-Type': 'application/x-www-form-urlencoded' },
  });
  assert.equal(done.data.body, 'homeworkMarkedDone=true');
  assert.equal(done.data.type, 'application/x-www-form-urlencoded');
  const documents = await call('POST', '/w1/students/1234567/documents', { body: {}, headers });
  assert.equal(documents.data.body, '');
  assert.equal(documents.data.type, 'application/json');
  assert.equal((await call('DELETE', '/w1/students/1234567/absences/librettoweb/3', { headers })).data.method, 'DELETE');
  assert.equal((await call('PUT', '/w1/rollcall/1/events/1/2', { headers })).status, 405);
  const huge = await call('POST', '/w1/students/1234567/homeworks/uploadStudentFile/1/2', {
    raw: new Uint8Array(10 * 1024 * 1024 + 1), headers: { ...headers, 'Content-Type': 'application/octet-stream' },
  });
  assert.equal(huge.status, 413);

  // Un allegato arriva da un altro indirizzo, che non riceve la sessione e non la cambia.
  const file = await call('GET', '/w1/students/1234567/noticeboard/attach/CF/1/1', { headers });
  assert.equal(new TextDecoder().decode(file.data), 'pdf');
  assert.equal(file.headers.get('Content-Disposition'), 'attachment; filename="c.pdf"');
  assert.equal(seen.at(-1).headers.get('Cookie'), null);
  assert.equal(file.headers.get('X-BCW-Session'), session);

  // Sessione scaduta: il rimando alla pagina di accesso non si segue.
  const expired = await call('GET', '/w1/scaduta', { headers });
  assert.equal(expired.status, 302);
  assert.equal(expired.headers.get('Location'), null);

  const preflight = await call('OPTIONS', '/w1/students/1/periods', { headers: { Origin: 'https://app.test' } });
  assert.match(preflight.headers.get('Access-Control-Allow-Headers'), /X-BCW-Session/);
  assert.match(preflight.headers.get('Access-Control-Expose-Headers'), /X-BCW-Session/);
});
