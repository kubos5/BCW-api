// Comunicazione con Classeviva: verifica delle credenziali e dei profili, e proxy per la
// versione web (il browser non può chiamare direttamente `web.spaggiari.eu`).
//
// Si usano le API nuove (`rest/w1`, vedi `site.js`); quelle vecchie dell'app (`rest/v1`) restano come
// riserva, quando le nuove non rispondono o non bastano.

import { HttpError, corsHeaders, json, readBytes } from './http.js';
import {
  SITE, SITE_BASE, USER_AGENT, cookieHeader, isProfile, parseCookies, siteGet, siteLogin, storeCookies,
} from './site.js';

/** API vecchie: usano un token, quello con cui le app sono entrate. */
export const CLASSEVIVA_BASE = `${SITE}/rest/v1`;

const CLASSEVIVA_HEADERS = {
  'User-Agent': USER_AGENT,
  'Z-Dev-Apikey': 'Tg1NWEwNGIgIC0K',
  Accept: 'application/json',
};

// Le app aspettano 25 secondi: devono bastare per le API nuove e poi per quelle vecchie.
const SITE_TIMEOUT = 8_000;
const LEGACY_TIMEOUT = 14_000;

/** "Identificativo o password errati" nell'accesso al sito. */
const WRONG_CREDENTIALS = 'EWS-001';

/** "S1234567X" → "1234567". */
export const studentId = (ident) => String(ident ?? '').replace(/\D/g, '');
export const normalizeIdent = (ident) => String(ident ?? '').trim().toUpperCase();

const unavailable = () => new HttpError(502, 'classeviva_unavailable', 'Impossibile contattare Classeviva. Riprova tra poco.');
const wrongCredentials = () => new HttpError(422, 'classeviva_wrong_credentials', 'Classeviva non ha accettato nome utente e password.');
const refused = (message = 'Classeviva non ha confermato l\'accesso: accedi di nuovo e riprova.') => new HttpError(401, 'classeviva_unauthorized', message);

function nameCased(text) {
  return String(text ?? '').toLowerCase().replace(/(^|[\s'-])(\p{L})/gu, (_, sep, letter) => sep + letter.toUpperCase()).trim();
}

const fullName = (first, last) => nameCased([first, last].filter(Boolean).join(' ')) || null;

/** Nel registro del server, senza dati di nessuno: dice se le API nuove funzionano davvero. */
const usingLegacy = (step, reason) => console.warn(`Classeviva: API nuove non usate (${step}: ${reason}), si prova con le vecchie`);

// MARK: - Accesso

/**
 * Accede a Classeviva con le credenziali. Restituisce `{ ident, name }`; lancia
 * `needs_profile_choice` (con `choices`) per gli account genitore con più figli e
 * `classeviva_wrong_credentials` se Classeviva rifiuta l'accesso.
 */
export async function classevivaLogin(fetchImpl, credentials) {
  return (await siteProfile(fetchImpl, credentials)) ?? legacyLogin(fetchImpl, credentials);
}

/**
 * Accesso con le API nuove. `null` se non basta e decidono quelle vecchie: il sito non risponde, c'è da
 * scegliere tra più profili (l'elenco delle API nuove non è documentato) o il profilo non è chiaro.
 * Con una password sbagliata invece non si riprova: conterebbe come un secondo tentativo.
 */
async function siteProfile(fetchImpl, { username, password, ident }) {
  const signal = AbortSignal.timeout(SITE_TIMEOUT);
  try {
    const { auth, jar } = await siteLogin(fetchImpl, { username, password, ident, signal });
    if (!auth) return usingLegacy('accesso', 'risposta inattesa');
    if (auth.loggedIn !== true) {
      const codes = [auth.errCod].flat().filter(Boolean).map(String);
      if (auth.verified !== true && codes.includes(WRONG_CREDENTIALS)) throw wrongCredentials();
      return usingLegacy('accesso', auth.verified === true ? 'più profili' : codes.join(' ') || 'rifiutato senza motivo');
    }
    const { type, id, nome, cognome } = auth.accountInfo ?? {};
    if (!type || !(Number(id) > 0)) return usingLegacy('accesso', 'profilo assente');
    if (ident && !isProfile(ident, type, id)) return usingLegacy('accesso', 'profilo diverso da quello scelto');
    // L'accesso dà solo tipo e numero del profilo: il codice completo è nella scheda, o nel cookie.
    const { body } = await siteGet(fetchImpl, `/students/${Number(id)}/card`, { jar, signal });
    const card = body?.card;
    const found = [card?.ident, jar.get('webidentity')].map(normalizeIdent).find((code) => isProfile(code, type, id));
    if (!found) return usingLegacy('scheda', 'codice del profilo assente');
    return { ident: found, name: fullName(card?.firstName, card?.lastName) ?? fullName(nome, cognome) };
  } catch (error) {
    if (error instanceof HttpError) throw error;
    return usingLegacy('accesso', error?.name ?? 'errore');
  }
}

async function legacyLogin(fetchImpl, { username, password, ident }) {
  let response;
  try {
    response = await fetchImpl(`${CLASSEVIVA_BASE}/auth/login`, {
      method: 'POST',
      headers: { ...CLASSEVIVA_HEADERS, 'Content-Type': 'application/json' },
      body: JSON.stringify({ uid: username, pass: password, ident: ident || null }),
      signal: AbortSignal.timeout(LEGACY_TIMEOUT),
    });
  } catch {
    throw unavailable();
  }
  let body = null;
  try { body = await response.json(); } catch { /* non è JSON */ }
  if ([400, 401, 422].includes(response.status)) throw wrongCredentials();
  if (!response.ok || !body || typeof body !== 'object') throw unavailable();
  if (!body.token && Array.isArray(body.choices) && body.choices.length) {
    const choices = body.choices
      .filter((c) => c && typeof c.ident === 'string')
      .map((c) => ({ ident: c.ident, name: String(c.name ?? ''), school: String(c.school ?? '') }));
    throw new HttpError(409, 'needs_profile_choice', 'Scegli il profilo da collegare.', { choices });
  }
  const resolvedIdent = normalizeIdent(body.ident || ident);
  if (!body.token || !studentId(resolvedIdent)) throw unavailable();
  return { ident: resolvedIdent, name: fullName(body.firstName, body.lastName) };
}

// MARK: - Profilo confermato

/**
 * Profilo di Classeviva confermato dalle intestazioni `X-Classeviva-Ident` e `X-Classeviva-Token` (il
 * token delle API vecchie) o `X-Classeviva-Session` (i cookie di quelle nuove). Serve a chi entra con un
 * account Classeviva per vedere (e scollegare) gli account BCW a cui è abbinato, senza inviare la password.
 */
export async function classevivaIdentity(ctx) {
  const ident = normalizeIdent(ctx.request.headers.get('X-Classeviva-Ident'));
  const token = ctx.request.headers.get('X-Classeviva-Token');
  const session = parseCookies(ctx.request.headers.get('X-Classeviva-Session')).get('PHPSESSID');
  if (!studentId(ident) || !(token || session)) throw refused('Accedi di nuovo a Classeviva.');
  if (!token) return verifySession(ctx.fetch, ident, session);
  return (await confirmedBySite(ctx.fetch, ident, token)) ? ident : verifyToken(ctx.fetch, ident, token);
}

/** Con le API nuove `whoami` dice di chi è la sessione, qualunque profilo dichiari la richiesta. */
const whoami = (fetchImpl, credentials) => siteGet(fetchImpl, '/misc/whoami', { ...credentials, signal: AbortSignal.timeout(SITE_TIMEOUT) });

async function verifySession(fetchImpl, ident, session) {
  let result;
  try {
    // Solo il codice della sessione: `webidentity` e gli altri cookie li potrebbe scrivere chiunque.
    result = await whoami(fetchImpl, { jar: new Map([['webrole', 'gen'], ['PHPSESSID', session]]) });
  } catch {
    throw unavailable();
  }
  if (result.body && [401, 403].includes(result.status)) throw refused();
  if (result.status !== 200 || !result.body?.id) throw unavailable();
  if (!isProfile(ident, result.body.account_type, result.body.id)) throw refused('La sessione di Classeviva appartiene a un altro profilo.');
  return ident;
}

/** Le API nuove potrebbero non accettare il token di quelle vecchie: solo una conferma conta, il resto lo dice `verifyToken`. */
async function confirmedBySite(fetchImpl, ident, token) {
  try {
    const { status, body } = await whoami(fetchImpl, { token });
    return status === 200 && isProfile(ident, body?.account_type, body?.id);
  } catch {
    return false;
  }
}

/** Con le API vecchie la scheda dello studente risponde solo al suo token. */
async function verifyToken(fetchImpl, ident, token) {
  const id = studentId(ident);
  let response;
  try {
    response = await fetchImpl(`${CLASSEVIVA_BASE}/students/${id}/card`, {
      headers: { ...CLASSEVIVA_HEADERS, 'Z-Auth-Token': token },
      signal: AbortSignal.timeout(LEGACY_TIMEOUT),
    });
  } catch {
    throw unavailable();
  }
  if ([401, 403, 404].includes(response.status)) throw refused();
  if (!response.ok) throw unavailable();
  let body = null;
  try { body = await response.json(); } catch { /* ignorato */ }
  const card = body?.card ?? body?.cards?.[0];
  // Se la scheda indica un altro profilo dello stesso tipo (S studente, G genitore), il
  // token non è di questo profilo. Tra tipi diversi i codici possono non coincidere.
  const shown = normalizeIdent(card?.ident);
  if (shown && shown[0] === ident[0] && studentId(shown) !== id) throw refused('Il token di Classeviva appartiene a un altro profilo.');
  return ident;
}

// MARK: - Proxy

const PING = /^(?:\/api)?\/ping$/;
const SITE_LOGIN = /^(?:\/api)?\/site-login$/;
/** Corpo massimo verso le API nuove (es. il file consegnato per un compito). */
const SITE_BODY_LIMIT = 10 * 1024 * 1024;

/** Indirizzo su Classeviva di un percorso del proxy; `site` per le API nuove. */
function upstream(pathname) {
  let m = /^(?:\/api)?\/w1(\/[^?#]*)$/.exec(pathname);
  if (m) return { url: `${SITE_BASE}${m[1]}`, site: true, methods: ['GET', 'POST', 'DELETE'] };
  m = /^(?:\/api)?\/v1(\/[^?#]*)$/.exec(pathname);
  if (m) return { url: `${CLASSEVIVA_BASE}${m[1]}`, methods: ['GET', 'POST'] };
  m = /^(?:\/api)?\/archive\/(\d{2})(\/[^?#]*)$/.exec(pathname);
  if (m) return { url: `https://web${m[1]}.spaggiari.eu/rest/v1${m[2]}`, methods: ['GET', 'POST'] };
  return null;
}

export const isProxyPath = (pathname) => upstream(pathname) != null || PING.test(pathname) || SITE_LOGIN.test(pathname);

/**
 * Inoltra la richiesta seguendo i reindirizzamenti (gli allegati della Bacheca vengono serviti da un
 * altro indirizzo). Il token va solo ai server di Classeviva, i cookie della sessione solo al sito.
 * Con le API nuove non si seguono i rimandi al sito stesso, cioè alla pagina di accesso: la sessione è
 * scaduta e lo deve sapere l'app. Restituisce anche l'indirizzo che ha risposto.
 */
async function fetchUpstream(fetchImpl, url, { method, headers, body, site }) {
  let response = await fetchImpl(url, { method, headers, body, redirect: 'manual' });
  for (let hops = 0; hops < 5 && [301, 302, 303, 307, 308].includes(response.status); hops++) {
    const location = response.headers.get('Location');
    if (!location) break;
    const next = new URL(location, url);
    if (next.protocol !== 'https:' || (site && next.origin === SITE)) break;
    headers = { ...headers };
    delete headers.Cookie;
    if (!/(^|\.)spaggiari\.eu$/.test(next.hostname)) delete headers['Z-Auth-Token'];
    if (response.status !== 307 && response.status !== 308) {
      method = 'GET';
      body = undefined;
      delete headers['Content-Type'];
    }
    url = next.href;
    response = await fetchImpl(url, { method, headers, body, redirect: 'manual' });
  }
  return { response, url };
}

/** Classeviva rifiuta il JSON vuoto `{}` ma accetta un corpo vuoto. */
const withoutEmptyJSON = (text) => (text.replace(/\s/g, '') === '{}' ? '' : text);

/** Corpo e tipo di una richiesta alle API nuove, che vogliono anche moduli e file oltre al JSON. */
async function siteBody(request) {
  const type = request.headers.get('Content-Type') || 'application/json';
  const bytes = await readBytes(request, SITE_BODY_LIMIT);
  return { type, body: /json/i.test(type) ? withoutEmptyJSON(new TextDecoder().decode(bytes)) : bytes };
}

/**
 * Accesso al sito per la versione web: `{ uid, pwd, ident }` → `{ loggedIn, session }`. La sessione (i
 * cookie) la tiene l'app e la rimanda in `X-BCW-Session`: qui non si salva nulla.
 */
async function proxyLogin(request, fetchImpl) {
  const input = await request.json().catch(() => null);
  if (typeof input?.uid !== 'string' || typeof input?.pwd !== 'string') return [400, { message: 'Richiesta non valida' }];
  const { auth, jar } = await siteLogin(fetchImpl, {
    username: input.uid, password: input.pwd, ident: typeof input.ident === 'string' ? input.ident : null, signal: AbortSignal.timeout(20_000),
  });
  if (!auth) return [502, { message: 'Risposta inattesa dal sito di Classeviva.' }];
  const loggedIn = auth.loggedIn === true;
  return [200, { loggedIn, session: loggedIn ? cookieHeader(jar) : null }];
}

/** Stesso comportamento di `proxy/cloudflare-worker.js` di BCW-web. */
export async function proxy(request, env, fetchImpl, pathname = new URL(request.url).pathname) {
  const marks = { ...corsHeaders(request, env), 'X-BCW-Proxy': '1' };
  const failure = (status, message) => json({ message }, status, marks);
  if (PING.test(pathname)) return json({ ok: true }, 200, { ...marks, 'X-BCW-API': '1' });
  if (SITE_LOGIN.test(pathname)) {
    if (request.method !== 'POST') return failure(405, 'Metodo non consentito');
    try {
      const [status, data] = await proxyLogin(request, fetchImpl);
      return json(data, status, marks);
    } catch {
      return failure(502, 'Impossibile contattare Classeviva.');
    }
  }
  const target = upstream(pathname);
  if (!target) return failure(404, 'Percorso non valido');
  if (!target.methods.includes(request.method)) return failure(405, 'Metodo non consentito');

  const token = request.headers.get('Z-Auth-Token');
  const session = target.site ? request.headers.get('X-BCW-Session') : null;
  const headers = session
    ? { 'User-Agent': USER_AGENT, Accept: 'application/json', Cookie: session }
    : { ...CLASSEVIVA_HEADERS, ...(token && { 'Z-Auth-Token': token }) };
  try {
    let body;
    if (request.method !== 'GET' && target.site) {
      ({ type: headers['Content-Type'], body } = await siteBody(request));
    } else if (request.method === 'POST') {
      body = withoutEmptyJSON(await request.text());
      headers['Content-Type'] = 'application/json';
    }
    const { response, url } = await fetchUpstream(fetchImpl, target.url, { method: request.method, headers, body, site: target.site });
    const out = new Headers({ ...marks, 'Cache-Control': 'no-store' });
    for (const name of ['Content-Type', 'Content-Disposition']) {
      const value = response.headers.get(name);
      if (value) out.set(name, value);
    }
    if (session) {
      // Il sito può rinnovare i cookie: l'app deve usare quelli nuovi.
      const jar = parseCookies(session);
      if (url === target.url) storeCookies(jar, response.headers);
      out.set('X-BCW-Session', cookieHeader(jar));
    }
    return new Response(response.body, { status: response.status, headers: out });
  } catch (error) {
    if (error instanceof HttpError) return failure(error.status, error.message);
    return failure(502, 'Impossibile contattare Classeviva.');
  }
}
