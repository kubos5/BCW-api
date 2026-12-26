// Sito di Classeviva: le API nuove (`rest/w1`), le stesse che usa web.spaggiari.eu, documentate in
// https://github.com/open-viva/endpoints. Si entra con un modulo (`AuthApi4.php`) e la sessione è nei
// cookie, non in un token. Qui ci sono l'accesso, i cookie e il profilo di una sessione.

export const SITE = 'https://web.spaggiari.eu';
export const SITE_BASE = `${SITE}/rest/w1`;
const SITE_AUTH = `${SITE}/auth-p7/app/default/AuthApi4.php`;

/**
 * Lo stesso User-Agent delle API vecchie: con quello di un browser il CDN di Classeviva può rispondere
 * 403 a un server (verificato a dicembre 2026), con quello dell'app no.
 */
export const USER_AGENT = 'CVVS/std/4.2.3 Android/12';

// MARK: - Cookie

function setCookies(headers) {
  if (typeof headers.getSetCookie === 'function') return headers.getSetCookie();
  const raw = headers.get('Set-Cookie');
  return raw ? raw.split(/,(?=\s*[^;,=\s]+=)/) : [];
}

/** Aggiunge a `jar` (nome → valore) i cookie di una risposta e toglie quelli cancellati. */
export function storeCookies(jar, headers) {
  for (const line of setCookies(headers)) {
    const [pair, ...attributes] = line.split(';');
    const index = pair.indexOf('=');
    if (index <= 0) continue;
    const name = pair.slice(0, index).trim();
    const value = pair.slice(index + 1).trim();
    const expired = value === '' || value === 'deleted' || attributes.some((a) => /^\s*max-age\s*=\s*(0|-)/i.test(a));
    if (expired) jar.delete(name);
    else jar.set(name, value);
  }
}

export const cookieHeader = (jar) => [...jar].map(([name, value]) => `${name}=${value}`).join('; ');

export function parseCookies(header) {
  const jar = new Map();
  for (const part of String(header ?? '').split(';')) {
    const index = part.indexOf('=');
    if (index > 0) jar.set(part.slice(0, index).trim(), part.slice(index + 1).trim());
  }
  return jar;
}

/** Il sito può non mandare un `PHPSESSID` nuovo a chi non ne ha uno: come il browser, si parte con un codice proprio. */
function newJar() {
  const id = [...crypto.getRandomValues(new Uint8Array(16))].map((b) => b.toString(16).padStart(2, '0')).join('');
  return new Map([['webrole', 'gen'], ['PHPSESSID', id]]);
}

// MARK: - Accesso

async function authenticate(fetchImpl, jar, action, fields, signal) {
  const response = await fetchImpl(`${SITE_AUTH}?a=${action}`, {
    method: 'POST',
    headers: {
      'User-Agent': USER_AGENT,
      Accept: 'application/json',
      'Content-Type': 'application/x-www-form-urlencoded; charset=UTF-8',
      Cookie: cookieHeader(jar),
    },
    body: new URLSearchParams(fields).toString(),
    redirect: 'manual',
    signal,
  });
  storeCookies(jar, response.headers);
  const body = await response.json().catch(() => null);
  const auth = body?.data?.auth;
  return auth && typeof auth === 'object' ? auth : null;
}

/**
 * Entra nel sito con le credenziali. Con più profili (`verified` senza `loggedIn`) sceglie `ident`,
 * se c'è. Restituisce `{ auth, jar }`; `auth` è `null` se la risposta non è quella attesa (es. una
 * pagina di errore del CDN).
 */
export async function siteLogin(fetchImpl, { username, password, ident, signal }) {
  const jar = newJar();
  let auth = await authenticate(fetchImpl, jar, 'aLoginPwd', { cid: '', uid: username, pwd: password, pin: '', target: '' }, signal);
  if (auth && auth.loggedIn !== true && auth.verified === true && ident) {
    auth = await authenticate(fetchImpl, jar, 'aLoginSam', { uid: ident }, signal);
  }
  return { auth, jar };
}

// MARK: - Profilo

/** "S1234567X" è il profilo `type` S con numero 1234567? Nelle API nuove il numero è spesso un intero. */
export function isProfile(ident, type, id) {
  const match = /^([A-Z])(\d+)[A-Z]?$/.exec(String(ident ?? '').trim().toUpperCase());
  return !!match && match[1] === String(type ?? '').trim().toUpperCase() && Number(match[2]) === Number(id);
}

/** GET su `rest/w1` con la sessione (`jar`) o con un token: `{ status, body }`, `body` `null` se non è JSON. */
export async function siteGet(fetchImpl, path, { jar, token, signal }) {
  const response = await fetchImpl(`${SITE_BASE}${path}`, {
    headers: {
      'User-Agent': USER_AGENT,
      Accept: 'application/json',
      ...(token ? { 'Z-Auth-Token': token, 'Z-Dev-Apikey': 'Tg1NWEwNGIgIC0K' } : { Cookie: cookieHeader(jar) }),
    },
    redirect: 'manual',
    signal,
  });
  const body = await response.json().catch(() => null);
  return { status: response.status, body: body && typeof body === 'object' ? body : null };
}
