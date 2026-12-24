// Acquisti di Google Play: Google Play Developer API con un account di servizio.
// https://developers.google.com/android-publisher

import { importPrivateKey, signJWS } from './jws.js';
import { HttpError } from './http.js';
import { invalidPurchase, storeFailure, storeFetch, storeUnavailable } from './stores.js';

const STORE = 'Google Play';
const API = 'https://androidpublisher.googleapis.com/androidpublisher/v3/applications';
const TOKEN_URL = 'https://oauth2.googleapis.com/token';
const SCOPE = 'https://www.googleapis.com/auth/androidpublisher';

const packageName = (env) => env.GOOGLE_PACKAGE_NAME || 'com.bcw.classeviva';
const productID = (env) => env.GOOGLE_PRODUCT_ID || 'bcw_plus';

export const googleConfigured = (env) => Boolean(env.GOOGLE_SERVICE_ACCOUNT);

function serviceAccount(env) {
  try {
    const account = JSON.parse(env.GOOGLE_SERVICE_ACCOUNT);
    if (account.client_email && account.private_key) return account;
  } catch { /* spiegato sotto */ }
  throw new Error('GOOGLE_SERVICE_ACCOUNT deve essere il file JSON della chiave dell\'account di servizio.');
}

async function accessToken(ctx) {
  const account = serviceAccount(ctx.env);
  const iat = Math.floor(ctx.now / 1000);
  const assertion = await signJWS(
    { alg: 'RS256', typ: 'JWT' },
    { iss: account.client_email, scope: SCOPE, aud: TOKEN_URL, iat, exp: iat + 60 * 60 },
    await importPrivateKey(account.private_key, 'RS256'),
  );
  const response = await storeFetch(ctx, STORE, TOKEN_URL, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: new URLSearchParams({ grant_type: 'urn:ietf:params:oauth:grant-type:jwt-bearer', assertion }).toString(),
  });
  if (!response.ok) throw await storeFailure(STORE, response);
  const body = await response.json().catch(() => null);
  if (!body?.access_token) throw storeUnavailable(STORE);
  return body.access_token;
}

async function get(ctx, path, token) {
  const url = `${API}/${encodeURIComponent(packageName(ctx.env))}${path}`;
  return storeFetch(ctx, STORE, url, { headers: { Authorization: `Bearer ${token}` } });
}

/** Stato attuale di un acquisto secondo Google: `{ externalID, purchasedAt, revokedAt, test }`. */
export async function fetchGooglePurchase(ctx, purchaseToken) {
  if (typeof purchaseToken !== 'string' || !/^[\w.-]{10,1000}$/.test(purchaseToken)) throw invalidPurchase();
  const response = await get(ctx, `/purchases/productsv2/tokens/${encodeURIComponent(purchaseToken)}`, await accessToken(ctx));
  if ([400, 404, 410].includes(response.status)) throw invalidPurchase();
  if (!response.ok) throw await storeFailure(STORE, response);
  const purchase = await response.json().catch(() => null);
  if (!purchase) throw storeUnavailable(STORE);
  if (!purchase.productLineItem?.some((item) => item.productId === productID(ctx.env))) throw invalidPurchase();
  const state = purchase.purchaseStateContext?.purchaseState;
  if (state === 'PENDING') {
    throw new HttpError(409, 'purchase_pending', 'Il pagamento su Google Play non è ancora completo. Riprova quando Google lo conferma.');
  }
  if (state !== 'PURCHASED' && state !== 'CANCELLED') throw invalidPurchase();
  return {
    externalID: purchaseToken,
    purchasedAt: Date.parse(purchase.purchaseCompletionTime) || ctx.now,
    revokedAt: state === 'CANCELLED' ? ctx.now : null,
    test: Boolean(purchase.testPurchaseContext),
  };
}

/**
 * Acquisti annullati, rimborsati o contestati negli ultimi 30 giorni (il massimo che Google
 * conserva): `[{ externalID, revokedAt }]`.
 */
export async function fetchVoidedPurchases(ctx) {
  const token = await accessToken(ctx);
  const out = [];
  let page = null;
  do {
    const query = new URLSearchParams({ maxResults: '1000', ...(page && { token: page }) });
    const response = await get(ctx, `/purchases/voidedpurchases?${query}`, token);
    if (!response.ok) throw await storeFailure(STORE, response);
    const body = await response.json();
    for (const item of body.voidedPurchases ?? []) {
      out.push({ externalID: item.purchaseToken, revokedAt: Number(item.voidedTimeMillis) || ctx.now });
    }
    page = body.tokenPagination?.nextPageToken;
  } while (page);
  return out;
}
