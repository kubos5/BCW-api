// Acquisti dell'App Store: transazioni firmate da StoreKit 2, App Store Server API e avvisi
// dei rimborsi (App Store Server Notifications V2).
// https://developer.apple.com/documentation/appstoreserverapi

import { decodeJWS, importPrivateKey, signJWS, verifyES256 } from './jws.js';
import { verifyChain } from './certificates.js';
import { invalidPurchase, storeFailure, storeFetch, storeUnavailable } from './stores.js';

const STORE = 'l\'App Store';
const HOSTS = {
  Production: 'https://api.storekit.apple.com',
  Sandbox: 'https://api.storekit-sandbox.apple.com',
};
/** Differenza accettata tra l'orologio di Apple e quello del server. */
const CLOCK_SKEW = 5 * 60 * 1000;

const bundleID = (env) => env.APPLE_BUNDLE_ID || 'com.bcw-classeviva.app';
const productID = (env) => env.APPLE_PRODUCT_ID || 'com.bcw_classeviva.app.plus';

export const appleConfigured = (env) => Boolean(env.APPLE_KEY_ID && env.APPLE_ISSUER_ID && env.APPLE_PRIVATE_KEY);

/** Contenuto di un JWS firmato da Apple; `null` se la firma o i certificati non tornano. */
async function verifiedPayload(ctx, token) {
  const jws = decodeJWS(token);
  const signedAt = jws?.payload.signedDate;
  if (jws?.header.alg !== 'ES256' || !Number.isFinite(signedAt) || signedAt > ctx.now + CLOCK_SKEW) return null;
  const key = verifyChain(jws.header.x5c, { root: ctx.appleRoot, signedAt });
  return key && await verifyES256(jws, key) ? jws.payload : null;
}

async function authorization({ env, now }) {
  const iat = Math.floor(now / 1000);
  const key = await importPrivateKey(env.APPLE_PRIVATE_KEY, 'ES256');
  const token = await signJWS(
    { alg: 'ES256', kid: env.APPLE_KEY_ID, typ: 'JWT' },
    { iss: env.APPLE_ISSUER_ID, iat, exp: iat + 5 * 60, aud: 'appstoreconnect-v1', bid: bundleID(env) },
    key,
  );
  return `Bearer ${token}`;
}

/**
 * Stato attuale di una transazione secondo Apple: `{ externalID, purchasedAt, revokedAt, test }`.
 * La firma della risposta non si ricontrolla: arriva da Apple su HTTPS.
 */
export async function fetchAppleTransaction(ctx, transactionID, environment) {
  const url = `${HOSTS[environment]}/inApps/v1/transactions/${encodeURIComponent(transactionID)}`;
  const response = await storeFetch(ctx, STORE, url, { headers: { Authorization: await authorization(ctx) } });
  if (response.status === 400 || response.status === 404) throw invalidPurchase();
  if (!response.ok) throw await storeFailure(STORE, response);
  const body = await response.json().catch(() => null);
  const transaction = decodeJWS(body?.signedTransactionInfo)?.payload;
  if (!transaction) throw storeUnavailable(STORE);
  if (transaction.bundleId !== bundleID(ctx.env) || transaction.productId !== productID(ctx.env)) throw invalidPurchase();
  return {
    externalID: String(transaction.originalTransactionId),
    purchasedAt: transaction.originalPurchaseDate ?? transaction.purchaseDate,
    revokedAt: transaction.revocationDate ?? null,
    test: environment !== 'Production',
  };
}

/**
 * Acquisto inviato dall'app (`jwsRepresentation` di StoreKit 2). La firma prova che chi lo invia
 * ha davvero la transazione (il solo codice si potrebbe indovinare), poi conta lo stato attuale.
 */
export async function checkAppleTransaction(ctx, signedTransaction) {
  const transaction = await verifiedPayload(ctx, signedTransaction);
  if (!transaction || !Object.hasOwn(HOSTS, transaction.environment)) throw invalidPurchase();
  if (transaction.bundleId !== bundleID(ctx.env) || transaction.productId !== productID(ctx.env)) throw invalidPurchase();
  return fetchAppleTransaction(ctx, transaction.transactionId, transaction.environment);
}

const REVOCATION_TYPES = new Set(['REFUND', 'REFUND_REVERSED', 'REVOKE']);

/**
 * Transazione di cui parla un avviso di Apple (`signedPayload`): `{ externalID, environment }`,
 * `null` se non riguarda un rimborso di BCW+. `undefined` se l'avviso non è firmato da Apple.
 */
export async function appleNotification(ctx, signedPayload) {
  const payload = await verifiedPayload(ctx, signedPayload);
  if (!payload) return undefined;
  const { notificationType, data } = payload;
  if (!REVOCATION_TYPES.has(notificationType) || data?.bundleId !== bundleID(ctx.env)) return null;
  // Già coperta dalla firma dell'avviso.
  const transaction = decodeJWS(data.signedTransactionInfo)?.payload;
  if (transaction?.productId !== productID(ctx.env) || !Object.hasOwn(HOSTS, data.environment)) return null;
  return { externalID: String(transaction.originalTransactionId), environment: data.environment };
}
