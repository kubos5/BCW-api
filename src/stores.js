// Errori comuni ai negozi da cui può arrivare BCW+ (App Store, Google Play, Stripe).

import { HttpError } from './http.js';

export const invalidPurchase = (message = 'Questo acquisto di BCW+ non è valido.') => new HttpError(422, 'invalid_purchase', message);

export const storeUnavailable = (store) => new HttpError(502, 'store_unavailable', `Impossibile contattare ${store}. Riprova tra poco.`);

/** Richiesta a un negozio: gli errori di rete diventano `store_unavailable`. */
export async function storeFetch(ctx, store, url, init = {}) {
  try {
    return await ctx.fetch(url, { ...init, signal: AbortSignal.timeout(10_000) });
  } catch {
    throw storeUnavailable(store);
  }
}

/** Risposta che non dipende dall'acquisto (chiavi sbagliate, limiti, guasti): resta nei log del server. */
export async function storeFailure(store, response) {
  const text = await response.text().catch(() => '');
  console.error(`${store} ha risposto ${response.status}`, text.slice(0, 500));
  return storeUnavailable(store);
}
