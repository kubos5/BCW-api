// Acquisto dal web: pagina di pagamento di Stripe (Managed Payments, quindi il venditore è
// Stripe) e avvisi dei pagamenti. https://docs.stripe.com/payments/managed-payments

import { equal, toHex } from './crypto.js';
import { storeFailure, storeFetch, storeUnavailable } from './stores.js';

const STORE = 'Stripe';
const API = 'https://api.stripe.com/v1';
const API_VERSION = '2025-03-31.basil';
/** Distingue i pagamenti di BCW+ da altri dello stesso account Stripe. */
const PRODUCT = 'bcw_plus';
const SIGNATURE_TOLERANCE = 5 * 60 * 1000;
const SESSION_WINDOW = 10 * 60;

const encoder = new TextEncoder();

export const stripeConfigured = (env) => Boolean(env.STRIPE_SECRET_KEY && env.STRIPE_WEBHOOK_SECRET && env.STRIPE_PRICE_ID);

const webURL = (env, result) => {
  const url = new URL(env.PLUS_WEB_URL || 'https://app.bcw.kubos5.com/');
  url.searchParams.set('plus', result);
  return url.href;
};

/**
 * Apre una pagina di pagamento per l'account BCW e ne restituisce l'indirizzo. Per dieci minuti
 * la stessa richiesta riapre la stessa pagina, così due tocchi non diventano due pagamenti.
 * `paid` è il numero di pagamenti già fatti dall'account: dopo un rimborso serve una pagina nuova,
 * perché quella di prima risulta completata.
 */
export async function createCheckout(ctx, userID, paid) {
  const { env } = ctx;
  const start = Math.floor(ctx.now / 1000 / SESSION_WINDOW) * SESSION_WINDOW;
  const body = new URLSearchParams({
    mode: 'payment',
    'managed_payments[enabled]': 'true',
    'line_items[0][price]': env.STRIPE_PRICE_ID,
    'line_items[0][quantity]': '1',
    client_reference_id: userID,
    'metadata[product]': PRODUCT,
    'metadata[user]': userID,
    // Copiati da Stripe sul pagamento: servono ai rimborsi.
    'payment_intent_data[metadata][product]': PRODUCT,
    'payment_intent_data[metadata][user]': userID,
    expires_at: String(start + 60 * 60),
    success_url: webURL(env, 'ok'),
    cancel_url: webURL(env, 'annullato'),
  });
  const response = await storeFetch(ctx, STORE, `${API}/checkout/sessions`, {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${env.STRIPE_SECRET_KEY}`,
      'Content-Type': 'application/x-www-form-urlencoded',
      'Stripe-Version': API_VERSION,
      'Idempotency-Key': `bcw-plus-${userID}-${paid}-${start}`,
    },
    body: body.toString(),
  });
  if (!response.ok) throw await storeFailure(STORE, response);
  const session = await response.json().catch(() => null);
  if (!session?.url) throw storeUnavailable(STORE);
  return session.url;
}

/** Evento di Stripe, `null` se la firma (`Stripe-Signature`) non è valida o è vecchia. */
export async function verifiedStripeEvent(ctx, header, text) {
  const fields = String(header ?? '').split(',').map((part) => part.trim().split('='));
  const timestamp = fields.find(([name]) => name === 't')?.[1];
  const signatures = fields.filter(([name]) => name === 'v1').map(([, value]) => value ?? '');
  if (!/^\d+$/.test(timestamp ?? '') || Math.abs(ctx.now - Number(timestamp) * 1000) > SIGNATURE_TOLERANCE) return null;
  const key = await crypto.subtle.importKey(
    'raw', encoder.encode(ctx.env.STRIPE_WEBHOOK_SECRET.trim()), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign'],
  );
  const expected = toHex(new Uint8Array(await crypto.subtle.sign('HMAC', key, encoder.encode(`${timestamp}.${text}`))));
  if (!signatures.some((signature) => equal(signature, expected))) return null;
  try { return JSON.parse(text); } catch { return null; }
}

const idOf = (value) => (typeof value === 'string' ? value : value?.id ?? null);

/**
 * Cosa cambia per BCW+ con un evento di Stripe: `{ change, externalID, userID, ours, at, test }`,
 * con `change` uguale a `paid`, `refunded`, `disputed` o `dispute_won`; `null` se non cambia nulla.
 * `ours` è vero se il pagamento è sicuramente di BCW+ (le contestazioni non lo dicono).
 */
export function stripeChange(event) {
  const object = event?.data?.object;
  if (!object) return null;
  const at = Number(event.created) * 1000;
  const test = event.livemode !== true;
  const ours = object.metadata?.product === PRODUCT;
  const userID = object.metadata?.user ?? null;
  switch (event.type) {
    case 'checkout.session.completed':
    case 'checkout.session.async_payment_succeeded':
      // Con i metodi di pagamento lenti la pagina si completa prima che arrivino i soldi.
      if (!ours || object.payment_status !== 'paid' || !object.payment_intent) return null;
      return { change: 'paid', externalID: idOf(object.payment_intent), userID, ours, at, test };
    case 'charge.refunded':
      // `refunded` è vero solo se il rimborso è totale.
      if (!object.refunded || !object.payment_intent) return null;
      return { change: 'refunded', externalID: idOf(object.payment_intent), userID, ours, at, test };
    case 'charge.dispute.created':
      // Gli stati `warning_…` sono richieste di informazioni: i soldi non sono ancora in discussione.
      if (!object.payment_intent || String(object.status).startsWith('warning_')) return null;
      return { change: 'disputed', externalID: idOf(object.payment_intent), userID, ours, at, test };
    case 'charge.dispute.closed':
      if (!object.payment_intent || object.status !== 'won') return null;
      return { change: 'dispute_won', externalID: idOf(object.payment_intent), userID, ours, at, test };
    default:
      return null;
  }
}
