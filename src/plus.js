// BCW+: acquisti dei tre negozi legati a un account BCW, conferma firmata per app e sito,
// pagamento sul web, recupero e avvisi dei rimborsi.
//
// Chi compra nell'app non ha bisogno di nulla di tutto questo: l'app controlla da sé il suo
// negozio. Il server serve a portare BCW+ su altri dispositivi e sul web.

import { HttpError, badRequest, json, readJSON, readText } from './http.js';
import { DAY, attemptStatement, attemptsCount, authenticate, tooManyAttempts } from './auth.js';
import { classevivaIdentity } from './classeviva.js';
import { importPrivateKey, keyThumbprint, signJWS } from './jws.js';
import { appleConfigured, appleNotification, checkAppleTransaction, fetchAppleTransaction } from './apple.js';
import { fetchGooglePurchase, fetchVoidedPurchases, googleConfigured } from './google.js';
import { createCheckout, stripeChange, stripeConfigured, verifiedStripeEvent } from './stripe.js';

export const PLUS_PRODUCT = 'bcw_plus';

/** Le app rinnovano la conferma al massimo una volta al giorno: la durata copre chi resta offline. */
const CONFIRMATION_DAYS = 90;
/** Gli acquisti di prova (Sandbox, TestFlight, tester di Google) valgono pochi giorni. */
const TEST_DAYS = 7;
/** Dopo quanto si richiede al negozio lo stato di un acquisto, se nel frattempo un avviso si è perso. */
const RECHECK_AFTER = 7 * DAY;
const ATTEMPTS = { perUser: 20, window: 60 * 60 * 1000 };
const WEBHOOK_LIMIT = 512 * 1024;

const STORES = {
  app_store: { name: 'App Store', configured: appleConfigured },
  google_play: { name: 'Google Play', configured: googleConfigured },
  web: { name: 'web', configured: stripeConfigured },
};

const signingConfigured = (env) => Boolean(env.PLUS_SIGNING_KEY);
const storeConfigured = (env, source) => signingConfigured(env) && STORES[source].configured(env);

/** Cosa sa fare questo server, per `GET /`: un server proprio di solito non ha le chiavi di BCW+. */
export function plusInfo(env) {
  return {
    available: signingConfigured(env),
    stores: Object.keys(STORES).filter((source) => storeConfigured(env, source)),
  };
}

const unavailable = (message = 'Questo server BCW non gestisce BCW+.') => new HttpError(501, 'plus_unavailable', message);

function requirePlus(env, source) {
  if (!signingConfigured(env)) throw unavailable();
  if (source && !storeConfigured(env, source)) {
    throw unavailable(source === 'web'
      ? 'Su questo server BCW non si può acquistare BCW+.'
      : `Questo server BCW non può controllare gli acquisti fatti su ${STORES[source].name}.`);
  }
}

async function countAttempt(ctx, userID) {
  const key = `plus:${userID}`;
  if (await attemptsCount(ctx.db, key, ATTEMPTS.window, ctx.now) >= ATTEMPTS.perUser) throw tooManyAttempts();
  await attemptStatement(ctx.db, key, ATTEMPTS.window, ctx.now).run();
}

// MARK: - Conferma firmata

let signer = null;

/** Chiave della firma e suo identificativo (`kid`), ricavato dalla chiave pubblica. */
function signingKey(secret) {
  if (signer?.secret !== secret) {
    const value = importPrivateKey(secret, 'ES256', true)
      .then(async (key) => ({ key, kid: await keyThumbprint(await crypto.subtle.exportKey('jwk', key)) }))
      .catch((error) => {
        throw new Error('PLUS_SIGNING_KEY non è una chiave P-256 valida (npm run plus:keys).', { cause: error });
      });
    signer = { secret, value };
  }
  return signer.value;
}

/**
 * Conferma che le app controllano da sole, anche offline, con la chiave pubblica che contengono.
 * Dice solo quale account BCW ha BCW+ e fino a quando fidarsi.
 */
async function signConfirmation(ctx, userID, { expiresAt, test }) {
  const { key, kid } = await signingKey(ctx.env.PLUS_SIGNING_KEY);
  return signJWS({ alg: 'ES256', typ: 'JWT', kid }, {
    iss: 'bcw-api',
    sub: userID,
    product: PLUS_PRODUCT,
    iat: Math.floor(ctx.now / 1000),
    exp: Math.floor(expiresAt / 1000),
    ...(test && { test: true }),
  }, key);
}

// MARK: - Acquisti

/** Fino a quando vale un acquisto: `Infinity` se per sempre, `0` se è stato rimborsato. */
function validUntil(row) {
  if (row.revoked_at != null) return 0;
  return row.test ? row.created_at + TEST_DAYS * DAY : Infinity;
}

async function purchasesOf(db, userID) {
  const { results } = await db.prepare('SELECT * FROM plus_purchases WHERE user_id = ? ORDER BY purchased_at').bind(userID).all();
  return results;
}

function markRevoked(ctx, { source, externalID, revokedAt, reason }) {
  return ctx.db.prepare(`UPDATE plus_purchases SET revoked_at = ?, revoked_reason = ?, checked_at = ?
    WHERE source = ? AND external_id = ?`).bind(revokedAt, revokedAt == null ? null : reason, ctx.now, source, externalID);
}

const fetchPurchase = (ctx, row) => (row.source === 'app_store'
  ? fetchAppleTransaction(ctx, row.external_id, row.test ? 'Sandbox' : 'Production')
  : fetchGooglePurchase(ctx, row.external_id));

/** Richiede al negozio gli acquisti non controllati da tempo. Se non risponde resta tutto com'è. */
async function recheck(ctx, rows) {
  const stale = rows.filter((row) => row.source !== 'web' && validUntil(row) > ctx.now
    && ctx.now - row.checked_at > RECHECK_AFTER && storeConfigured(ctx.env, row.source));
  if (!stale.length) return rows;
  await Promise.all(stale.map(async (row) => {
    try {
      const { revokedAt } = await fetchPurchase(ctx, row);
      await markRevoked(ctx, { source: row.source, externalID: row.external_id, revokedAt, reason: 'store' }).run();
    } catch (error) {
      console.error('Acquisto di BCW+ non ricontrollato', row.source, error?.message);
    }
  }));
  return purchasesOf(ctx.db, rows[0].user_id);
}

const publicPurchase = (row) => ({
  source: row.source,
  purchasedAt: row.purchased_at,
  linkedAt: row.linked_at,
  revokedAt: row.revoked_at,
  test: Boolean(row.test),
});

/** Stato di BCW+ di un account: quello che ricevono app e sito. */
async function plusStatus(ctx, user) {
  const rows = await recheck(ctx, await purchasesOf(ctx.db, user.id));
  const purchases = rows.map(publicPurchase);
  const best = rows.reduce((a, b) => (a && validUntil(a) >= validUntil(b) ? a : b), null);
  if (!best || validUntil(best) <= ctx.now) return { active: false, confirmation: null, expiresAt: null, purchases };
  const expiresAt = Math.min(validUntil(best), ctx.now + CONFIRMATION_DAYS * DAY);
  const confirmation = await signConfirmation(ctx, user.id, { expiresAt, test: best.test });
  return { active: true, confirmation, expiresAt, purchases };
}

async function getPlus(ctx) {
  const { user } = await authenticate(ctx);
  requirePlus(ctx.env);
  return json(await plusStatus(ctx, user));
}

const refunded = () => new HttpError(409, 'purchase_refunded', 'Questo acquisto di BCW+ è stato rimborsato.');

/**
 * Abbina all'account BCW un acquisto fatto nell'app. Un acquisto vale per un account alla volta:
 * se è già di un altro, serve la conferma di chi lo sta spostando (`move`).
 */
async function linkPurchase(ctx) {
  const { user } = await authenticate(ctx);
  const body = await readJSON(ctx.request, 64 * 1024);
  const { source } = body;
  if (source !== 'app_store' && source !== 'google_play') throw badRequest('Negozio sconosciuto.');
  requirePlus(ctx.env, source);
  await countAttempt(ctx, user.id);
  const purchase = source === 'app_store'
    ? await checkAppleTransaction(ctx, body.transaction)
    : await fetchGooglePurchase(ctx, body.purchaseToken);
  const { externalID, purchasedAt, revokedAt, test } = purchase;
  const { db, now } = ctx;
  const existing = await db.prepare(`SELECT p.*, u.username FROM plus_purchases p LEFT JOIN users u ON u.id = p.user_id
    WHERE p.source = ? AND p.external_id = ?`).bind(source, externalID).first();
  if (revokedAt != null) {
    if (existing) await markRevoked(ctx, { source, externalID, revokedAt, reason: 'store' }).run();
    throw refunded();
  }
  // Google considera acquistato anche un ordine rimborsato senza revoca: vale ciò che ha detto
  // l'elenco dei rimborsi. Apple invece dice sempre lo stato attuale.
  if (source === 'google_play' && existing?.revoked_at != null) throw refunded();
  if (existing?.test && existing.created_at + TEST_DAYS * DAY <= now) {
    throw new HttpError(409, 'test_purchase_expired', `Gli acquisti di prova valgono ${TEST_DAYS} giorni dal primo abbinamento.`);
  }

  const elsewhere = existing?.user_id && existing.user_id !== user.id;
  if (elsewhere && body.move !== true) throw linkedElsewhere(existing.username);
  // `linked_at` cambia solo quando cambia l'account. La condizione ripete il controllo appena
  // fatto: due abbinamenti nello stesso istante non si scavalcano senza conferma.
  const result = await db.prepare(`INSERT INTO plus_purchases
      (source, external_id, user_id, test, purchased_at, created_at, linked_at, checked_at)
    VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?6, ?6)
    ON CONFLICT(source, external_id) DO UPDATE SET
      linked_at = CASE WHEN user_id IS excluded.user_id THEN linked_at ELSE excluded.linked_at END,
      user_id = excluded.user_id, checked_at = excluded.checked_at, revoked_at = NULL, revoked_reason = NULL
    WHERE user_id IS NULL OR user_id = excluded.user_id OR user_id = ?7`)
    .bind(source, externalID, user.id, test ? 1 : 0, purchasedAt, now, elsewhere ? existing.user_id : null).run();
  if (!result.meta?.changes) throw linkedElsewhere();
  return json(await plusStatus(ctx, user), existing ? 200 : 201);
}

const linkedElsewhere = (username) => new HttpError(
  409, 'purchase_linked_elsewhere',
  'Questo acquisto di BCW+ è abbinato a un altro account BCW. Spostandolo, l\'altro account perde BCW+.',
  username ? { username } : {},
);

// MARK: - Pagamento sul web

async function openCheckout(ctx) {
  const { user } = await authenticate(ctx);
  requirePlus(ctx.env, 'web');
  const rows = await purchasesOf(ctx.db, user.id);
  if (rows.some((row) => validUntil(row) === Infinity)) {
    throw new HttpError(409, 'already_purchased', 'Questo account BCW ha già BCW+.');
  }
  await countAttempt(ctx, user.id);
  const paid = rows.filter((row) => row.source === 'web').length;
  return json({ url: await createCheckout(ctx, user.id, paid) }, 201);
}

/**
 * Avvisi di Stripe. Possono arrivare più volte e in disordine: un rimborso o una contestazione
 * arrivati prima del pagamento creano già la riga, e il pagamento non la riattiva.
 */
async function stripeWebhook(ctx) {
  requirePlus(ctx.env, 'web');
  const text = await readText(ctx.request, WEBHOOK_LIMIT);
  const event = await verifiedStripeEvent(ctx, ctx.request.headers.get('Stripe-Signature'), text);
  if (!event) throw badRequest('Firma di Stripe non valida.');
  const change = stripeChange(event);
  if (!change) return json({ received: true });
  const { db, now } = ctx;
  const { externalID, userID, at, test } = change;
  // L'account può essere stato eliminato durante il pagamento: l'acquisto resta senza proprietario.
  const insert = (revokedAt, reason, onConflict) => db.prepare(`INSERT INTO plus_purchases
      (source, external_id, user_id, test, purchased_at, created_at, linked_at, checked_at, revoked_at, revoked_reason)
    VALUES ('web', ?1, (SELECT id FROM users WHERE id = ?2), ?3, ?4, ?5, ?5, ?5, ?6, ?7)
    ON CONFLICT(source, external_id) ${onConflict}`)
    .bind(externalID, userID, test ? 1 : 0, at, now, revokedAt, reason);
  switch (change.change) {
    case 'paid':
      // Se la riga c'è già resta com'è: qui arriva solo il proprietario, che una contestazione non dice.
      await insert(null, null, `DO UPDATE SET user_id = excluded.user_id, purchased_at = excluded.purchased_at,
        linked_at = excluded.linked_at WHERE user_id IS NULL AND excluded.user_id IS NOT NULL`).run();
      break;
    case 'refunded':
      if (change.ours) {
        await insert(at, 'refund', `DO UPDATE SET revoked_at = excluded.revoked_at, revoked_reason = 'refund',
          user_id = COALESCE(user_id, excluded.user_id), checked_at = excluded.checked_at`).run();
      } else {
        await markRevoked(ctx, { source: 'web', externalID, revokedAt: at, reason: 'refund' }).run();
      }
      break;
    case 'disputed':
      // Non dice di quale prodotto né di chi è il pagamento: se la riga non c'è si crea senza proprietario.
      await insert(at, 'dispute', `DO UPDATE SET revoked_at = excluded.revoked_at, revoked_reason = 'dispute',
        checked_at = excluded.checked_at WHERE revoked_at IS NULL`).run();
      break;
    case 'dispute_won':
      await db.prepare(`UPDATE plus_purchases SET revoked_at = NULL, revoked_reason = NULL, checked_at = ?
        WHERE source = 'web' AND external_id = ? AND revoked_reason = 'dispute'`).bind(now, externalID).run();
      break;
  }
  return json({ received: true });
}

// MARK: - Rimborsi dei negozi

/** Avvisi di Apple: dicono solo quale acquisto ricontrollare, lo stato si chiede ad Apple. */
async function appleWebhook(ctx) {
  requirePlus(ctx.env, 'app_store');
  const body = await readJSON(ctx.request, WEBHOOK_LIMIT);
  const notification = await appleNotification(ctx, body.signedPayload);
  if (notification === undefined) throw badRequest('Firma di Apple non valida.');
  if (notification) {
    const { externalID, environment } = notification;
    const row = await ctx.db.prepare('SELECT external_id FROM plus_purchases WHERE source = ? AND external_id = ?')
      .bind('app_store', externalID).first();
    if (row) {
      const { revokedAt } = await fetchAppleTransaction(ctx, externalID, environment);
      await markRevoked(ctx, { source: 'app_store', externalID, revokedAt, reason: 'store' }).run();
    }
  }
  return json({ received: true });
}

/**
 * Lavoro quotidiano: toglie BCW+ agli acquisti che Google ha annullato o rimborsato.
 * Restituisce quanti.
 */
export async function checkVoidedPurchases({ env, now, fetch }) {
  if (!storeConfigured(env, 'google_play')) return 0;
  const ctx = { env, now, fetch, db: env.DB };
  const voided = new Map((await fetchVoidedPurchases(ctx)).map((item) => [item.externalID, item]));
  const tokens = [...voided.keys()];
  const statements = [];
  // D1 accetta al massimo 100 parametri per query.
  for (let i = 0; i < tokens.length; i += 90) {
    const part = tokens.slice(i, i + 90);
    const { results } = await env.DB.prepare(`SELECT external_id FROM plus_purchases WHERE source = 'google_play'
      AND revoked_at IS NULL AND external_id IN (${part.map(() => '?').join(', ')})`).bind(...part).all();
    for (const row of results) {
      statements.push(markRevoked(ctx, { source: 'google_play', reason: 'store', ...voided.get(row.external_id) }));
    }
  }
  if (statements.length) await env.DB.batch(statements);
  return statements.length;
}

// MARK: - Recupero

/**
 * Sposta BCW+ da un account BCW a cui non si riesce più ad accedere. La prova è un profilo
 * Classeviva abbinato a quell'account. Passa solo BCW+: né la password né i dati dell'altro
 * account. Senza `from` risponde con gli account tra cui scegliere.
 */
async function recoverPlus(ctx) {
  const { user } = await authenticate(ctx);
  requirePlus(ctx.env);
  const body = await readJSON(ctx.request);
  await countAttempt(ctx, user.id);
  const ident = await classevivaIdentity(ctx);
  const { results } = await ctx.db.prepare(`SELECT p.*, u.username FROM plus_purchases p
    JOIN users u ON u.id = p.user_id JOIN accounts a ON a.user_id = p.user_id
    WHERE a.ident = ? AND p.user_id != ? ORDER BY u.username`).bind(ident, user.id).all();
  const valid = results.filter((row) => validUntil(row) > ctx.now);
  if (!valid.length) {
    throw new HttpError(404, 'plus_not_found', 'Nessun altro account BCW abbinato a questo profilo di Classeviva ha BCW+.');
  }
  const from = typeof body.from === 'string' ? body.from.trim().toLowerCase() : null;
  const chosen = valid.filter((row) => row.username === from);
  if (!chosen.length) {
    throw new HttpError(409, 'needs_account_choice', 'Scegli l\'account BCW da cui spostare BCW+.', {
      accounts: [...new Set(valid.map((row) => row.username))].map((username) => ({ username })),
    });
  }
  await ctx.db.batch(chosen.map((row) => ctx.db.prepare(`UPDATE plus_purchases SET user_id = ?, linked_at = ?
    WHERE source = ? AND external_id = ? AND user_id = ?`).bind(user.id, ctx.now, row.source, row.external_id, row.user_id)));
  return json(await plusStatus(ctx, user));
}

/** Eliminando un account BCW i suoi acquisti restano, senza proprietario. */
export const detachPurchases = (db, userID) => db.prepare('UPDATE plus_purchases SET user_id = NULL WHERE user_id = ?').bind(userID);

export const plusRoutes = [
  ['GET', /^\/plus$/, getPlus],
  ['POST', /^\/plus\/purchases$/, linkPurchase],
  ['POST', /^\/plus\/checkout$/, openCheckout],
  ['POST', /^\/plus\/recover$/, recoverPlus],
  ['POST', /^\/webhooks\/stripe$/, stripeWebhook],
  ['POST', /^\/webhooks\/apple$/, appleWebhook],
];
