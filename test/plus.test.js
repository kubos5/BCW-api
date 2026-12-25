// Prove di BCW+ con App Store, Google Play e Stripe finti.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash, createHmac, createPublicKey, generateKeyPairSync, verify } from 'node:crypto';
import { checkVoidedPurchases } from '../src/plus.js';
import { fakeApple } from './fake-apple.js';
import { registered, setup } from './support.js';

const DAY = 24 * 60 * 60 * 1000;
const START = 1_800_000_000_000;
const pem = (key) => key.export({ format: 'pem', type: 'pkcs8' });

const signing = generateKeyPairSync('ec', { namedCurve: 'P-256' });
const appleKey = generateKeyPairSync('ec', { namedCurve: 'P-256' });
const googleKey = generateKeyPairSync('rsa', { modulusLength: 2048 });
const apple = fakeApple();

const decode = (part) => JSON.parse(Buffer.from(part, 'base64url').toString());

/** Controlla la firma come farebbe un'app e restituisce il contenuto. */
function readJWS(token, publicKey, algorithm = 'ES256') {
  const [header, payload, signature] = token.split('.');
  const key = algorithm === 'ES256' ? { key: publicKey, dsaEncoding: 'ieee-p1363' } : publicKey;
  assert.ok(verify('sha256', Buffer.from(`${header}.${payload}`), key, Buffer.from(signature, 'base64url')), 'firma valida');
  return { header: decode(header), payload: decode(payload) };
}

const ENV = {
  PLUS_SIGNING_KEY: pem(signing.privateKey),
  APPLE_KEY_ID: 'CHIAVE', APPLE_ISSUER_ID: 'emittente', APPLE_PRIVATE_KEY: pem(appleKey.privateKey),
  GOOGLE_SERVICE_ACCOUNT: JSON.stringify({ client_email: 'bcw@esempio.test', private_key: pem(googleKey.privateKey) }),
  STRIPE_SECRET_KEY: 'chiave-finta', STRIPE_WEBHOOK_SECRET: 'segreto-finto', STRIPE_PRICE_ID: 'price_plus',
};

const transaction = (fields = {}) => ({
  transactionId: '1001', originalTransactionId: '1001', bundleId: 'com.bcw-classeviva.app',
  productId: 'com.bcw_classeviva.app.plus', type: 'Non-Consumable', environment: 'Production',
  purchaseDate: START - DAY, originalPurchaseDate: START - DAY, signedDate: START - 1000, ...fields,
});

const googlePurchase = (fields = {}) => ({
  productLineItem: [{ productId: 'bcw_plus' }], purchaseStateContext: { purchaseState: 'PURCHASED' },
  purchaseCompletionTime: '2027-01-10T10:00:00Z', ...fields,
});

function plusSetup({ env = {}, ...options } = {}) {
  // Stato dei negozi, che le prove cambiano.
  const shops = { apple: new Map(), google: new Map(), voided: [], checkouts: [], down: false, requests: [] };
  const stores = async (url, init = {}) => {
    const { hostname, pathname, searchParams } = new URL(url);
    if (!/apple\.com$|googleapis\.com$|stripe\.com$/.test(hostname)) return null;
    shops.requests.push(`${hostname}${pathname}`);
    if (shops.down) throw new TypeError('rete assente');
    const authorization = new Headers(init.headers).get('Authorization');
    if (hostname.endsWith('apple.com')) {
      const { header, payload } = readJWS(authorization.slice(7), appleKey.publicKey);
      assert.equal(header.kid, 'CHIAVE');
      assert.equal(payload.aud, 'appstoreconnect-v1');
      assert.equal(payload.bid, 'com.bcw-classeviva.app');
      const found = shops.apple.get(`${hostname.includes('sandbox') ? 'Sandbox' : 'Production'}:${pathname.split('/').at(-1)}`);
      if (!found) return Response.json({ errorCode: 4040010 }, { status: 404 });
      return Response.json({ signedTransactionInfo: apple.signJWS(found) });
    }
    if (hostname === 'oauth2.googleapis.com') {
      const { payload } = readJWS(new URLSearchParams(init.body).get('assertion'), googleKey.publicKey, 'RS256');
      assert.equal(payload.scope, 'https://www.googleapis.com/auth/androidpublisher');
      return Response.json({ access_token: 'accesso' });
    }
    if (hostname.endsWith('googleapis.com')) {
      assert.equal(authorization, 'Bearer accesso');
      if (pathname.endsWith('/voidedpurchases')) {
        const page = Number(searchParams.get('token') ?? 0);
        const next = page + 1 < shops.voided.length ? { tokenPagination: { nextPageToken: String(page + 1) } } : {};
        return Response.json({ voidedPurchases: shops.voided[page], ...next });
      }
      assert.match(pathname, /applications\/com\.bcw\.classeviva\/purchases\/productsv2\/tokens\//);
      const found = shops.google.get(pathname.split('/').at(-1));
      return found ? Response.json(found) : Response.json({ error: {} }, { status: 404 });
    }
    shops.checkouts.push({ body: Object.fromEntries(new URLSearchParams(init.body)), headers: new Headers(init.headers) });
    return Response.json({ url: 'https://checkout.stripe.com/pagina' });
  };
  const context = setup({ env: { ...ENV, ...env }, stores, appleRoot: apple.root, ...options });
  const { call, now } = context;

  const buyOnApple = (fields) => {
    const value = transaction(fields);
    shops.apple.set(`${value.environment}:${value.transactionId}`, value);
    return { source: 'app_store', transaction: apple.signJWS(value) };
  };
  const buyOnGoogle = (token = 'token-di-google-1', fields = {}) => {
    shops.google.set(token, googlePurchase(fields));
    return { source: 'google_play', purchaseToken: token };
  };
  const link = (token, body) => call('POST', '/plus/purchases', { token, body });
  const status = async (token) => (await call('GET', '/plus', { token })).data;
  const stripe = (type, object, { secret = ENV.STRIPE_WEBHOOK_SECRET, livemode = true, sentAt = now() } = {}) => {
    const raw = JSON.stringify({ type, livemode, created: Math.floor(now() / 1000), data: { object } });
    const t = Math.floor(sentAt / 1000);
    const v1 = createHmac('sha256', secret).update(`${t}.${raw}`).digest('hex');
    return call('POST', '/webhooks/stripe', { raw, headers: { 'Stripe-Signature': `t=${t},v1=${'0'.repeat(64)},v1=${v1},v0=altro` } });
  };
  const pay = async (token, intent = 'pi_1', options) => {
    await call('POST', '/plus/checkout', { token });
    const { user } = (await call('GET', '/me', { token })).data;
    const metadata = { product: 'bcw_plus', user: user.id };
    const session = { id: 'cs_1', object: 'checkout.session', payment_status: 'paid', payment_intent: intent, metadata };
    assert.equal((await stripe('checkout.session.completed', session, options)).status, 200);
    return { session, charge: { id: 'ch_1', payment_intent: intent, refunded: true, metadata } };
  };
  const notify = (notificationType, fields) => {
    const value = transaction(fields);
    shops.apple.set(`${value.environment}:${value.transactionId}`, value);
    const data = { bundleId: value.bundleId, environment: value.environment, signedTransactionInfo: apple.signJWS(value) };
    return call('POST', '/webhooks/apple', { body: { signedPayload: apple.signJWS({ notificationType, data, signedDate: now() }) } });
  };
  const voidedCheck = () => checkVoidedPurchases({ env: context.env, now: now(), fetch: context.fetch });
  return { ...context, shops, buyOnApple, buyOnGoogle, link, status, stripe, pay, notify, voidedCheck };
}

test('un server senza le chiavi di BCW+ lo dice e fa tutto il resto', async () => {
  const { call } = setup();
  assert.deepEqual((await call('GET', '/')).data.plus, { available: false, stores: [] });
  const token = await registered(call);
  for (const [method, path, body] of [
    ['GET', '/plus'], ['POST', '/plus/checkout'], ['POST', '/plus/recover'],
    ['POST', '/plus/purchases', { source: 'app_store', transaction: 'x' }], ['POST', '/webhooks/stripe'], ['POST', '/webhooks/apple'],
  ]) {
    const r = await call(method, path, { token, body });
    assert.equal(r.status, 501, path);
    assert.equal(r.data.error, 'plus_unavailable');
  }
  assert.equal((await call('GET', '/me', { token })).status, 200);
});

test('un server può gestire solo alcuni negozi', async () => {
  const { call, buyOnApple, buyOnGoogle, link } = plusSetup({ env: { GOOGLE_SERVICE_ACCOUNT: '', STRIPE_SECRET_KEY: '' } });
  assert.deepEqual((await call('GET', '/')).data.plus, { available: true, stores: ['app_store'] });
  const token = await registered(call);
  assert.equal((await link(token, buyOnGoogle())).status, 501);
  assert.equal((await call('POST', '/plus/checkout', { token })).status, 501);
  assert.equal((await link(token, buyOnApple())).status, 201);
});

test('conferma firmata', async () => {
  const { call, buyOnApple, link, status, now, advance } = plusSetup();
  const token = await registered(call);
  assert.deepEqual(await status(token), { active: false, confirmation: null, expiresAt: null, purchases: [] });
  assert.equal((await call('GET', '/plus')).status, 401);

  await link(token, buyOnApple());
  const { user } = (await call('GET', '/me', { token })).data;
  const plus = await status(token);
  assert.equal(plus.active, true);
  assert.equal(plus.expiresAt, now() + 90 * DAY);
  const { header, payload } = readJWS(plus.confirmation, signing.publicKey);
  assert.deepEqual(payload, {
    iss: 'bcw-api', sub: user.id, product: 'bcw_plus', iat: now() / 1000, exp: (now() + 90 * DAY) / 1000,
  });
  assert.equal(header.alg, 'ES256');
  // Il `kid` dipende solo dalla chiave pubblica: le app riconoscono così quale usare.
  const jwk = createPublicKey(signing.privateKey).export({ format: 'jwk' });
  const canonical = JSON.stringify({ crv: jwk.crv, kty: jwk.kty, x: jwk.x, y: jwk.y });
  assert.equal(header.kid, createHash('sha256').update(canonical).digest('base64url'));

  advance(DAY);
  assert.equal((await status(token)).expiresAt, now() + 90 * DAY, 'ogni richiesta allunga la conferma');
  assert.ok(!JSON.stringify(plus).includes('1001'), 'il codice della transazione non esce dal server');
});

test('abbinamento di un acquisto dell\'App Store', async () => {
  const { call, shops, buyOnApple, link, status, db } = plusSetup();
  const token = await registered(call);
  const purchase = buyOnApple();
  const linked = await link(token, purchase);
  assert.equal(linked.status, 201);
  assert.deepEqual(linked.data.purchases, [{
    source: 'app_store', purchasedAt: START - DAY, linkedAt: START, revokedAt: null, test: false,
  }]);
  assert.equal((await link(token, purchase)).status, 200, 'abbinarlo di nuovo non cambia nulla');
  assert.equal((await db.prepare('SELECT COUNT(*) AS n FROM plus_purchases').first()).n, 1);
  assert.equal(shops.requests[0], 'api.storekit.apple.com/inApps/v1/transactions/1001');
  assert.equal((await status(token)).active, true);
});

test('transazioni di Apple non valide', async () => {
  const { call, shops, link, buyOnApple } = plusSetup();
  const token = await registered(call);
  const rejected = async (value, message) => {
    const r = await link(token, { source: 'app_store', transaction: value });
    assert.equal(r.status, 422, message);
    assert.equal(r.data.error, 'invalid_purchase', message);
  };
  const good = transaction();
  shops.apple.set('Production:1001', good);
  await rejected(undefined, 'manca');
  await rejected('a.b.c', 'non è un JWS');
  const [header, , signature] = apple.signJWS(good).split('.');
  const forged = Buffer.from(JSON.stringify(transaction({ transactionId: '1001', signedDate: START - 1 }))).toString('base64url');
  await rejected(`${header}.${forged}.${signature}`, 'contenuto cambiato');
  await rejected(fakeApple().signJWS(good), 'altra radice');
  await rejected(apple.signJWS(transaction({ bundleId: 'com.altra.app' })), 'altra app');
  await rejected(apple.signJWS(transaction({ productId: 'altro' })), 'altro prodotto');
  await rejected(apple.signJWS(transaction({ environment: 'Xcode' })), 'prova locale di Xcode');
  await rejected(apple.signJWS(transaction({ signedDate: START + DAY })), 'firmata nel futuro');
  await rejected(apple.signJWS(transaction({ signedDate: 1_600_000_000_000 })), 'prima dei certificati');
  assert.equal(shops.requests.length, 0, 'ad Apple si chiede solo dopo aver controllato la firma');
  await rejected(apple.signJWS(transaction({ transactionId: '9999' })), 'sconosciuta ad Apple');
  assert.equal((await link(token, buyOnApple())).status, 201);
});

test('certificati di Apple non destinati all\'App Store', async () => {
  // Come quelli di Apple Pay: stessa radice, ma con la chiave privata in mano agli sviluppatori.
  for (const options of [{ leafMarker: null }, { intermediateMarker: null }, { leafMarker: '1.2.840.113635.100.6.32' }]) {
    const other = fakeApple(options);
    const { call, link, shops } = plusSetup({ appleRoot: other.root });
    const token = await registered(call);
    shops.apple.set('Production:1001', transaction());
    assert.equal((await link(token, { source: 'app_store', transaction: other.signJWS(transaction()) })).status, 422);
  }
});

test('un acquisto vale per un account alla volta', async () => {
  const { call, buyOnApple, link, status } = plusSetup();
  const first = await registered(call, 'primo');
  const second = await registered(call, 'secondo');
  const purchase = buyOnApple();
  await link(first, purchase);
  const refused = await link(second, purchase);
  assert.equal(refused.status, 409);
  assert.equal(refused.data.error, 'purchase_linked_elsewhere');
  assert.equal(refused.data.username, 'primo');
  assert.equal((await status(first)).active, true);

  assert.equal((await link(second, { ...purchase, move: true })).status, 200);
  assert.equal((await status(first)).active, false);
  assert.equal((await status(second)).active, true);
});

test('abbinamento di un acquisto di Google Play', async () => {
  const { call, buyOnGoogle, link, status } = plusSetup();
  const token = await registered(call);
  const pending = await link(token, buyOnGoogle('token-in-attesa', { purchaseStateContext: { purchaseState: 'PENDING' } }));
  assert.equal(pending.data.error, 'purchase_pending');
  assert.equal((await link(token, buyOnGoogle('token-annullato', { purchaseStateContext: { purchaseState: 'CANCELLED' } }))).data.error, 'purchase_refunded');
  assert.equal((await link(token, buyOnGoogle('token-altro-prodotto', { productLineItem: [{ productId: 'altro' }] }))).status, 422);
  assert.equal((await link(token, { source: 'google_play', purchaseToken: 'token-sconosciuto' })).status, 422);
  assert.equal((await link(token, { source: 'google_play', purchaseToken: '../../altro/percorso' })).status, 422);
  assert.equal((await status(token)).active, false);

  const linked = await link(token, buyOnGoogle());
  assert.equal(linked.status, 201);
  assert.equal(linked.data.purchases[0].purchasedAt, Date.parse('2027-01-10T10:00:00Z'));
});

test('gli acquisti di prova valgono sette giorni', async () => {
  const { call, buyOnApple, buyOnGoogle, link, status, advance, now, shops } = plusSetup();
  const token = await registered(call);
  const sandbox = buyOnApple({ environment: 'Sandbox', transactionId: '2001', originalTransactionId: '2001' });
  const linked = await link(token, sandbox);
  assert.equal(shops.requests[0], 'api.storekit-sandbox.apple.com/inApps/v1/transactions/2001');
  assert.equal(linked.data.expiresAt, now() + 7 * DAY);
  assert.equal(readJWS(linked.data.confirmation, signing.publicKey).payload.test, true);
  advance(6 * DAY);
  assert.equal((await status(token)).expiresAt, now() + DAY, 'la scadenza non si sposta');
  // Con un acquisto vero accanto conta quello.
  const other = await registered(call, 'altro');
  await link(other, buyOnGoogle('token-di-prova', { testPurchaseContext: { fopType: 'TEST' } }));
  await link(other, buyOnGoogle('token-vero-1'));
  assert.equal((await status(other)).expiresAt, now() + 90 * DAY);
  advance(2 * DAY);
  assert.equal((await status(token)).active, false);
  assert.equal((await link(token, sandbox)).data.error, 'test_purchase_expired');
  assert.equal((await link(other, { ...sandbox, move: true })).data.error, 'test_purchase_expired');
});

test('rimborsi dell\'App Store', async () => {
  const { call, buyOnApple, link, status, notify, shops } = plusSetup();
  const token = await registered(call);
  const purchase = buyOnApple();
  await link(token, purchase);

  assert.equal((await notify('REFUND', { revocationDate: START + 5 })).status, 200);
  const plus = await status(token);
  assert.equal(plus.active, false);
  assert.equal(plus.confirmation, null);
  assert.equal(plus.purchases[0].revokedAt, START + 5);
  assert.equal((await link(token, purchase)).data.error, 'purchase_refunded');
  assert.equal((await notify('REFUND_REVERSED', {})).status, 200);
  assert.equal((await status(token)).active, true);

  // Un avviso vecchio arrivato tardi non cambia lo stato: conta la risposta di Apple.
  const late = apple.signJWS({
    notificationType: 'REFUND', signedDate: START,
    data: { bundleId: 'com.bcw-classeviva.app', environment: 'Production', signedTransactionInfo: apple.signJWS(transaction({ revocationDate: START })) },
  });
  assert.equal((await call('POST', '/webhooks/apple', { body: { signedPayload: late } })).status, 200);
  assert.equal((await status(token)).active, true);

  // Avvisi falsi, di altro tipo o su acquisti mai abbinati.
  const fake = fakeApple().signJWS({ notificationType: 'REFUND', signedDate: START, data: {} });
  assert.equal((await call('POST', '/webhooks/apple', { body: { signedPayload: fake } })).status, 400);
  assert.equal((await call('POST', '/webhooks/apple', { body: { signedPayload: apple.signJWS({ notificationType: 'TEST', signedDate: START, data: {} }) } })).status, 200);
  assert.equal((await notify('REFUND', { transactionId: '7', originalTransactionId: '7' })).status, 200);

  // Se Apple non risponde l'avviso va rimandato, non perso.
  shops.down = true;
  assert.equal((await notify('REFUND', { revocationDate: START + 9 })).status, 502);
});

test('rimborsi di Google Play, controllati ogni giorno', async () => {
  const { call, buyOnGoogle, link, status, shops, voidedCheck } = plusSetup();
  const tokens = [];
  for (const name of ['uno', 'due', 'tre']) {
    const token = await registered(call, name);
    await link(token, buyOnGoogle(`token-di-${name}`));
    tokens.push(token);
  }
  assert.equal(await voidedCheck(), 0);
  const item = (purchaseToken) => ({ purchaseToken, voidedTimeMillis: String(START - 7) });
  // Più di 100 rimborsi e più pagine: i limiti di D1 e di Google.
  shops.voided = [Array.from({ length: 120 }, (_, i) => item(`token-altrui-${i}`)), [item('token-di-uno'), item('token-di-tre')]];
  assert.equal(await voidedCheck(), 2);
  assert.equal(await voidedCheck(), 0, 'quelli già tolti non si contano più');
  const active = [];
  for (const token of tokens) active.push((await status(token)).active);
  assert.deepEqual(active, [false, true, false]);
  assert.equal((await status(tokens[0])).purchases[0].revokedAt, START - 7);
  // Google può continuare a dirlo acquistato: vale il rimborso.
  assert.equal((await link(tokens[0], buyOnGoogle('token-di-uno'))).data.error, 'purchase_refunded');

  const off = setup();
  assert.equal(await checkVoidedPurchases({ env: off.env, now: START, fetch: off.fetch }), 0, 'senza chiavi non fa nulla');
});

test('gli acquisti si ricontrollano ogni tanto anche senza avvisi', async () => {
  const { call, buyOnApple, link, status, shops, advance } = plusSetup();
  const token = await registered(call);
  await link(token, buyOnApple());
  shops.requests.length = 0;
  await status(token);
  assert.equal(shops.requests.length, 0);
  advance(8 * DAY);
  shops.down = true;
  assert.equal((await status(token)).active, true, 'un guasto di Apple non toglie BCW+');
  shops.down = false;
  shops.apple.get('Production:1001').revocationDate = START + DAY;
  assert.equal((await status(token)).active, false);
});

test('acquisto dal web', async () => {
  const { call, shops, status, stripe, pay, now, advance } = plusSetup({ env: { PLUS_WEB_URL: 'https://web.test/app/' } });
  const token = await registered(call);
  const { user } = (await call('GET', '/me', { token })).data;
  const page = await call('POST', '/plus/checkout', { token });
  assert.equal(page.status, 201);
  assert.equal(page.data.url, 'https://checkout.stripe.com/pagina');
  const [{ body, headers }] = shops.checkouts;
  assert.equal(body.mode, 'payment');
  assert.equal(body['managed_payments[enabled]'], 'true');
  assert.equal(body['line_items[0][price]'], 'price_plus');
  assert.equal(body.client_reference_id, user.id);
  assert.equal(body['payment_intent_data[metadata][user]'], user.id);
  assert.equal(body.success_url, 'https://web.test/app/?plus=ok');
  assert.equal(body.cancel_url, 'https://web.test/app/?plus=annullato');
  const lasts = Number(body.expires_at) * 1000 - now();
  assert.ok(lasts >= 30 * 60 * 1000 && lasts <= DAY, 'Stripe accetta da 30 minuti a 24 ore');
  assert.equal(headers.get('Authorization'), 'Bearer chiave-finta');
  await call('POST', '/plus/checkout', { token });
  assert.equal(shops.checkouts[1].headers.get('Idempotency-Key'), headers.get('Idempotency-Key'));
  assert.deepEqual(shops.checkouts[1].body, body, 'stessa chiave, stessi parametri');
  advance(10 * 60 * 1000);
  await call('POST', '/plus/checkout', { token });
  assert.notEqual(shops.checkouts[2].headers.get('Idempotency-Key'), headers.get('Idempotency-Key'));

  assert.equal((await status(token)).active, false, 'aprire la pagina non basta');
  const metadata = { product: 'bcw_plus', user: user.id };
  await stripe('checkout.session.completed', { payment_status: 'unpaid', payment_intent: 'pi_1', metadata });
  assert.equal((await status(token)).active, false, 'il pagamento è ancora in corso');
  await stripe('checkout.session.completed', { payment_status: 'paid', payment_intent: 'pi_altro', metadata: {} });
  assert.equal((await status(token)).active, false, 'un altro prodotto dello stesso account Stripe');
  await stripe('checkout.session.async_payment_succeeded', { payment_status: 'paid', payment_intent: 'pi_1', metadata });
  await pay(token, 'pi_1');
  const plus = await status(token);
  assert.equal(plus.active, true);
  assert.equal(plus.purchases.length, 1, 'gli avvisi ripetuti contano una volta');
  assert.equal(plus.purchases[0].source, 'web');
  assert.equal((await call('POST', '/plus/checkout', { token })).data.error, 'already_purchased');
});

test('avvisi di Stripe falsi o vecchi', async () => {
  const { call, stripe, now, status } = plusSetup();
  const token = await registered(call);
  const { user } = (await call('GET', '/me', { token })).data;
  const session = { payment_status: 'paid', payment_intent: 'pi_1', metadata: { product: 'bcw_plus', user: user.id } };
  assert.equal((await stripe('checkout.session.completed', session, { secret: 'altro' })).status, 400);
  assert.equal((await stripe('checkout.session.completed', session, { sentAt: now() - 10 * 60 * 1000 })).status, 400);
  assert.equal((await call('POST', '/webhooks/stripe', { raw: JSON.stringify({ type: 'x' }) })).status, 400);
  assert.equal((await status(token)).active, false);
  assert.equal((await stripe('invoice.paid', {})).status, 200, 'gli altri eventi si ignorano');
  // Modalità di prova di Stripe: come gli altri acquisti di prova.
  await stripe('checkout.session.completed', session, { livemode: false });
  assert.equal((await status(token)).expiresAt, now() + 7 * DAY);
});

test('rimborsi e contestazioni di Stripe', async () => {
  const { call, stripe, pay, status } = plusSetup();
  const token = await registered(call);
  const { charge } = await pay(token);
  const active = async () => (await status(token)).active;
  await stripe('charge.refunded', { ...charge, refunded: false });
  assert.equal(await active(), true, 'un rimborso parziale non toglie BCW+');

  await stripe('charge.dispute.created', { payment_intent: 'pi_1', status: 'warning_needs_response' });
  assert.equal(await active(), true, 'una richiesta di informazioni non toglie BCW+');
  await stripe('charge.dispute.created', { payment_intent: 'pi_1', status: 'needs_response' });
  assert.equal(await active(), false);
  await stripe('charge.dispute.closed', { payment_intent: 'pi_1', status: 'won' });
  assert.equal(await active(), true);

  await stripe('charge.refunded', { ...charge, metadata: {} });
  assert.equal(await active(), false);
  await stripe('charge.dispute.closed', { payment_intent: 'pi_1', status: 'won' });
  assert.equal(await active(), false, 'il rimborso resta');
  assert.equal((await call('POST', '/plus/checkout', { token })).status, 201, 'si può ricomprare');
  await pay(token, 'pi_2');
  assert.equal(await active(), true);
});

test('un rimborso arrivato prima del pagamento', async () => {
  const { call, stripe, pay, status, db } = plusSetup();
  const token = await registered(call);
  const { user } = (await call('GET', '/me', { token })).data;
  await stripe('charge.refunded', { payment_intent: 'pi_1', refunded: true, metadata: { product: 'bcw_plus', user: user.id } });
  await pay(token);
  assert.equal((await status(token)).active, false);
  await stripe('charge.refunded', { payment_intent: 'pi_9', refunded: true, metadata: {} });
  assert.equal((await db.prepare('SELECT COUNT(*) AS n FROM plus_purchases').first()).n, 1, 'i pagamenti di altro non si salvano');
});

test('ricomprare subito dopo un rimborso', async () => {
  const { call, shops, stripe, pay, status } = plusSetup();
  const token = await registered(call);
  const { charge } = await pay(token);
  await stripe('charge.refunded', charge);
  await pay(token, 'pi_2');
  const [first, second] = shops.checkouts.map(({ headers }) => headers.get('Idempotency-Key'));
  assert.notEqual(second, first, 'con la stessa chiave Stripe riaprirebbe la pagina già pagata');
  assert.equal((await status(token)).active, true);
});

test('una contestazione arrivata prima del pagamento', async () => {
  // Come nella Sandbox di Stripe con la carta 4000 0000 0000 0259: la contestazione non ha `metadata`.
  const dispute = { object: 'dispute', payment_intent: 'pi_1', status: 'needs_response', metadata: {} };
  const { call, stripe, pay, status, db } = plusSetup();
  const token = await registered(call);
  const active = async () => (await status(token)).active;
  await stripe('charge.dispute.created', dispute);
  const { charge } = await pay(token);
  const plus = await status(token);
  assert.equal(plus.active, false);
  assert.equal(plus.purchases.length, 1, 'il pagamento le dà il proprietario');
  await stripe('charge.dispute.closed', { ...dispute, status: 'won' });
  assert.equal(await active(), true);
  await stripe('charge.refunded', charge);
  assert.equal(await active(), false);

  // Vinta o rimborsata prima ancora del pagamento.
  await stripe('charge.dispute.created', { ...dispute, payment_intent: 'pi_2' });
  await stripe('charge.refunded', { ...charge, payment_intent: 'pi_2' });
  await pay(token, 'pi_2');
  assert.equal(await active(), false, 'il rimborso resta');
  await stripe('charge.dispute.created', { ...dispute, payment_intent: 'pi_3' });
  await stripe('charge.dispute.closed', { ...dispute, payment_intent: 'pi_3', status: 'won' });
  await pay(token, 'pi_3');
  assert.equal(await active(), true);

  // Un avviso di pagamento ripetuto non riporta l'acquisto a chi l'ha pagato.
  const other = await registered(call, 'altro');
  const { user } = (await call('GET', '/me', { token: other })).data;
  await db.prepare('UPDATE plus_purchases SET user_id = ? WHERE external_id = ?').bind(user.id, 'pi_3').run();
  await pay(token, 'pi_3');
  assert.equal((await status(other)).active, true);
  assert.equal(await active(), false);
});

test('recupero con un profilo Classeviva', async () => {
  const { call, pay, status } = plusSetup();
  const lost = await registered(call, 'perso');
  await call('POST', '/accounts', { token: lost, body: { username: 'mario.rossi', password: 'segreta1' } });
  await pay(lost);
  const fresh = await registered(call, 'nuovo');
  const mario = { 'X-Classeviva-Ident': 'S1234567X', 'X-Classeviva-Token': 'tok-S1234567X' };
  const anna = { 'X-Classeviva-Ident': 'S7654321Y', 'X-Classeviva-Token': 'tok-S7654321Y' };
  const recover = (token, headers, body = {}) => call('POST', '/plus/recover', { token, headers, body });

  assert.equal((await recover(fresh, { ...mario, 'X-Classeviva-Token': 'tok-S7654321Y' })).status, 401);
  assert.equal((await recover(fresh, anna, { from: 'perso' })).data.error, 'plus_not_found');
  const choice = await recover(fresh, mario);
  assert.equal(choice.status, 409);
  assert.equal(choice.data.error, 'needs_account_choice');
  assert.deepEqual(choice.data.accounts, [{ username: 'perso' }]);
  assert.equal((await status(lost)).active, true, 'senza una scelta non si sposta nulla');

  const moved = await recover(fresh, mario, { from: 'Perso' });
  assert.equal(moved.status, 200);
  assert.equal(moved.data.active, true);
  assert.equal((await status(lost)).active, false);
  assert.equal((await call('GET', '/accounts', { token: fresh })).data.accounts.length, 0, 'gli account Classeviva non si spostano');
  assert.equal((await call('GET', '/accounts', { token: lost })).data.accounts.length, 1);
  assert.equal((await recover(fresh, mario)).status, 404, 'non propone sé stesso');
});

test('eliminare l\'account BCW non cancella l\'acquisto', async () => {
  const { call, buyOnApple, link, status, pay, stripe, db } = plusSetup();
  const old = await registered(call, 'vecchio');
  const purchase = buyOnApple();
  await link(old, purchase);
  assert.equal((await call('DELETE', '/me', { token: old, body: { password: 'password-bcw' } })).status, 200);
  assert.equal((await db.prepare('SELECT user_id FROM plus_purchases').first()).user_id, null);
  const fresh = await registered(call, 'nuovo');
  assert.equal((await link(fresh, purchase)).status, 200, 'senza proprietario non serve confermare');
  assert.equal((await status(fresh)).active, true);

  // Account eliminato mentre il pagamento era in corso: resta traccia, senza proprietario.
  await stripe('checkout.session.completed', {
    payment_status: 'paid', payment_intent: 'pi_7', metadata: { product: 'bcw_plus', user: 'ELIMINATO' },
  });
  assert.equal((await db.prepare('SELECT user_id FROM plus_purchases WHERE external_id = ?').bind('pi_7').first()).user_id, null);
});

test('limite dei tentativi di BCW+', async () => {
  const { call, link, advance, buyOnApple } = plusSetup();
  const token = await registered(call);
  for (let i = 0; i < 20; i++) assert.equal((await link(token, { source: 'app_store', transaction: 'x' })).status, 422);
  assert.equal((await link(token, buyOnApple())).status, 429);
  advance(61 * 60 * 1000);
  assert.equal((await link(token, buyOnApple())).status, 201);
});

test('guasti e chiavi sbagliate non danno né tolgono BCW+', async () => {
  const { call, link, buyOnApple, buyOnGoogle, shops } = plusSetup();
  const token = await registered(call);
  shops.down = true;
  for (const purchase of [buyOnApple(), buyOnGoogle()]) {
    const r = await link(token, purchase);
    assert.equal(r.status, 502);
    assert.equal(r.data.error, 'store_unavailable');
  }
  assert.equal((await call('POST', '/plus/checkout', { token })).status, 502);
  assert.equal((await link(token, { source: 'altro' })).status, 400);

  const broken = plusSetup({ env: { PLUS_SIGNING_KEY: 'non-è-una-chiave' } });
  const other = await registered(broken.call);
  const { error } = console;
  console.error = () => {};
  const r = await broken.link(other, broken.buyOnApple());
  console.error = error;
  assert.equal(r.status, 500);
  assert.ok(!JSON.stringify(r.data).includes('PLUS_SIGNING_KEY'), 'i dettagli restano nei log');
});
