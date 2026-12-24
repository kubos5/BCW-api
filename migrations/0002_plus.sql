-- BCW+: un acquisto per riga, da qualsiasi negozio. Niente nomi, email o dati di pagamento.
-- Le date sono millisecondi dall'epoca Unix.

CREATE TABLE plus_purchases (
  -- 'app_store', 'google_play' o 'web' (Stripe).
  source TEXT NOT NULL CHECK (source IN ('app_store', 'google_play', 'web')),
  -- originalTransactionId di Apple, token d'acquisto di Google, PaymentIntent di Stripe.
  external_id TEXT NOT NULL,
  -- Account BCW che ha BCW+ grazie a questo acquisto (al massimo uno). Eliminando
  -- l'account l'acquisto resta, senza proprietario: si può abbinare a un altro.
  user_id TEXT REFERENCES users(id) ON DELETE SET NULL,
  -- 1 = acquisto di prova (Sandbox, TestFlight, tester di Google, Stripe in modalità di prova).
  test INTEGER NOT NULL DEFAULT 0,
  purchased_at INTEGER NOT NULL,
  -- Primo abbinamento: da qui partono i giorni di validità di un acquisto di prova.
  created_at INTEGER NOT NULL,
  -- Ultimo abbinamento a un account BCW.
  linked_at INTEGER,
  -- Ultima risposta del negozio.
  checked_at INTEGER NOT NULL,
  -- Rimborso o contestazione: finché c'è, l'acquisto non vale.
  revoked_at INTEGER,
  -- 'refund', 'dispute' (contestazione del pagamento in corso o persa) o 'store'.
  revoked_reason TEXT,
  PRIMARY KEY (source, external_id)
);
CREATE INDEX plus_purchases_user ON plus_purchases(user_id);
