# CLAUDE.md — BCW API

Backend di BCW (Better ClasseViVa): app iOS in https://github.com/kubos5/BCW, versione web in
https://github.com/kubos5/BCW-web. Rispondi all'utente in **italiano**. Messaggi dell'API e commenti in italiano.

- Cloudflare Worker (`src/worker.js`, `wrangler.toml`) con database D1 (`env.DB`, migrazioni in `migrations/`).
  `src/app.js` non dipende dalla piattaforma: `createApp({ fetch, now })` restituisce `handle(request, env)`;
  `fetch` è quello verso Classeviva e i negozi di BCW+ (finto nelle prove), `now` l'orologio.
- Node: `server/node.js` (server HTTP) e `server/sqlite.js` (stessa interfaccia di D1 sopra `node:sqlite`, con
  `batch` in transazione e le chiavi esterne accese). Serve Node 22.5+. `npm test` usa SQLite in memoria e un
  Classeviva finto (`test/support.js`); `npm start` avvia il server Node (vuole `CREDENTIALS_KEY`).
- Nessuna dipendenza a runtime; `wrangler` solo per sviluppo e pubblicazione. `npx wrangler deploy --dry-run`
  controlla che il Worker si impacchetti; `npm run dev` lo prova con workerd e un D1 locale (`.dev.vars`).
- Account BCW: nome utente minuscolo, password PBKDF2-SHA256 (massimo 100.000 iterazioni: limite dei Workers),
  sessioni con token casuale di cui si salva solo lo SHA-256. Limite dei tentativi nella tabella `attempts`.
- Account Classeviva abbinati (`accounts`): il server verifica le credenziali accedendo a Classeviva e le salva
  cifrate con AES-GCM (`CREDENTIALS_KEY`, contesto `utente:ident`); `GET /accounts` le restituisce in chiaro alle
  app, che accedono a Classeviva da sé. Unico per `(user_id, ident)`.
- API di Classeviva (1.2.0, issue 1): prima quelle nuove (`src/site.js`: `rest/w1` e `AuthApi4.php`, documentate in
  https://github.com/open-viva/endpoints), poi quelle vecchie (`rest/v1`) come riserva (`siteProfile` → `legacyLogin`).
  Decidono le vecchie se il sito non risponde o dà una pagina, se c'è da scegliere il profilo (l'elenco delle API nuove
  non è documentato), se il profilo non è chiaro o il codice d'errore è sconosciuto. `EWS-001` (password sbagliata) è
  definitivo: riprovare conterebbe come un secondo tentativo. Ogni ripiego scrive il motivo nel registro del Worker
  (`npx wrangler tail`), senza dati personali. Le app aspettano 25 s: `SITE_TIMEOUT` + `LEGACY_TIMEOUT` devono starci.
  - Verificato a dicembre 2026 con credenziali e sessioni finte: `rest/w1` non ha `auth/login`; con lo User-Agent di un
    browser il CDN può rispondere 403 a un server (visto con curl), con quello dell'app no, quindi si usa sempre
    quello. Non provati con un account vero: accesso riuscito, `aLoginSam`, scheda e `whoami` con la sessione, e se
    `rest/w1` accetta il token di `rest/v1`.
  - L'`ident` deve restare quello completo ("S1234567X"): è la chiave degli abbinamenti e il contesto della cifratura.
    L'accesso al sito dà solo tipo e numero, il resto viene dalla scheda o dal cookie `webidentity`.
- Lato Classeviva (`/classeviva/links`, `classevivaIdentity`): l'identità si prova con `X-Classeviva-Ident` più
  `X-Classeviva-Token` (`whoami` di `rest/w1`, poi la scheda di `rest/v1`) o `X-Classeviva-Session` (solo `whoami`). Della
  sessione si inoltra solo `PHPSESSID`: gli altri cookie, come `webidentity`, li può scrivere chiunque.
- Sincronizzazione: `settings` (per utente) e `timetables` (per account abbinato) con versione; `PUT` con
  `baseVersion`, `409 conflict` con il documento attuale. File dell'orario in `files` + `file_chunks` (pezzi da
  1 MB, una riga di D1 non supera 2 MB), quota per utente; i file non citati dall'orario si cancellano al
  salvataggio dell'orario dopo 10 minuti di grazia.
- Scollegare un account cancella orario e file (`accountDeletion`): cancellazioni esplicite in un `batch`, oltre
  alle chiavi esterne.
- BCW+ (1.1.0, `src/plus.js`; scelte dell'utente, dicembre 2026): chi compra nell'app non ha bisogno dell'account BCW;
  con l'account BCW l'acquisto vale anche sul web e sugli altri dispositivi. I server propri non sbloccano le versioni
  ufficiali: solo il server ufficiale ha la chiave che firma le conferme (`PLUS_SIGNING_KEY`), e le app contengono le
  chiavi pubbliche (quella in uso e una di riserva, `npm run plus:keys`). Senza chiave `501 plus_unavailable`.
  - Conferma: JWS ES256 `{ iss, sub: id dell'account BCW, product: "bcw_plus", iat, exp }`, 90 giorni, `kid` = impronta
    RFC 7638 della chiave pubblica. Niente nomi né provenienza dell'acquisto. Le app devono controllare firma, `sub`,
    `product` ed `exp`, e accettarla solo dal server ufficiale (una conferma vera ripetuta da un server falso avrebbe
    altrimenti la firma giusta).
  - Tabella `plus_purchases` (chiave `source` + `external_id`, `user_id` facoltativo): un acquisto vale per un account alla
    volta (`move` per spostarlo); eliminando l'account l'acquisto si stacca (`detachPurchases`), non si cancella.
    `revoked_at` = rimborsato o contestato. `external_id` non esce mai dal server.
  - Apple: conta la firma della transazione (il solo codice si potrebbe indovinare), poi lo stato attuale dall'App Store
    Server API. In `certificates.js` oltre alla catena si controllano le due estensioni dell'App Store: sotto la stessa
    radice ci sono certificati (es. Apple Pay) con la chiave privata in mano agli sviluppatori. `X509Certificate` viene da
    `node:crypto`, quindi `nodejs_compat` in `wrangler.toml` è obbligatorio; in workerd la chiave della foglia va
    esportata in SPKI e reimportata in Web Crypto. Gli avvisi dicono solo quale acquisto ricontrollare.
  - Google: `purchases.productsv2`; i rimborsi dal cron (`checkVoidedPurchases`, con Node un timer), e un rimborso di
    Google non si annulla mai. L'acquisto lo conferma (acknowledge) l'app Android, non il server.
  - Stripe: Managed Payments; i pagamenti si riconoscono da `metadata.product`; gli avvisi possono ripetersi o arrivare in
    disordine: un rimborso o una contestazione arrivati prima creano già la riga (nella Sandbox succede con la carta
    4000 0000 0000 0259), quella della contestazione senza proprietario perché il suo avviso non ha `metadata`; poi il
    pagamento lo aggiunge. Una contestazione toglie BCW+ finché non è vinta. Nella `Idempotency-Key` c'è il numero di
    pagamenti già fatti: con la stessa chiave Stripe ridà la pagina già completata e dopo un rimborso non si ricompra.
  - Acquisti di prova: 7 giorni da `created_at`, che non si sposta abbinandoli di nuovo (chi usa TestFlight avrebbe BCW+
    gratis per sempre).
  - Recupero (`POST /plus/recover`): un profilo Classeviva abbinato prova solo il diritto a BCW+. Non usarlo mai per dare
    accesso all'account BCW o alla password: dentro ci sono le credenziali anche di altri profili (es. fratelli).
  - Prove in `test/plus.test.js` con negozi finti; `test/fake-apple.js` genera i certificati al momento (niente chiavi nel
    repository). Mai provato con account veri di Apple, Google e Stripe.
- D1: al massimo 50 query per richiesta sul piano gratuito (anche quelle di un `batch`), 100 parametri per query;
  i BLOB tornano come array di numeri (`toBytes`).
- Errori: `HttpError(status, codice, messaggio)` → `{ error, message, ... }`. Le app mostrano `message`.
- Il Worker fa anche da proxy per Classeviva come `proxy/cloudflare-worker.js` di BCW-web (`/v1`, `/w1`, `/site-login`,
  `/archive/<aa>`, `/ping`): tenere i due allineati. Qui `/w1` accetta anche POST e DELETE e segue i rimandi ai file
  (`cdndoc.spaggiari.eu`), non quelli alla pagina di accesso; quello di BCW-web per ora solo GET.
- README: niente trattini lunghi, niente grassetto/corsivo, tabelle solo se indispensabili.
