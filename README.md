<h1 align="center">BCW: Classeviva, in Material Design</h1>

<p align="center">
  <strong>Un client per iOS, Android e Web per il registro elettronico <a href="https://web.spaggiari.eu">Classeviva</a> di Spaggiari</strong>
</p>

<p align="center">
  BCW non è affiliata a Gruppo Spaggiari Parma S.p.A.
</p>

<p align="center">
  <a href="https://github.com/kubos5/BCW">BCW per iOS</a> ·
  <a href="https://github.com/kubos5/BCW-web">BCW per Web</a> ·
  <a href="https://github.com/kubos5/BCW-android">BCW per Android</a> ·
  <strong><a href="https://github.com/kubos5/BCW-api">Backend</a></strong> ·
  <a href="https://github.com/kubos5/BCW-lp">Landing Page</a>
</p>



# BCW API

Il backend di [BCW](https://github.com/kubos5/BCW) (Better ClasseViVa), il client per il registro elettronico Classeviva per [iPhone e iPad](https://github.com/kubos5/BCW) e per il [web](https://github.com/kubos5/BCW-web).

Con un account BCW si possono:

- abbinare uno o più account Classeviva (ad esempio quelli di fratelli e sorelle, o i profili di un genitore) ed entrare in tutti con un solo accesso, su qualsiasi dispositivo
- sincronizzare impostazioni e aspetto dell'app
- sincronizzare l'orario di ogni account Classeviva abbinato, con i file e le foto allegati
- usare BCW+ su tutti i dispositivi, comprato nell'app o sul web (solo sul server ufficiale, vedi [BCW+](#bcw))

Chi entra con un account Classeviva vede a quali account BCW è abbinato e può scollegarsi da ognuno, senza conoscerne la password.

È un Cloudflare Worker con un database D1: il piano gratuito di Cloudflare basta. Lo stesso codice gira anche con Node e SQLite, per le prove in locale o su un server proprio.

> BCW non è affiliato a Gruppo Spaggiari Parma S.p.A.

---

## Come funziona

- Account BCW: nome utente (da 3 a 32 caratteri tra lettere minuscole, cifre, punto, trattino e trattino basso) e password di almeno 8 caratteri. La password è salvata come hash PBKDF2-SHA256 con sale casuale. Dopo 10 tentativi sbagliati in 15 minuti l'accesso a quell'account si blocca per il resto della finestra.
- Sessioni: l'app riceve un token casuale da inviare come `Authorization: Bearer <token>`. Il server ne salva solo l'hash SHA-256. Una sessione scade dopo 180 giorni senza uso; cambiando password si esce da tutti gli altri dispositivi.
- Account Classeviva abbinati: abbinando un account il server accede a Classeviva per verificare le credenziali e ricavare profilo e nome. Nome utente e password di Classeviva sono cifrati con AES-256-GCM e la chiave segreta `CREDENTIALS_KEY`, legati all'account BCW e al profilo (copiati in un'altra riga non si decifrano più). Entrando con l'account BCW l'app riceve le credenziali e accede a Classeviva da sé, come con un account salvato sul dispositivo.
- API di Classeviva: il server usa quelle nuove del sito (`rest/w1` e l'accesso di `AuthApi4.php`), documentate in [open-viva/endpoints](https://github.com/open-viva/endpoints). Se non rispondono, o se bisogna scegliere tra più profili, usa quelle vecchie dell'app (`rest/v1`). Una password rifiutata dalle API nuove non viene riprovata con le vecchie.
- Lato Classeviva: con una sessione di Classeviva (l'intestazione `X-Classeviva-Ident` insieme a `X-Classeviva-Token` o `X-Classeviva-Session`) il server chiede a Classeviva di chi è; se è di quel profilo, si possono vedere e togliere i suoi abbinamenti. La password non serve.
- Sincronizzazione: impostazioni e orario sono documenti JSON con un numero di versione. L'app invia la versione da cui è partita; se nel frattempo un altro dispositivo ha salvato, il server risponde `409` con il documento attuale e l'app unisce le modifiche.
- File dell'orario: divisi in pezzi da 1 MB (una riga di D1 non supera i 2 MB). Di base al massimo 10 MB per file e 100 MB per account BCW. I file che l'orario non cita più vengono cancellati quando l'orario viene salvato (non quelli caricati negli ultimi 10 minuti, che l'orario potrebbe non citare ancora).
- Proxy: il Worker risponde anche come il proxy di BCW-web (`/v1/…`, `/w1/…`, `/site-login`, `/archive/<aa>/…`, `/ping`), quindi la versione web può usarlo sia per l'account BCW sia per raggiungere Classeviva.

Scollegando un account Classeviva (dall'account BCW o dal lato Classeviva) si cancellano anche il suo orario e i suoi file sul server. Eliminando l'account BCW si cancella tutto; resta solo l'eventuale acquisto di BCW+, senza più un proprietario, perché si possa abbinare a un altro account.

---

## Pubblicazione su Cloudflare

Serve [Node.js](https://nodejs.org) 22 o successivo e un account Cloudflare (gratuito).

```
git clone https://github.com/kubos5/BCW-api
cd BCW-api
npm install
npx wrangler login
```

1. Crea il database e copia l'id stampato in `wrangler.toml`, al posto di `database_id`:

   ```
   npx wrangler d1 create bcw
   ```

2. Crea le tabelle:

   ```
   npm run db:migrate
   ```

3. Genera la chiave che cifra le credenziali di Classeviva e salvala come segreto del Worker:

   ```
   openssl rand -base64 32
   npx wrangler secret put CREDENTIALS_KEY
   ```

   Conserva una copia della chiave in un posto sicuro: senza, le credenziali salvate non si possono più leggere e gli account Classeviva vanno abbinati di nuovo (impostazioni e orario restano).

4. Pubblica il Worker:

   ```
   npm run deploy
   ```

   L'indirizzo è del tipo `https://bcw-api.tuonome.workers.dev`. Aprendolo nel browser deve rispondere `{"name":"BCW API",…}`.

5. Collega le app:
   - web: in `config.json` di BCW-web scrivi l'indirizzo in `api` (e, se vuoi usare questo Worker anche come proxy per Classeviva, in `proxy`); ognuno può cambiarlo da Impostazioni › Account › Server BCW
   - iPhone e iPad: l'indirizzo predefinito è in `BCWServer.defaultURL` (`BCW/Networking/BCWClient.swift`); anche lì si cambia da Impostazioni › Account › Server BCW

Quando il codice cambia: `npm run deploy`; se in `migrations/` c'è un file nuovo, prima `npm run db:migrate`.

### Variabili

In `wrangler.toml`, sezione `[vars]`, oppure nel pannello di Cloudflare (Workers › bcw-api › Impostazioni › Variabili e segreti):

- `CREDENTIALS_KEY` (segreto, obbligatorio): 32 byte in base64
- `ALLOWED_ORIGINS`: siti che possono usare l'API dal browser, separati da virgole, oppure `*` per tutti (predefinito). L'API non usa cookie, quindi `*` è sicuro; puoi limitarlo ad esempio a `https://kubos5.github.io`
- `ALLOW_REGISTRATION`: `false` per non accettare nuovi account BCW
- `FILE_MAX_MB` e `FILE_QUOTA_MB`: dimensione massima di un file dell'orario e spazio per account BCW, in MB (predefiniti 10 e 100)
- `PASSWORD_ITERATIONS`: iterazioni di PBKDF2 per le password BCW, da 10.000 a 100.000 (predefinito 100.000, il massimo che i Workers accettano). Gli hash si aggiornano da soli al primo accesso
- `BASE_PATH`: percorso sotto cui è pubblicata l'API, se non è la radice (es. `/bcw`)

Le variabili di BCW+ sono nella sezione [BCW+](#bcw).

### Limiti del piano gratuito

Il piano gratuito di Workers e D1 permette 100.000 richieste e 100.000 scritture al giorno e 5 GB di dati, abbondanti per un uso personale o per una classe. Se un giorno l'hash delle password supera il tempo di CPU del piano gratuito (gli accessi falliscono con un errore 1102), abbassa `PASSWORD_ITERATIONS`.

---

## BCW+

BCW+ è un acquisto unico. Chi lo compra nell'app non ha bisogno di un account BCW: l'app controlla da sé l'App Store o Google Play. Il server serve a portare BCW+ su altri dispositivi e sul web, abbinando l'acquisto a un account BCW.

Un server proprio non ha bisogno di nulla di questa sezione: senza `PLUS_SIGNING_KEY` risponde `501 plus_unavailable` alle richieste su BCW+ e fa tutto il resto. Con una chiave propria le conferme non valgono nelle versioni ufficiali delle app, che contengono solo le chiavi pubbliche del server ufficiale.

### Come funziona

- Conferma: `GET /plus` restituisce un JWS (ES256) con l'account BCW, il prodotto e la scadenza, 90 giorni dopo. Le app ne controllano la firma con la chiave pubblica che contengono, anche offline, e la rinnovano al massimo una volta al giorno. Un'app deve accettarla solo se arriva dal server ufficiale, se la firma è valida, se `product` è `bcw_plus`, se `sub` è l'account con cui si è entrati e se `exp` non è passata.
- App Store: l'app invia la transazione firmata da StoreKit 2. Il server controlla la firma e i certificati fino alla radice di Apple, poi chiede ad Apple lo stato attuale. I rimborsi arrivano con gli avvisi di Apple.
- Google Play: l'app invia il token dell'acquisto e il server chiede a Google se è valido. I rimborsi si leggono una volta al giorno (il cron in `wrangler.toml`).
- Web: il pagamento avviene sulla pagina di Stripe con Managed Payments, quindi il venditore è Stripe, che si occupa di IVA, ricevute e rimborsi. BCW+ si attiva quando arriva l'avviso di Stripe, non quando si torna sul sito.
- Un acquisto vale per un account BCW alla volta. Si può spostare inviandolo di nuovo da un altro account, dopo una conferma.
- Se si perde l'accesso all'account BCW, BCW+ si sposta su un altro account con la prova di un profilo Classeviva abbinato a quello vecchio. Passa solo BCW+, non i dati né la password.
- Gli acquisti di prova (Sandbox e TestFlight, tester di Google Play, modalità di prova di Stripe) valgono sette giorni dal primo abbinamento.
- Il server salva il codice dell'acquisto, le date e l'account BCW: niente nomi, email o dati di pagamento.

### Configurazione

I segreti si impostano con `npx wrangler secret put NOME` (per un file: `npx wrangler secret put NOME < file`); gli altri valori vanno in `[vars]` di `wrangler.toml`. Ogni negozio funziona solo se ci sono tutte le sue variabili, quindi si possono aggiungere uno alla volta. `GET /` dice quali sono attivi.

1. Firma delle conferme:

   ```
   npm run plus:keys
   npx wrangler secret put PLUS_SIGNING_KEY < plus-keys/in-uso.pem
   ```

   Il comando genera due chiavi, quella in uso e una di riserva, e stampa le due chiavi pubbliche da mettere in tutte le app. Sposta la cartella `plus-keys` in un posto sicuro: se la chiave in uso va cambiata si passa a quella di riserva, che le app già installate accettano.

2. App Store, da [App Store Connect](https://appstoreconnect.apple.com):
   - in Utenti e accessi › Integrazioni › Acquisto in-app genera una chiave: il file `.p8` è `APPLE_PRIVATE_KEY` (segreto), poi `APPLE_KEY_ID` e `APPLE_ISSUER_ID`
   - nelle informazioni dell'app, in Notifiche server dell'App Store, scrivi `https://<indirizzo del server>/webhooks/apple` sia per la produzione sia per la Sandbox, versione 2

3. Google Play:
   - in Google Cloud attiva la Google Play Android Developer API e crea un account di servizio con una chiave JSON: il file intero è `GOOGLE_SERVICE_ACCOUNT` (segreto)
   - in Play Console › Utenti e autorizzazioni invita l'indirizzo dell'account di servizio, con il permesso di vedere dati finanziari e ordini

4. Stripe, con [Managed Payments](https://docs.stripe.com/payments/managed-payments) attivo:
   - crea il prodotto con una categoria fiscale adatta a Managed Payments e un prezzo una tantum con le tasse incluse: il suo codice è `STRIPE_PRICE_ID`
   - `STRIPE_SECRET_KEY` (segreto): una chiave con restrizioni che possa solo creare le pagine di pagamento (Checkout Sessions, scrittura)
   - aggiungi un webhook verso `https://<indirizzo del server>/webhooks/stripe` con gli eventi `checkout.session.completed`, `checkout.session.async_payment_succeeded`, `charge.refunded`, `charge.dispute.created` e `charge.dispute.closed`; il suo segreto è `STRIPE_WEBHOOK_SECRET`

Facoltative: `PLUS_WEB_URL` (dove torna chi paga sul web, predefinito `https://app.bcw.kubos5.com/`, con `?plus=ok` o `?plus=annullato`), `APPLE_BUNDLE_ID`, `APPLE_PRODUCT_ID`, `GOOGLE_PACKAGE_NAME` e `GOOGLE_PRODUCT_ID` (predefiniti quelli di BCW).

### Spostare un acquisto a mano

Per chi ha comprato sul web e non può usare il recupero (account BCW eliminato, o nessun account Classeviva abbinato). Dalla ricevuta si trova il pagamento in Stripe, con il suo codice `pi_…`:

```
npx wrangler d1 execute bcw --remote --command "UPDATE plus_purchases SET user_id = (SELECT id FROM users WHERE username = 'nuovo.account') WHERE source = 'web' AND external_id = 'pi_…'"
```

---

## Prove in locale

Con Node e SQLite, senza Cloudflare (serve Node 22.5 o successivo):

```
CREDENTIALS_KEY=$(openssl rand -base64 32) npm start
```

L'API risponde su http://localhost:8787 e i dati stanno in `bcw.sqlite` (variabili `PORT`, `HOST`, `DATABASE`, più quelle del Worker). Per provarla con BCW-web avviato con `node server.js`, scrivi `http://localhost:8787` in Impostazioni › Account › Server BCW.

Oppure con il runtime vero dei Workers e un D1 locale:

```
echo "CREDENTIALS_KEY=$(openssl rand -base64 32)" > .dev.vars
npm run db:migrate:local
npm run dev
```

Le prove automatiche usano SQLite in memoria e un Classeviva, un App Store, un Google Play e uno Stripe finti:

```
npm test
```

---

## API

Tutte le risposte sono JSON. Gli errori hanno la forma `{ "error": "codice", "message": "testo da mostrare" }`; i codici principali sono `invalid_request`, `unauthorized`, `invalid_credentials`, `username_taken`, `too_many_attempts`, `registration_closed`, `not_found`, `conflict`, `limit_reached`, `too_large`, `quota_exceeded`, `needs_profile_choice`, `classeviva_wrong_credentials`, `classeviva_unauthorized`, `classeviva_unavailable`. Quelli di BCW+ sono nella sua sezione.

Le richieste segnate con (sessione) vogliono `Authorization: Bearer <token>`. Le date sono millisecondi dall'epoca Unix.

### Account BCW

- `GET /`: nome, versione, se la registrazione è aperta, limiti dei file e BCW+ (`plus: { available, stores }`)
- `POST /auth/register` `{ username, password, client? }` → `201 { token, user }`
- `POST /auth/login` `{ username, password, client? }` → `{ token, user }`
- `POST /auth/logout` (sessione): chiude la sessione
- `GET /me` (sessione) → `{ user, limits }`
- `PUT /me/password` (sessione) `{ currentPassword, newPassword }` → `{ token, user }`: nuova sessione, le altre vengono chiuse
- `DELETE /me` (sessione) `{ password }`: elimina l'account BCW e tutti i suoi dati

`user` è `{ id, username, createdAt }`. `client` è un nome facoltativo del dispositivo (anche nell'intestazione `X-BCW-Client`).

### Account Classeviva abbinati

- `GET /accounts` (sessione) → `{ accounts }`
- `POST /accounts` (sessione) `{ username, password, ident? }` → `201 { account, created: true }`, oppure `200` se il profilo era già abbinato (le credenziali vengono aggiornate). Per un genitore con più figli senza `ident` risponde `409 needs_profile_choice` con `choices: [{ ident, name, school }]`. Al massimo 10 account
- `PATCH /accounts/:id` (sessione) `{ name?, school?, position? }`: nome e scuola mostrati, ordine
- `DELETE /accounts/:id` (sessione): scollega l'account (con orario e file)

`account` è `{ id, ident, name, school, credentials: { username, password, ident }, position, createdAt, updatedAt }`.

### Lato Classeviva

Con l'intestazione `X-Classeviva-Ident` (es. `S1234567X`) e una prova che si è entrati in Classeviva con quel profilo:

- `X-Classeviva-Token`: il token delle API vecchie (`rest/v1`)
- oppure `X-Classeviva-Session`: i cookie della sessione delle API nuove (`rest/w1`), come li restituisce `/site-login`. Conta solo `PHPSESSID`

Le richieste:

- `GET /classeviva/links` → `{ ident, links: [{ id, username, linkedAt }] }`: gli account BCW a cui è abbinato il profilo
- `DELETE /classeviva/links/:id`: scollega il profilo da quell'account BCW
- `DELETE /classeviva/links` → `{ removed }`: scollega il profilo da tutti gli account BCW

### Sincronizzazione

- `GET /sync/settings` (sessione) → `{ data, version, updatedAt }` (`data: null, version: 0` se non c'è ancora)
- `PUT /sync/settings` (sessione) `{ data, baseVersion }` → `{ version, updatedAt }`, oppure `409 conflict` con `data`, `version` e `updatedAt` attuali
- `GET /sync/timetable/:accountId` e `PUT /sync/timetable/:accountId`: lo stesso per l'orario di un account abbinato (lo stesso JSON dell'app e del backup dell'orario, massimo 1 MB)

Le impostazioni sono massimo 128 KB. Le app sincronizzano solo le preferenze che valgono su tutti i dispositivi (voti, Dashboard, Orario, compiti fatti, Aspetto) e conservano le chiavi che non conoscono.

### File dell'orario

- `GET /files/:accountId` (sessione) → `{ files: [{ name, type, size, createdAt }], used, quota }`
- `PUT /files/:accountId/:name` (sessione), con il file come corpo e il suo `Content-Type`
- `GET /files/:accountId/:name` (sessione): il file
- `DELETE /files/:accountId/:name` (sessione)

`name` è lo `storedName` dell'allegato nell'orario (lettere, cifre, punto, trattino e trattino basso).

### Richieste di BCW+

- `GET /plus` (sessione) → `{ active, confirmation, expiresAt, purchases }`. `confirmation` è la conferma firmata, `null` senza BCW+. Ogni acquisto è `{ source, purchasedAt, linkedAt, revokedAt, test }`, con `source` uguale a `app_store`, `google_play` o `web`
- `POST /plus/purchases` (sessione): abbina un acquisto fatto nell'app e risponde come `GET /plus` (`201` la prima volta)
  - App Store: `{ source: "app_store", transaction }`, la `jwsRepresentation` della transazione di StoreKit 2
  - Google Play: `{ source: "google_play", purchaseToken }`
  - se è di un altro account BCW risponde `409 purchase_linked_elsewhere` con `username`; con `move: true` lo sposta
- `POST /plus/checkout` (sessione) → `201 { url }`: la pagina di pagamento di Stripe
- `POST /plus/recover` (sessione) `{ from? }`, con le intestazioni del [lato Classeviva](#lato-classeviva): sposta BCW+ dall'account BCW `from`, a cui è abbinato quel profilo, e risponde come `GET /plus`. Senza `from` risponde `409 needs_account_choice` con `accounts: [{ username }]`
- `POST /webhooks/stripe` e `POST /webhooks/apple`: avvisi dei negozi, accettati solo se firmati

Codici d'errore: `plus_unavailable` (501), `store_unavailable` (502), `invalid_purchase` (422), `purchase_pending`, `purchase_refunded`, `purchase_linked_elsewhere`, `test_purchase_expired`, `already_purchased` e `needs_account_choice` (409), `plus_not_found` (404).

### Proxy per Classeviva

- `GET /ping` → `{"ok":true}` con l'intestazione `X-BCW-Proxy`
- `POST /site-login` `{ uid, pwd, ident? }` → `{ loggedIn, session }`: accesso alle API nuove. `session` sono i cookie da rimandare in `X-BCW-Session`; il server non li salva. Per un genitore con più figli serve `ident`, altrimenti `loggedIn` è `false`
- `GET|POST|DELETE /w1/<percorso>` → `https://web.spaggiari.eu/rest/w1/<percorso>`, con `X-BCW-Session` (o `Z-Auth-Token`). La risposta riporta in `X-BCW-Session` i cookie aggiornati. Corpo massimo 10 MB
- `GET|POST /v1/<percorso>` → `https://web.spaggiari.eu/rest/v1/<percorso>`, con `Z-Auth-Token`
- `GET|POST /archive/<aa>/<percorso>` → `https://web<aa>.spaggiari.eu/rest/v1/<percorso>`

---

## Struttura del codice

```
src/
├── worker.js       Punto d'ingresso del Cloudflare Worker
├── app.js          Instradamento e gestori: account, abbinamenti, sincronizzazione, file
├── auth.js         Sessioni e limite dei tentativi
├── classeviva.js   Verifica di credenziali e profili su Classeviva, proxy per il web
├── site.js         API nuove di Classeviva: accesso al sito, cookie, profilo
├── plus.js         BCW+: conferma firmata, acquisti, pagamento, recupero, rimborsi
├── apple.js        App Store: transazioni, stato attuale, avvisi
├── certificates.js Catena dei certificati di Apple
├── google.js       Google Play: acquisti e rimborsi
├── stripe.js       Stripe: pagina di pagamento e avvisi
├── stores.js       Errori comuni ai negozi
├── jws.js          Firme JWS
├── crypto.js       Password, token di sessione, cifratura delle credenziali
└── http.js         Risposte JSON, errori, CORS, lettura del corpo con limite
migrations/         Schema del database (D1 / SQLite)
scripts/            Generazione delle chiavi di BCW+
server/
├── node.js         Server Node con SQLite (prove in locale o server proprio)
└── sqlite.js       Adattatore con l'interfaccia di D1 sopra node:sqlite
test/               Prove con node:test
wrangler.toml       Configurazione del Worker
```

---

## Licenza

Distribuito con licenza MIT. Vedi [LICENSE](LICENSE).
