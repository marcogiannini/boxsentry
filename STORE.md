# Pubblicare BoxSentry sul Microsoft Store

Le app del Microsoft Store vengono **firmate gratis da Microsoft** e non vengono bloccate da
Smart App Control né da SmartScreen. La GitHub Action prepara già il pacchetto `.msix`: servono
solo un account sviluppatore (gratuito per i privati) e tre dati da copiare su GitHub.

La versione dello Store si aggiorna dallo Store: l'aggiornamento automatico di BoxSentry si
disattiva da solo. La scansione automatica programmata usa l'alias `boxsentry.exe` registrato
dal pacchetto.

## 1. Account sviluppatore (una volta sola)

1. Vai su <https://storedeveloper.microsoft.com> e scegli **Individual developer** (gratuito).
2. Accedi con il tuo account Microsoft personale e verifica l'identità con documento e selfie.

## 2. Prenota il nome

1. In <https://partner.microsoft.com/dashboard/apps-and-games/overview> → **New product** → **MSIX or PWA app**.
2. Scrivi **BoxSentry** e prenota il nome.
3. Apri il prodotto → **Product management** → **Product identity** e copia questi tre valori:
   - `Package/Identity/Name` (es. `12345MarcoGiannini.BoxSentry`)
   - `Package/Identity/Publisher` (es. `CN=AB12CD34-…`)
   - `Package/Properties/PublisherDisplayName` (es. `Marco Giannini`)

## 3. Inseriscili su GitHub

<https://github.com/marcogiannini/boxsentry/settings/variables/actions> → scheda **Variables** →
**New repository variable**, tre volte:

| Name | Value |
|---|---|
| `MSIX_IDENTITY_NAME` | `Package/Identity/Name` |
| `MSIX_PUBLISHER` | `Package/Identity/Publisher` |
| `MSIX_PUBLISHER_DISPLAY_NAME` | `Package/Properties/PublisherDisplayName` |

Sono **variabili**, non segreti: non contengono nulla di riservato.

## 4. Scarica il pacchetto

Alla build successiva, nella pagina della build in **Actions** c'è l'artefatto
**microsoft-store** con `BoxSentry-X.Y.Z-store.msix`. (Senza le variabili il file si chiama
`…-store-prova.msix` e lo Store lo rifiuta.) Il pacchetto non va nelle Release di GitHub.

## 5. Invio a Microsoft (Submission)

- **Pricing and availability**: Free, tutti i mercati.
- **Properties**: categoria *Security* (o *Utilities & tools*); URL dell'informativa sulla privacy:
  `https://github.com/marcogiannini/boxsentry/blob/main/PRIVACY.md`; sito web:
  `https://www.marcosbox.com`; contatto per il supporto: `https://github.com/marcogiannini/boxsentry/issues`.
- **Age ratings**: compila il questionario (nessun contenuto per adulti, nessuna chat tra utenti).
- **Packages**: carica il file `.msix`.
- **Store listings**: testi qui sotto e almeno uno screenshot (1366×768 o più grande).
- **Submission options → Restricted capabilities**: per `runFullTrust` incolla la motivazione qui sotto.

### Motivazione per `runFullTrust`

> BoxSentry is a desktop security and privacy checker built with Rust (not UWP). It needs full
> trust to read system security settings (Windows Security Center status, firewall, BitLocker,
> Secure Boot, registry policies, listening ports, saved Wi-Fi security types, browser profiles)
> in read-only mode. It never modifies the system on its own. Source code:
> https://github.com/marcogiannini/boxsentry (MIT).

### Descrizione (italiano)

> BoxSentry controlla la sicurezza e la privacy del tuo computer e ti spiega, passo passo, come
> risolvere ogni problema. Non modifica mai nulla da solo.
>
> • Sistema: aggiornamenti, antivirus, firewall, cifratura del disco, Secure Boot, programmi all'avvio
> • Accesso e dati: blocco schermo, backup, password salvate in chiaro
> • Browser: versioni, HTTPS, DNS cifrato, estensioni, browser dirottati
> • Privacy: telemetria, permessi, posizione GPS nelle foto
> • Rete: porte aperte, DNS falsificato, dispositivi in casa, reti Wi-Fi salvate
> • Identità: email e password nei furti di dati, sicurezza degli account
> • Strumenti: controllo di link, codici QR, email sospette e file scaricati, generatore di password
>
> Niente account, niente pubblicità, niente telemetria. Open source (licenza MIT), da Marco's Box.

### Description (English)

> BoxSentry checks the security and privacy of your computer and explains, step by step, how to
> fix each problem. It never changes anything on its own.
>
> • System: updates, antivirus, firewall, disk encryption, Secure Boot, startup programs
> • Access and data: screen lock, backups, passwords saved in plain text
> • Browsers: versions, HTTPS, encrypted DNS, extensions, hijacked browsers
> • Privacy: telemetry, permissions, GPS location in photos
> • Network: open ports, forged DNS, devices at home, saved Wi-Fi networks
> • Identity: email and passwords in data breaches, account security
> • Tools: check links, QR codes, suspicious emails and downloaded files, password generator
>
> No accounts, no ads, no telemetry. Open source (MIT licence), by Marco's Box.
