<p align="center"><img src="assets/boxsentry-512.png" width="128" alt="BoxSentry"></p>

<h1 align="center">BoxSentry</h1>

<p align="center"><b>Italiano</b> · <a href="README.en.md">English</a> · <a href="README.es.md">Español</a> · <a href="README.fr.md">Français</a> · <a href="README.de.md">Deutsch</a></p>

**Controllo di sicurezza e privacy per Windows, macOS e Linux**, con interfaccia grafica in Rust ([egui](https://github.com/emilk/egui)).
Un progetto di [Marco's Box](https://www.marcosbox.com).

BoxSentry controlla il computer, i browser, la rete di casa e i leak di dati personali. Per ogni problema trovato spiega **come risolverlo**, passo per passo.

**Lingue:** italiano, inglese, francese, tedesco e spagnolo. BoxSentry usa la lingua del sistema; se non è tra queste, usa l'inglese. Si può cambiare lingua dal menu in basso a sinistra.

## Cosa controlla

### Sistema
| | Windows | macOS | Linux |
|---|---|---|---|
| Aggiornamenti in sospeso | Windows Update | softwareupdate | apt / dnf / pacman, Flatpak, Snap |
| Supporto del sistema | Windows 10 a fine vita | fine supporto della versione di macOS | fine supporto della distribuzione, riavvio richiesto |
| Firewall | profili del firewall | Application Firewall | ufw / firewalld / nftables |
| Antivirus | Centro sicurezza (Defender o altri) | – | – |
| Cifratura disco | BitLocker / Crittografia dispositivo | FileVault | LUKS |
| Secure Boot | ✓ | – | ✓ |
| Protezioni di sistema | UAC, SMBv1, Desktop remoto | SIP, Gatekeeper | configurazione SSH |
| Servizi esposti in rete (FTP, Telnet, RDP, VNC, database…) | ✓ | ✓ | ✓ |

Tutti i controlli funzionano **senza permessi di amministratore**.

Inoltre:
- **Programmi installati da aggiornare** con [winget](https://github.com/microsoft/winget-cli) (Windows) e [Homebrew](https://brew.sh) (macOS).
- **Vulnerabilità note corrette dagli aggiornamenti in sospeso** (Debian, Ubuntu, Pop!_OS, Alpine) con [OSV.dev](https://osv.dev): vengono segnalate solo le falle che l'aggiornamento disponibile corregge davvero.
- **Programmi che partono all'avvio** (chiavi Run ed Esecuzione automatica, LaunchAgents, autostart, servizi systemd dell'utente e crontab), con avviso per quelli in posizioni sospette.
- **Windows:** impostazioni di privacy (ID pubblicità, dati di diagnostica facoltativi, esperienze personalizzate) e programmi che hanno usato fotocamera o microfono negli ultimi 30 giorni.
- **Linux:** aggiornamenti automatici di sicurezza, AppArmor/SELinux e difese contro le falle del processore.
- **Strumenti open source già installati:** se c'è [ClamAV](https://www.clamav.net), BoxSentry controlla che le firme siano aggiornate e analizza la cartella Download; se c'è [Lynis](https://cisofy.com/lynis/) (Linux e macOS), ne mostra l'indice di robustezza e gli avvisi.

### Browser
Chrome, Chromium, Edge, Brave, Vivaldi, Firefox e LibreWolf (anche Snap e Flatpak su Linux):
- versione installata confrontata con l'ultima versione **stabile** davvero distribuita (Chrome, Edge, Brave, Vivaldi, Chromium, Firefox, Firefox ESR, LibreWolf): le versioni in prova o appena uscite non vengono segnalate;
- versione di **Thunderbird** (stabile o ESR);
- Navigazione sicura / protezione da phishing disattivata;
- modalità solo HTTPS (Firefox);
- protezione dal tracciamento: cookie di terze parti, DNS sicuro e presenza di un blocco di pubblicità e tracker open source (uBlock Origin, Privacy Badger…);
- estensioni con accesso a tutti i siti o permessi pericolosi.

BoxSentry legge solo i file di configurazione: **non accede mai a cookie, cronologia o password salvate**.

### Rete
- **IP pubblico** su [Shodan InternetDB](https://internetdb.shodan.io): porte aperte, vulnerabilità note (CVE) e segni di telecamere o videoregistratori visibili da internet.
- **UPnP del router**: elenco delle porte aperte in automatico, con avviso se puntano a una telecamera.
- **Telecamere nella rete locale** tramite ONVIF (WS-Discovery).
- **Wi-Fi in uso**: avviso se la rete è aperta o usa protezioni superate come WEP o WPA.
- **La tua connessione**: IP locale (assegnato dal router o impostato a mano), router, IP pubblico IPv4 e IPv6 (con un'indicazione se è probabilmente statico o dinamico), operatore, nome inverso e presenza di CGNAT o di un secondo router.
- **Server DNS**: chi risponde alle richieste DNS (router, operatore o servizi noti come Cloudflare e Quad9) e avviso se il server è sconosciuto, segnale tipico di DNS dirottati da malware o da un router manomesso.
- **Test di velocità** su richiesta (download, upload, latenza e jitter) con i server di test di Cloudflare: non fa parte del controllo completo e non conta nel punteggio.

BoxSentry analizza solo il tuo IP pubblico e la rete a cui è collegato il computer.

### Leak e privacy
- **Email** → [XposedOrNot](https://xposedornot.com) e API pubblica di [LeakCheck](https://leakcheck.io): elenco dei data breach in cui compare e quali dati sono stati esposti.
- **Numero di telefono** → nessun servizio gratuito offre la ricerca dei numeri di telefono tramite API. Con una chiave **LeakCheck Pro** (facoltativa, salvata solo sul computer) BoxSentry controlla il numero in automatico; senza chiave mostra come proteggere il numero e la verifica gratuita da fare nel browser.
- **Password** → [Pwned Passwords](https://haveibeenpwned.com/Passwords) con *k-anonymity*: la password viene trasformata in hash SHA-1 sul computer e al servizio arrivano **solo i primi 5 caratteri dell'hash**. La password non lascia mai il computer e viene cancellata dalla memoria dopo il controllo.
- **Robustezza della password** calcolata sul computer con [zxcvbn](https://github.com/dropbox/zxcvbn) (punteggio e tempo stimato per indovinarla).
- **Email sospetta** → incolla il mittente di un messaggio ricevuto (anche con il nome, es. `PayPal <avviso@pay-pal.xyz>`) e BoxSentry dice se è probabilmente falso. Sul computer cerca le imitazioni di banche, Poste, corrieri, enti pubblici e servizi famosi: lettere scambiate (`paypa1.com`), caratteri di altri alfabeti, errori di battitura (`amazom.it`), marchio dentro un dominio non ufficiale (`poste.it.accesso-sicuro.com`), nome del mittente che non corrisponde all'indirizzo, caselle gratuite che si spacciano per aziende ed estensioni usate per le truffe. Online, con servizi gratuiti senza chiave, controlla se il dominio esiste e riceve email, se ha SPF e DMARC (DNS-over-HTTPS di Cloudflare), da quanto è registrato ([RDAP](https://rdap.org)), se è un servizio di email usa e getta ([disposable-email-domains](https://github.com/disposable-email-domains/disposable-email-domains)) e se l'indirizzo è segnalato da [StopForumSpam](https://www.stopforumspam.com). Il risultato non conta nel punteggio di sicurezza.
- **Verifica in due passaggi**: per i servizi coinvolti in un leak, il link alla guida per attivarla, da [2fa.directory](https://2fa.directory).

Email e password usano servizi gratuiti che non richiedono chiavi API.

### Report di sicurezza
Il pulsante **Esporta report** salva un report HTML con punteggio di sicurezza (0–100), elenco delle priorità e soluzioni per ogni problema. Si apre in qualsiasi browser e si può stampare o salvare in PDF. Nel report email e numeri di telefono sono parzialmente nascosti.

Dal terminale: `boxsentry --report report.html`

### Aggiornamenti, tema e trasparenza
- **Aggiornamenti automatici:** all'avvio BoxSentry controlla su GitHub se c'è una nuova versione e la installa con il pulsante «Aggiorna ora», qualunque sia il tipo di installazione (portabile, installer, app macOS, AppImage, .deb/.rpm). Ogni file viene verificato con l'impronta SHA-256 pubblicata; se non corrisponde, l'aggiornamento viene rifiutato. Il controllo si può disattivare in «Informazioni».
- **Tema chiaro, scuro o come il sistema**, dai pulsanti in basso a sinistra.
- **Avviso al primo avvio** che spiega cosa resta sul computer e cosa viene inviato, a quali servizi. Si può rileggere da «Informazioni» → «Come funziona la scansione».

## Download

Scarica l'ultima versione dalla pagina [Releases](https://github.com/marcogiannini/boxsentry/releases/latest). Per ogni sistema c'è una versione **portabile** (si avvia senza installare nulla e salva le impostazioni nella sua cartella) e una **installabile**.

| Sistema | Portabile | Installabile |
|---|---|---|
| Windows 10/11 (64 bit) | `BoxSentry-X.Y.Z-windows-x64-portable.zip` | `BoxSentry-X.Y.Z-windows-x64-setup.exe` |
| macOS 11+ (Intel e Apple Silicon) | `BoxSentry-X.Y.Z-macos-universal.zip` | `BoxSentry-X.Y.Z-macos-universal.dmg` |
| Linux x86_64 | `BoxSentry-X.Y.Z-linux-x86_64.AppImage` / `.tar.gz` | `.deb` (Ubuntu/Debian) / `.rpm` (Fedora) |

**Windows:** SmartScreen potrebbe mostrare un avviso perché l'eseguibile non è firmato: clic su «Ulteriori informazioni» → «Esegui comunque». L'installer non richiede i permessi di amministratore (installa per l'utente corrente) e si può disinstallare da Impostazioni → App. Alcuni antivirus (per esempio Bitdefender) possono segnalare per errore un programma nuovo e non firmato: potete verificare il file confrontando la sua impronta con `SHA256SUMS.txt` e segnalare il falso positivo al produttore dell'antivirus.

**macOS:** l'app non è firmata con un certificato Apple. Al primo avvio fai clic destro su BoxSentry → Apri, oppure vai in Impostazioni di Sistema → Privacy e sicurezza → Apri comunque.

**Linux (AppImage):** `chmod +x BoxSentry-*.AppImage` e poi avvialo con un doppio clic.

## Compilare dai sorgenti

Serve [Rust](https://rustup.rs) (versione stabile recente).

```bash
# Linux: dipendenze per l'interfaccia grafica
sudo apt install libxkbcommon-dev libwayland-dev libgl1-mesa-dev libx11-dev   # Ubuntu/Debian
sudo dnf install libxkbcommon-devel wayland-devel mesa-libGL-devel libX11-devel # Fedora

cargo run --release
```

Rapporto testuale nel terminale (senza interfaccia grafica):

```bash
cargo run --release -- --cli                    # rapporto nel terminale
cargo run --release -- --report report.html     # report HTML
```

## Pubblicare una nuova versione

È tutto automatico con GitHub Actions:

1. Aggiorna `version` in `Cargo.toml` (es. `0.2.0`).
2. Facoltativo: scrivi le novità in `.github/release-notes/v0.2.0.md`.
3. Fai commit e push su `main`.

GitHub compila le versioni portabili e installabili per Windows, macOS e Linux, crea il tag `v0.2.0` e pubblica la Release con tutti i file. A ogni push i pacchetti vengono comunque compilati (scaricabili dalla scheda Actions); la Release viene creata solo quando la versione cambia.

## Traduzioni

I testi sono nei file `locales/*.yml` (formato [rust-i18n](https://github.com/longbridge/rust-i18n)): ogni chiave contiene le 5 lingue. Per correggere una traduzione basta modificare il file YAML; per aggiungere una lingua, aggiungi il suo codice a ogni chiave e in `src/i18n.rs`.

## Struttura del codice

```
src/
├── main.rs              avvio dell'app e modalità --cli / --report
├── app.rs               interfaccia grafica (egui)
├── i18n.rs              scelta della lingua
├── config.rs            impostazioni salvate (lingua, chiave LeakCheck)
├── report.rs            report HTML e testuale
├── model.rs             risultati (Finding) e gravità
├── util.rs              comandi di sistema, client HTTP, confronto versioni
└── checks/
    ├── system/          controlli Windows, macOS, Linux + porte in ascolto
    ├── browser.rs       versioni, Navigazione sicura, estensioni
    ├── network.rs       Shodan InternetDB, UPnP, telecamere ONVIF
    ├── leaks.rs         email, telefono e password
    └── sender.rs        mittenti sospetti
locales/                 traduzioni (IT, EN, FR, DE, ES)
```

## Limiti

BoxSentry controlla lo **stato di sicurezza** del computer: non è un antivirus e non sostituisce uno scanner di vulnerabilità professionale. Alcuni risultati dipendono da servizi esterni che possono cambiare o essere temporaneamente non disponibili.

## Licenza

BoxSentry è software libero rilasciato con licenza [MIT](LICENSE) © 2026 Marco Giannini - Marco's Box.

<p align="center"><a href="https://www.marcosbox.com"><img src="assets/logo-on-light.png" width="300" alt="Marco's Box"></a></p>
