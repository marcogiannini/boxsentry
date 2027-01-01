<p align="center"><img src="assets/boxsentry-512.png" width="128" alt="BoxSentry"></p>

<h1 align="center">BoxSentry</h1>

<p align="center"><b>Italiano</b> · <a href="README.en.md">English</a> · <a href="README.es.md">Español</a> · <a href="README.fr.md">Français</a> · <a href="README.de.md">Deutsch</a></p>

<p align="center"><a href="https://ko-fi.com/marcosbox"><img src="https://img.shields.io/badge/Ko--fi-Sostieni_BoxSentry-FF5E5B?logo=ko-fi&logoColor=white" alt="Ko-fi"></a></p>

**Controllo di sicurezza e privacy per Windows, macOS e Linux**, con interfaccia grafica in Rust ([egui](https://github.com/emilk/egui)).
Creato da **Marco Giannini** – [Marco's Box](https://www.marcosbox.com) · Contatti: [info@marcosbox.com](mailto:info@marcosbox.com) · Sito: [marcogiannini.github.io/boxsentry](https://marcogiannini.github.io/boxsentry/)

BoxSentry controlla il computer in sei aree: **Sistema**, **Accesso e dati**, **Browser**, **Privacy**, **Rete** e **Leak e identità**. Per ogni problema trovato spiega **come risolverlo**, passo per passo, e non modifica mai nulla da solo.

**Lingue:** italiano, inglese, francese, tedesco e spagnolo. BoxSentry usa la lingua del sistema; se non è tra queste, usa l'inglese. La lingua si può cambiare dalle Impostazioni.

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
- **Programmi in esecuzione con nomi sospetti** (Windows): nomi di virus e strumenti di attacco noti (Mimikatz, njRAT, XMRig…), finti processi di Windows fuori dalla cartella di sistema (svchost.exe in AppData), nomi che li imitano (scvhost.exe, svch0st.exe), doppie estensioni (fattura.pdf.exe) e programmi senza firma digitale avviati da cartelle temporanee, Download o Cestino. BoxSentry non chiude e non cancella nulla.
- **Attività pianificate sospette**: su Windows l'Utilità di pianificazione (attività che partono da cartelle temporanee o Download, PowerShell nascosto, attività nascoste fuori dalle cartelle di sistema), su Linux /etc/crontab e /etc/cron.d, su macOS il crontab. Segnala anche le attività comparse di recente.
- **Programmi di controllo remoto** (Windows, macOS, Linux): AnyDesk, TeamViewer, RustDesk, Supremo, UltraViewer, ScreenConnect, Assistenza rapida e altri. Se uno è aperto avvisa e spiega cosa fare se qualcuno te l'ha fatto installare al telefono (truffa del «finto tecnico»).
- **Protezione antimanomissioni di Defender e SmartScreen** (Windows): impediscono ai malware di spegnere l'antivirus e avvisano prima di aprire programmi poco conosciuti.
- **Macro di Office e LibreOffice**: avvisa se Word, Excel, PowerPoint (Windows e Mac) o LibreOffice eseguono le macro dei documenti senza chiedere.
- **Programmi che partono all'avvio** (chiavi Run ed Esecuzione automatica, LaunchAgents, autostart, servizi systemd dell'utente e crontab), con avviso per quelli in posizioni sospette.
- **Aggiornamenti del firmware** (BIOS/UEFI, SSD, dock…) con [fwupd](https://fwupd.org) su Linux.
- **Servizi raggiungibili dagli altri dispositivi della rete**, con il nome del servizio quando è noto, e **porte dei container Docker** aperte a tutta la rete (anche quelle che scavalcano ufw/firewalld).
- **File hosts** che devia o blocca siti importanti (banche, aggiornamenti, antivirus), **proxy di sistema** e script PAC, **certificati radice aggiunti** (Linux e macOS, con avviso per quelli noti come pericolosi, es. Superfish, e per gli strumenti che intercettano il traffico cifrato).
- **Protezioni avanzate di Windows** (dal registro, senza PowerShell): integrità della memoria, protezione LSA, Smart App Control, blocco delle app potenzialmente indesiderate e accesso alle cartelle controllato.
- **XProtect** (macOS): avviso se l'antimalware integrato non si aggiorna da più di 60 giorni.
- **Linux**: `sudo` senza password per tutti i comandi e cartelle del PATH scrivibili da chiunque.
- **Linux:** aggiornamenti automatici di sicurezza, AppArmor/SELinux e difese contro le falle del processore.
- **Strumenti open source già installati:** se c'è [ClamAV](https://www.clamav.net), BoxSentry controlla che le firme siano aggiornate e analizza la cartella Download; se c'è [Lynis](https://cisofy.com/lynis/) (Linux e macOS), ne mostra l'indice di robustezza e gli avvisi.

### Accesso e dati
- **Blocco dello schermo**: attivo e dopo quanti minuti (GNOME, KDE, Cinnamon, MATE, Windows, macOS).
- **Accesso automatico** senza password (GDM, SDDM, LightDM, Windows, macOS) e **account ospite** (macOS e LightDM).
- **Backup**: Cronologia file e OneDrive (Windows), Time Machine (macOS), Déjà Dup, Pika Backup, Vorta, Back In Time, Kup, restic/borg pianificati (Linux), con la data dell'ultimo backup quando si riesce a leggerla. Timeshift e Snapper vengono riconosciuti come istantanee del sistema, non come backup dei documenti.
- **Password e token salvati in chiaro** (Linux e macOS) nei file di Git, AWS, GitHub CLI, Docker, npm, PyPI, FileZilla, `.netrc`, `.pgpass` e nei file `.env` della cartella personale e del desktop. I valori non vengono mai mostrati né inviati.
- **Chiavi SSH senza passphrase** (Linux e macOS) in `~/.ssh` (anche PuTTY).
- **Password salvate nei browser senza protezione** (Linux e macOS): Firefox, LibreWolf e Thunderbird senza password principale; Chrome, Edge, Brave e Vivaldi su Linux senza portachiavi (chiave fissa). BoxSentry controlla solo la protezione, **non legge né decifra le password**.

Su Windows i controlli su password, token e chiavi salvati non vengono fatti: leggere quei file è proprio ciò che fanno i malware che rubano dati, e gli antivirus mettono in quarantena qualsiasi programma che lo faccia, anche solo per controllarli.

### Browser
Chrome, Chromium, Edge, Brave, Vivaldi, Firefox e LibreWolf (anche Snap e Flatpak su Linux):
- versione installata confrontata con l'ultima versione **stabile** davvero distribuita (Chrome, Edge, Brave, Vivaldi, Chromium, Firefox, Firefox ESR, LibreWolf): le versioni in prova o appena uscite non vengono segnalate;
- versione di **Thunderbird** (stabile o ESR);
- Navigazione sicura / protezione da phishing disattivata;
- modalità solo HTTPS (Firefox);
- protezione dal tracciamento: cookie di terze parti, DNS sicuro e presenza di un blocco di pubblicità e tracker open source (uBlock Origin, Privacy Badger…) e invio di statistiche d'uso al produttore del browser;
- estensioni con accesso a tutti i siti o permessi pericolosi.
- **Browser dirottati**: motore di ricerca sconosciuto, pagina iniziale che porta a un finto motore di ricerca e **criteri** («Gestito dalla tua organizzazione») che impongono estensioni, ricerca, pagina iniziale o proxy in Chrome, Edge, Brave, Vivaldi e Firefox: il segno tipico degli adware.

BoxSentry legge solo i file di configurazione: **non accede mai a cookie e cronologia**, e delle password salvate controlla solo se sono protette, senza leggerle.

### Privacy
- **Dati inviati al produttore**: Windows (ID pubblicità, dati di diagnostica facoltativi, esperienze personalizzate, riconoscimento vocale online, posizione), macOS (analisi del Mac, annunci personalizzati, miglioramento di Siri), Linux (popularity-contest, whoopsie, ubuntu-report, ABRT, feedback di KDE, servizi di localizzazione di GNOME).
- **Fotocamera, microfono e posizione**: i programmi che li hanno usati negli ultimi 30 giorni (Windows).
- **Bluetooth** visibile agli altri dispositivi o acceso senza dispositivi associati (Linux).
- **App Flatpak** che possono leggere tutta la cartella personale o il sistema, con i consigli per limitarle con Flatseal.
- **Foto con la posizione GPS**: BoxSentry cerca le coordinate nelle foto (JPEG, HEIC/HEIF, AVIF, PNG, WebP, TIFF, DNG) di una cartella e, se lo chiedi, le toglie. Viene azzerata solo la posizione: l'immagine non viene ricompressa e il file mantiene dimensione e data. Tutto avviene sul computer.

### Rete
- **IP pubblico** su [Shodan InternetDB](https://internetdb.shodan.io): porte aperte, vulnerabilità note (CVE) e segni di telecamere o videoregistratori visibili da internet.
- **UPnP del router**: elenco delle porte aperte in automatico, con avviso se puntano a una telecamera.
- **Telecamere nella rete locale** tramite ONVIF (WS-Discovery).
- **Wi-Fi in uso**: avviso se la rete è aperta o usa protezioni superate come WEP o WPA.
- **La tua connessione**: IP locale (assegnato dal router o impostato a mano), router, IP pubblico IPv4 e IPv6 (con un'indicazione se è probabilmente statico o dinamico), operatore, nome inverso e presenza di CGNAT o di un secondo router.
- **Server DNS**: chi risponde alle richieste DNS (router, operatore o servizi noti come Cloudflare e Quad9) e avviso se il server è sconosciuto, segnale tipico di DNS dirottati da malware o da un router manomesso.
- **Test di velocità** su richiesta (download, upload, latenza e jitter) con i server di test di Cloudflare: non fa parte del controllo completo e non conta nel punteggio.

BoxSentry analizza solo il tuo IP pubblico e la rete a cui è collegato il computer.
- **DNS falsificato**: confronta le risposte del DNS in uso per nomi con indirizzi fissi (1.1.1.1, 8.8.8.8, 9.9.9.9), per scoprire un router manomesso; segnala anche gli operatori che reindirizzano gli indirizzi sbagliati su pagine pubblicitarie.
- **Dispositivi sulla rete**: elenco di chi è collegato (nome, produttore, IP, MAC), con i dispositivi nuovi evidenziati. Nessuna scansione delle porte: si legge la tabella ARP e si chiedono i nomi al router e via mDNS.
- **Reti Wi-Fi salvate** (Windows e Linux): avviso per le reti aperte a cui il computer si collega da solo e per quelle con protezioni superate (WEP, WPA con TKIP). Si leggono solo nome e tipo di protezione, mai le password.

### Leak e identità
- **Email** → [XposedOrNot](https://xposedornot.com) e API pubblica di [LeakCheck](https://leakcheck.io): elenco dei data breach in cui compare e quali dati sono stati esposti.
- **Numero di telefono** → nessun servizio gratuito offre la ricerca dei numeri di telefono tramite API. Con una chiave **LeakCheck Pro** (facoltativa, salvata solo sul computer) BoxSentry controlla il numero in automatico; senza chiave mostra come proteggere il numero e la verifica gratuita da fare nel browser.
- **Registro pubblico delle opposizioni**: per i numeri italiani, come iscriversi per bloccare le telefonate commerciali.
- **Password** → [Pwned Passwords](https://haveibeenpwned.com/Passwords) con *k-anonymity*: la password viene trasformata in hash SHA-1 sul computer e al servizio arrivano **solo i primi 5 caratteri dell'hash**. La password non lascia mai il computer e viene cancellata dalla memoria dopo il controllo.
- **Robustezza della password** calcolata sul computer con [zxcvbn](https://github.com/dropbox/zxcvbn) (punteggio e tempo stimato per indovinarla).
- **Email sospetta** → incolla il mittente di un messaggio ricevuto (anche con il nome, es. `PayPal <avviso@pay-pal.xyz>`) e BoxSentry dice se è probabilmente falso. Sul computer cerca le imitazioni di banche, Poste, corrieri, enti pubblici e servizi famosi: lettere scambiate (`paypa1.com`), caratteri di altri alfabeti, errori di battitura (`amazom.it`), marchio dentro un dominio non ufficiale (`poste.it.accesso-sicuro.com`), nome del mittente che non corrisponde all'indirizzo, caselle gratuite che si spacciano per aziende ed estensioni usate per le truffe. Online, con servizi gratuiti senza chiave, controlla se il dominio esiste e riceve email, se ha SPF e DMARC (DNS-over-HTTPS di Cloudflare), da quanto è registrato ([RDAP](https://rdap.org)), se è un servizio di email usa e getta ([disposable-email-domains](https://github.com/disposable-email-domains/disposable-email-domains)) e se l'indirizzo è segnalato da [StopForumSpam](https://www.stopforumspam.com). Il risultato non conta nel punteggio di sicurezza.
- **Il tuo dominio email** → SPF, DKIM (selettori più comuni), DMARC, MX e DNSSEC, per sapere se qualcuno può spedire email fingendosi il tuo dominio. Si leggono solo record DNS pubblici. Il risultato non conta nel punteggio.
- **Verifica in due passaggi**: per i servizi coinvolti in un leak, il link alla guida per attivarla, da [2fa.directory](https://2fa.directory).
- **Sicurezza degli account**: lista di controllo per Google, Microsoft, Apple, Facebook/Instagram, WhatsApp, Amazon, PayPal, SPID/CIE, banca ed email (verifica in due passaggi, dati di recupero, dispositivi collegati…), con il link alla pagina della sicurezza di ognuno. Le spunte restano sul computer.

Email e password usano servizi gratuiti che non richiedono chiavi API.

### Report di sicurezza
Il pulsante **Esporta report** salva un report HTML con punteggio di sicurezza (0–100), elenco delle priorità e soluzioni per ogni problema. Si apre in qualsiasi browser e si può stampare o salvare in PDF. Nel report email e numeri di telefono sono parzialmente nascosti.

Dal terminale (anche su un server via SSH): `boxsentry --cli` (rapporto testuale), `boxsentry --json` (risultati in JSON), `boxsentry --report report.html`, `boxsentry --help`. Codice di uscita: 0 = nessun problema, 1 = problemi da sistemare, 2 = problemi gravi.

### Strumenti
- **Controlla un link** ricevuto per email, SMS o WhatsApp, senza aprirlo: nomi di banche e servizi usati da siti non ufficiali (Poste, PayPal, Amazon, Intesa, UniCredit, INPS…), nomi quasi uguali, caratteri ingannevoli, indirizzi numerici, link accorciati (si vede dove portano), età del dominio (RDAP) e liste pubbliche di phishing (OpenPhish, Phishing Army).
- **Controlla un file scaricato** (anche trascinandolo nella finestra): viene cercata solo l'impronta del file nel Malware Hash Registry di Team Cymru e in CIRCL hashlookup, con il link a VirusTotal. Il file non lascia il computer.
- **Generatore di password e passphrase**, tutto in locale, con la stima della robustezza.
- **Leggi un codice QR** da una foto o da uno screenshot (anche trascinandolo nella finestra): il link viene letto e passato al controllo dei link, senza aprirlo.
- **Analizza un'email**: incolla il messaggio originale (intestazioni e testo) e BoxSentry mostra da quale server è partito, l'esito di SPF, DKIM e DMARC, se le risposte vanno a un altro indirizzo, i link camuffati (il testo mostra un sito, il link porta a un altro) e i link sospetti. Il testo resta sul computer; online viene controllato solo il mittente, come in «Email sospetta».
- **Controlla le password esportate**: scegli il file CSV esportato da Chrome, Edge, Brave, Firefox, Bitwarden, KeePass o 1Password e BoxSentry trova le password già rubate, quelle riutilizzate su più siti e quelle deboli. Le password non vengono mai mostrate né salvate (per quelle rubate si inviano solo i primi 5 caratteri dell'impronta) e alla fine un pulsante cancella il file.
- **Test della VPN**: con la VPN accesa controlla se IPv4, IPv6 e richieste DNS escono tutti dalla stessa rete, e segnala le perdite (IPv6 leak, DNS leak) con il paese e la rete da cui sembri collegato.
- **Documenti sensibili dimenticati**: cerca in Download, Desktop, Documenti e Immagini scansioni di documenti d'identità, estratti conto e buste paga, file con IBAN, numeri di carta o codice fiscale, export di password e chiavi private in chiaro. Tutto resta sul computer e i dati trovati non vengono mostrati.

### Storico e scansione automatica
- **Andamento**: dopo ogni controllo completo la Panoramica mostra il confronto con il precedente (punteggio, problemi risolti e nuovi) e il grafico degli ultimi punteggi. Lo storico (data, punteggio e titoli dei problemi) resta sul computer e si cancella dalle Impostazioni.
- **Scansione automatica** ogni giorno o ogni settimana, dalle Impostazioni: BoxSentry controlla il computer senza aprire la finestra e manda una notifica solo se trova problemi nuovi o gravi. Usa un timer systemd dell'utente (Linux), un'operazione pianificata (Windows) o un LaunchAgent (macOS), senza permessi di amministratore.
- **Prima apertura guidata**: la prima volta la Panoramica mostra tre passi (avvia il controllo, sistema i problemi gravi, attiva il controllo settimanale), ognuno con la spunta quando è fatto.
- **Le cose più importanti da sistemare**: subito sotto il punteggio compaiono i tre problemi più gravi, con il pulsante per aprire la loro sezione.
- **«Sbagliato?»**: se un avviso è un falso allarme, il pulsante apre su GitHub una segnalazione già compilata con il nome del controllo, la versione e il sistema operativo. Nessun dato personale: la puoi leggere prima di inviarla.
- **Ignora un problema**: per i problemi che conosci e accetti (pulsante «Ignora»). Non contano più nel punteggio, nel report e nella scansione automatica e restano in fondo alla loro sezione, da cui si ripristinano.
- **Sorveglianza** durante la scansione automatica: notifica quando un'email scelta compare in un nuovo furto di dati o quando un dispositivo nuovo si collega alla rete.
- **Cosa è cambiato**: programmi all'avvio, estensioni dei browser, servizi raggiungibili dalla rete, certificati radice e reti Wi-Fi salvate comparsi negli ultimi 7 giorni vengono segnalati, anche dalla scansione automatica. È il modo più semplice per accorgersi di un programma che si è installato da solo.

### Aggiornamenti, tema e trasparenza
- **Aggiornamenti automatici:** all'avvio BoxSentry controlla su GitHub se c'è una nuova versione e la installa con il pulsante «Aggiorna ora», qualunque sia il tipo di installazione (portabile, installer, app macOS, AppImage, .deb/.rpm). Ogni file viene verificato con l'impronta SHA-256 pubblicata; se non corrisponde, l'aggiornamento viene rifiutato. Il controllo all'avvio si può disattivare dalle Impostazioni. Dalla versione 0.9.1 ogni file della Release è firmato con [minisign](https://jedisct1.github.io/minisign/) e l'aggiornamento viene installato solo se la firma è valida. Le novità della versione si leggono direttamente nella finestra, una versione si può saltare («Salta questa versione») e, se la connessione cade durante lo scaricamento, BoxSentry riprova da solo.
- **Tema chiaro, scuro o come il sistema**, dal pulsante in basso a sinistra o dalle Impostazioni. Il tema predefinito è quello scuro.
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
cargo run --release -- --json                   # risultati in JSON
```

## Pubblicare una nuova versione

È tutto automatico con GitHub Actions:

1. Aggiorna `version` in `Cargo.toml` (es. `0.2.0`).
2. Facoltativo: scrivi le novità in `.github/release-notes/v0.2.0.md`.
3. Fai commit e push su `main`.

GitHub compila le versioni portabili e installabili per Windows, macOS e Linux, crea il tag `v0.2.0` e pubblica la Release con tutti i file. A ogni push i pacchetti vengono comunque compilati (scaricabili dalla scheda Actions); la Release viene creata solo quando la versione cambia.

Per firmare i file serve il segreto `MINISIGN_SECRET_KEY` nelle impostazioni del repository (Settings → Secrets and variables → Actions): dalla versione 0.9.1 la Release non viene pubblicata senza. A ogni build viene anche eseguito `cargo audit`, che blocca la Release se una dipendenza ha una vulnerabilità nota.

## Traduzioni

I testi sono nei file `locales/*.yml` (formato [rust-i18n](https://github.com/longbridge/rust-i18n)): ogni chiave contiene le 5 lingue. Per correggere una traduzione basta modificare il file YAML; per aggiungere una lingua, aggiungi il suo codice a ogni chiave e in `src/i18n.rs`.

## Struttura del codice

```
src/
├── main.rs              avvio dell'app e modalità --cli / --json / --report / --background-scan
├── app/                 interfaccia grafica (egui)
│   ├── mod.rs           stato dell'app, scansioni e schede dei problemi
│   ├── home.rs          Panoramica, guida della prima apertura e priorità
│   ├── sections.rs      pagine delle sei aree
│   ├── tools.rs         Strumenti
│   ├── leaks.rs         Leak e identità
│   ├── cards.rs         andamento, foto e dati della connessione
│   ├── settings.rs      Impostazioni e Informazioni
│   ├── sidebar.rs       barra laterale
│   └── dialogs.rs       finestre di conferma e di aggiornamento
├── accounts.rs          lista di controllo della sicurezza degli account
├── style.rs             colori, temi e componenti grafici
├── i18n.rs              scelta della lingua
├── config.rs            impostazioni salvate (lingua, tema, chiave LeakCheck, scansione automatica)
├── history.rs           storico delle scansioni
├── inventory.rs         cosa è cambiato dall'ultima scansione
├── schedule.rs          scansione automatica (systemd, Utilità di pianificazione, launchd) e notifiche
├── report.rs            report HTML e testuale
├── model.rs             risultati (Finding), gravità, aree e punteggio
├── updater.rs           aggiornamento automatico verificato con SHA-256 e firma minisign
├── util.rs              comandi di sistema, client HTTP, confronto versioni
└── checks/
    ├── system/          Sistema: Windows, macOS, Linux, fine supporto (eol.rs), porte in ascolto, Docker,
    │                    hosts, proxy e certificati (trust.rs)
    ├── software.rs      programmi da aggiornare (winget, Homebrew) e vulnerabilità note (OSV.dev)
    ├── tasks.rs         attività pianificate
    ├── remote.rs        programmi di controllo remoto
    ├── macros.rs        macro di Office e LibreOffice
    ├── winprotect.rs    antimanomissioni di Defender e SmartScreen (Windows)
    ├── processes.rs     programmi in esecuzione con nomi sospetti (Windows)
    ├── startup.rs       programmi all'avvio e operazioni pianificate
    ├── vpntest.rs       test della VPN (IPv4, IPv6, DNS)
    ├── tools.rs         ClamAV e Lynis
    ├── access.rs        Accesso e dati: blocco schermo, accesso automatico, backup, password e chiavi in chiaro
    ├── mozpass.rs       protezione delle password salvate nei browser
    ├── browser.rs       Browser: versioni, Navigazione sicura, tracciamento, estensioni
    ├── hijack.rs        browser dirottati: motore di ricerca, pagina iniziale, criteri
    ├── privacy.rs       Privacy: telemetria, Bluetooth, permessi Flatpak
    ├── photos.rs        foto con la posizione GPS (ricerca e rimozione)
    ├── network.rs       Rete: Shodan InternetDB, UPnP, telecamere ONVIF, Wi-Fi
    ├── wifi.rs          reti Wi-Fi salvate
    ├── netinfo.rs       dati della connessione e server DNS
    ├── speedtest.rs     test di velocità
    ├── leaks.rs         Leak e identità: email, telefono e password
    ├── sender.rs        mittenti sospetti
    ├── sensitive.rs     documenti sensibili dimenticati
    ├── headers.rs       analisi di un'email (intestazioni, SPF/DKIM/DMARC, link)
    ├── link.rs          controllo di un link sospetto
    ├── pwaudit.rs       controllo delle password esportate (CSV)
    ├── qr.rs            lettura dei codici QR
    ├── filecheck.rs     controllo di un file tramite la sua impronta
    ├── passgen.rs       generatore di password e passphrase
    ├── lan.rs           dispositivi sulla rete
    └── domain.rs        SPF, DKIM, DMARC di un dominio
locales/                 traduzioni (IT, EN, FR, DE, ES)
```

## Prove su Windows e macOS

La lista delle prove da fare su computer veri prima di un rilascio è in [TESTING.md](TESTING.md).

## Limiti

BoxSentry controlla lo **stato di sicurezza** del computer: non è un antivirus e non sostituisce uno scanner di vulnerabilità professionale. Alcuni risultati dipendono da servizi esterni che possono cambiare o essere temporaneamente non disponibili.

## Firma del codice

Le versioni per Windows saranno firmate gratuitamente da [SignPath.io](https://about.signpath.io), con un certificato di [SignPath Foundation](https://signpath.org) (richiesta in corso: vedi [SIGNING.md](SIGNING.md)).

- Vengono firmati solo i file compilati da GitHub Actions a partire da questo repository, per le release pubblicate.
- Autore e approvatore delle firme: Marco Giannini ([@marcogiannini](https://github.com/marcogiannini)).
- Privacy: BoxSentry non trasferisce dati se non quelli descritti nell'avviso «Come funziona la scansione» e nell'[informativa sulla privacy](PRIVACY.md).

## Sostieni il progetto

BoxSentry è gratuito, open source, senza pubblicità e senza tracciamento, e resterà così. Se ti è utile puoi sostenerne lo sviluppo con una donazione su **[Ko-fi](https://ko-fi.com/marcosbox)**: anche un caffè aiuta. Lo stesso link è nel programma, nella barra laterale («Sostieni BoxSentry») e in Informazioni.

## Licenza

BoxSentry è software libero rilasciato con licenza [MIT](LICENSE) © 2026 Marco Giannini - Marco's Box.

<p align="center"><a href="https://www.marcosbox.com"><img src="assets/logo-on-light.png" width="300" alt="Marco's Box"></a></p>
