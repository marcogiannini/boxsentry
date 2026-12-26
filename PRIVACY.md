# BoxSentry — Privacy Policy

*[Italiano più sotto](#informativa-sulla-privacy)*

Last updated: 22 December 2026

BoxSentry is a free, open-source security and privacy checker for Windows, macOS and Linux, developed by Marco Giannini (Marco's Box). This policy covers the desktop program published at https://github.com/marcogiannini/boxsentry.

## Summary

- BoxSentry has **no accounts, no ads, no telemetry and no usage statistics**.
- The author **does not collect, receive or store any data** about you or your computer. There is no BoxSentry server.
- All checks of the computer (system, access and data, browsers, privacy, network settings) run **locally**. Results, settings, scan history, the list used to detect what changed since the last scan (startup programs, browser extensions, ports, root certificates, saved Wi-Fi names) and the account checklist ticks are saved only on your computer.
- BoxSentry **never changes your system on its own**: it only reads settings and suggests what to do.

## When BoxSentry connects to the Internet

BoxSentry contacts third-party services only to perform checks that you start, or features that you turn on. Only the minimum data needed for each check is sent:

| Feature | Service | Data sent |
|---|---|---|
| Email in data breaches (on request) | XposedOrNot, LeakCheck | the email address you type |
| Stolen password check (on request) | Have I Been Pwned (Pwned Passwords) | only the first 5 characters of the password's SHA-1 hash (k-anonymity); the password never leaves the computer |
| Disposable email check | GitHub (public list download) | nothing personal |
| Public IP and exposed ports | ipify, Shodan InternetDB | your public IP address |
| Network information | Team Cymru (DNS), Google / Cloudflare DNS-over-HTTPS | your public IP address or the names being checked |
| DNS hijack check | Google / Cloudflare DNS-over-HTTPS | fixed test names |
| Speed test (on request) | Cloudflare (speed.cloudflare.com) | test traffic only |
| Email analysis (on request) | same services as the sender check (DNS-over-HTTPS, rdap.org, StopForumSpam, disposable list) | only the sender's address and domain; the pasted message stays on the computer |
| Exported password check (on request) | Have I Been Pwned (Pwned Passwords) | only the first 5 characters of each password's SHA-1 hash; the CSV file is read on the computer and never sent |
| VPN test (on request) | ipify (IPv4 and IPv6), Akamai (`whoami.akamai.net`, to see which DNS server you use), Team Cymru via DNS-over-HTTPS | your public IP addresses and your DNS server's address |
| Forgotten sensitive documents (on request) | none | file names and small text files in Downloads, Desktop, Documents and Pictures are read on the computer; nothing is sent |
| QR code reading (on request) | none | the image is decoded on the computer; a link found in it goes to the link check |
| Link check (on request) | OpenPhish, Phishing Army (list download), rdap.org, the link shortener (to read the destination) | the domain of the link; the site itself is never opened |
| DNS test (full scan) | OpenPhish, Phishing Army (list download), Cloudflare and Google DNS over HTTPS | names of public phishing sites only, nothing about you; the sites are never opened |
| Domain email security (on request) | Google / Cloudflare DNS-over-HTTPS | the domain you type |
| File check (on request) | CIRCL hashlookup, Team Cymru | only the file's hash, never the file |
| Browser and system version checks | Mozilla, Google, Vivaldi, endoflife.date | nothing personal (public version lists) |
| Update check (can be turned off in Settings) | GitHub API | nothing personal |

These services have their own privacy policies. BoxSentry does not send them any identifier other than the data listed above and the normal information of an HTTPS request (such as your IP address).

Links shown in the results (for example VirusTotal or OpenStreetMap) are opened in your browser only if you click them.

## Automatic scan and notifications

If you turn on the scheduled scan, BoxSentry runs the same checks in the background through the system scheduler and shows local notifications. Watched email addresses are checked with the same services listed above. You can turn this off at any time in Settings.

## Code signing

Every release file is signed with minisign (public key `RWTJHwI6/aqZ7vapFOitxpCvfmuVRLKLI9e2iX/rAURy2loNr1x+KTqf`); the automatic update refuses files without a valid signature. Windows releases are also signed with a certificate provided by SignPath Foundation. Only files built by GitHub Actions from this repository are signed.

## Contact

Questions about this policy: open an issue at https://github.com/marcogiannini/boxsentry/issues or write to info@marcosbox.com (https://www.marcosbox.com).

---

# Informativa sulla privacy

Ultimo aggiornamento: 22 dicembre 2026

BoxSentry è un programma gratuito e open source per il controllo di sicurezza e privacy di Windows, macOS e Linux, sviluppato da Marco Giannini (Marco's Box).

- **Nessun account, nessuna pubblicità, nessuna telemetria e nessuna statistica d'uso.**
- L'autore **non raccoglie, non riceve e non conserva alcun dato** su di te o sul tuo computer. Non esiste un server di BoxSentry.
- I controlli del computer avvengono **in locale**; risultati, impostazioni e cronologia restano solo sul tuo computer.
- BoxSentry **non modifica mai il sistema da solo**: legge le impostazioni e suggerisce cosa fare.
- I servizi esterni vengono contattati solo per i controlli che avvii tu o per le funzioni che attivi, inviando solo i dati necessari: l'email da cercare (XposedOrNot, LeakCheck), i primi 5 caratteri dell'impronta SHA-1 della password (Have I Been Pwned), il tuo IP pubblico (ipify, Shodan InternetDB, Team Cymru), il dominio di un link (liste di phishing, rdap.org), per la prova del DNS solo nomi di siti di phishing pubblici (DNS su HTTPS di Cloudflare e Google), l'impronta di un file (CIRCL, Team Cymru). L'elenco completo è nella tabella in inglese qui sopra.
- Il controllo delle password esportate legge il file CSV sul computer e invia solo i primi 5 caratteri dell'impronta di ogni password; il test della VPN invia il tuo IP pubblico e quello del server DNS a ipify, Akamai e Team Cymru; la ricerca dei documenti sensibili resta sul computer.
- L'analisi di un'email resta sul computer: online viene controllato solo l'indirizzo del mittente. I codici QR vengono letti sul computer.
- L'elenco usato per scoprire cosa è cambiato (programmi all'avvio, estensioni, porte, certificati, nomi delle reti Wi-Fi salvate) e le spunte della lista degli account restano sul computer.
- Il controllo degli aggiornamenti contatta GitHub e si può disattivare nelle Impostazioni. Gli aggiornamenti vengono installati solo se l'impronta SHA-256 e la firma minisign sono valide.

Per domande: https://github.com/marcogiannini/boxsentry/issues oppure scrivi a info@marcosbox.com (https://www.marcosbox.com).
