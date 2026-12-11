<p align="center"><img src="assets/boxsentry-512.png" width="128" alt="BoxSentry"></p>

<h1 align="center">BoxSentry</h1>

<p align="center"><a href="README.md">Italiano</a> · <a href="README.en.md">English</a> · <a href="README.es.md">Español</a> · <a href="README.fr.md">Français</a> · <b>Deutsch</b></p>

**Sicherheits- und Datenschutz-Check für Windows, macOS und Linux**, mit grafischer Oberfläche in Rust ([egui](https://github.com/emilk/egui)).
Ein Projekt von [Marco's Box](https://www.marcosbox.com).

BoxSentry prüft Ihren Computer, Ihre Browser, Ihr Heimnetz und Datenlecks Ihrer persönlichen Daten. Für jedes gefundene Problem erklärt es **Schritt für Schritt, wie Sie es beheben**.

**Sprachen:** Italienisch, Englisch, Französisch, Deutsch und Spanisch. BoxSentry verwendet die Systemsprache; ist sie nicht dabei, wird Englisch verwendet. Die Sprache lässt sich über das Menü unten links ändern.

## Was geprüft wird

### System
| | Windows | macOS | Linux |
|---|---|---|---|
| Ausstehende Updates | Windows Update | softwareupdate | apt / dnf / pacman, Flatpak, Snap |
| Systemsupport | Supportende von Windows 10 | Supportende der macOS-Version | Supportende der Distribution, Neustart erforderlich |
| Firewall | Firewall-Profile | Application Firewall | ufw / firewalld / nftables |
| Virenschutz | Sicherheitscenter (Defender oder andere) | – | – |
| Festplattenverschlüsselung | BitLocker / Geräteverschlüsselung | FileVault | LUKS |
| Secure Boot | ✓ | – | ✓ |
| Systemschutz | UAC, SMBv1, Remotedesktop | SIP, Gatekeeper | SSH-Konfiguration |
| Im Netzwerk erreichbare Dienste (FTP, Telnet, RDP, VNC, Datenbanken…) | ✓ | ✓ | ✓ |

Alle Prüfungen funktionieren **ohne Administratorrechte**.

Außerdem:
- **Installierte Programme mit verfügbaren Updates** über [winget](https://github.com/microsoft/winget-cli) (Windows) und [Homebrew](https://brew.sh) (macOS).
- **Bekannte Sicherheitslücken, die ausstehende Updates schließen** (Debian, Ubuntu, Pop!_OS, Alpine), über [OSV.dev](https://osv.dev): Gemeldet werden nur Lücken, die das verfügbare Update tatsächlich behebt.
- **Autostart-Programme** (Run-Schlüssel und Autostart-Ordner, LaunchAgents, autostart, systemd-Benutzerdienste und crontab), mit Warnung bei verdächtigen Speicherorten.
- **Windows:** Datenschutzeinstellungen (Werbe-ID, optionale Diagnosedaten, personalisierte Benutzererfahrung) und Programme, die in den letzten 30 Tagen Kamera oder Mikrofon genutzt haben.
- **Linux:** automatische Sicherheitsupdates, AppArmor/SELinux und Schutz vor Prozessorlücken.
- **Bereits installierte Open-Source-Werkzeuge:** Mit [ClamAV](https://www.clamav.net) prüft BoxSentry, ob die Signaturen aktuell sind, und scannt den Download-Ordner; mit [Lynis](https://cisofy.com/lynis/) (Linux und macOS) zeigt es dessen Härtungsindex und Warnungen.

### Browser
Chrome, Chromium, Edge, Brave, Vivaldi, Firefox und LibreWolf (unter Linux auch als Snap und Flatpak):
- installierte Version im Vergleich zur neuesten tatsächlich verteilten **stabilen** Version (Chrome, Edge, Brave, Vivaldi, Chromium, Firefox, Firefox ESR, LibreWolf): Testversionen und erst vor wenigen Tagen erschienene Versionen werden nicht gemeldet;
- Version von **Thunderbird** (stabil oder ESR);
- deaktiviertes Safe Browsing / deaktivierter Phishing-Schutz;
- Nur-HTTPS-Modus (Firefox);
- Schutz vor Tracking: Drittanbieter-Cookies, sicheres DNS und ein Open-Source-Blocker für Werbung und Tracker (uBlock Origin, Privacy Badger…);
- Erweiterungen mit Zugriff auf alle Websites oder gefährlichen Berechtigungen.

BoxSentry liest nur Konfigurationsdateien: **Es greift niemals auf Cookies, Verlauf oder gespeicherte Passwörter zu**.

### Netzwerk
- **Öffentliche IP** bei [Shodan InternetDB](https://internetdb.shodan.io): offene Ports, bekannte Schwachstellen (CVE) und Hinweise auf aus dem Internet sichtbare Kameras oder Videorekorder.
- **UPnP des Routers**: Liste automatisch geöffneter Ports, mit Warnung, wenn sie auf eine Kamera zeigen.
- **Kameras im lokalen Netzwerk** über ONVIF (WS-Discovery).
- **Aktuelles WLAN**: Warnung, wenn das Netz offen ist oder veralteten Schutz wie WEP oder WPA nutzt.
- **Ihre Verbindung**: lokale IP (vom Router vergeben oder manuell festgelegt), Router, öffentliche IPv4 und IPv6 (mit Hinweis, ob sie wahrscheinlich statisch oder dynamisch ist), Anbieter, Reverse-Name und ob CGNAT oder ein zweiter Router dazwischen liegt.
- **DNS-Server**: wer Ihre DNS-Anfragen beantwortet (Router, Anbieter oder bekannte Dienste wie Cloudflare und Quad9), mit Warnung bei unbekannten Servern, einem typischen Zeichen für von Schadsoftware oder einem manipulierten Router umgeleitetes DNS.
- **Geschwindigkeitstest** auf Wunsch (Download, Upload, Latenz und Jitter) mit den Testservern von Cloudflare: Er gehört nicht zur vollständigen Prüfung und zählt nicht zur Bewertung.

BoxSentry analysiert nur Ihre öffentliche IP und das Netzwerk, mit dem der Computer verbunden ist.

### Datenlecks & Privatsphäre
- **E-Mail** → [XposedOrNot](https://xposedornot.com) und die öffentliche API von [LeakCheck](https://leakcheck.io): die Datenlecks, in denen sie vorkommt, und welche Daten offengelegt wurden.
- **Telefonnummer** → Kein kostenloser Dienst bietet die Suche nach Telefonnummern per API an. Mit einem **LeakCheck-Pro**-Schlüssel (optional, nur auf Ihrem Computer gespeichert) prüft BoxSentry die Nummer automatisch; ohne Schlüssel zeigt es, wie Sie Ihre Nummer schützen, und die kostenlose Prüfung im Browser.
- **Passwort** → [Pwned Passwords](https://haveibeenpwned.com/Passwords) mit *k-Anonymität*: Das Passwort wird auf Ihrem Computer in einen SHA-1-Hash umgewandelt, und an den Dienst werden **nur die ersten 5 Zeichen des Hashs** gesendet. Das Passwort verlässt nie Ihren Computer und wird nach der Prüfung aus dem Speicher gelöscht.
- **Passwortstärke**, berechnet auf Ihrem Computer mit [zxcvbn](https://github.com/dropbox/zxcvbn) (Bewertung und geschätzte Zeit zum Erraten).
- **Verdächtige E-Mail** → Fügen Sie den Absender einer erhaltenen Nachricht ein (samt Namen, z. B. `PayPal <hinweis@pay-pal.xyz>`), und BoxSentry sagt Ihnen, ob er wahrscheinlich gefälscht ist. Auf Ihrem Computer sucht es nach Nachahmungen von Banken, Post, Paketdiensten, Behörden und bekannten Diensten: vertauschte Zeichen (`paypa1.com`), Zeichen aus anderen Alphabeten, Tippfehler (`amazom.de`), eine Marke in einer inoffiziellen Domain (`dhl.de.sendung-pruefen.net`), ein Absendername, der nicht zur Adresse passt, kostenlose Postfächer, die sich als Firmen ausgeben, und bei Betrügern beliebte Endungen. Online prüft es mit kostenlosen Diensten ohne Schlüssel, ob die Domain existiert und E-Mails empfängt, ob sie SPF und DMARC hat (DNS-over-HTTPS von Cloudflare), seit wann sie registriert ist ([RDAP](https://rdap.org)), ob es ein Wegwerf-E-Mail-Dienst ist ([disposable-email-domains](https://github.com/disposable-email-domains/disposable-email-domains)) und ob die Adresse bei [StopForumSpam](https://www.stopforumspam.com) gemeldet ist. Das Ergebnis zählt nicht zur Sicherheitsbewertung.
- **Zwei-Schritt-Verifizierung**: Für Dienste aus einem Datenleck der Link zur Anleitung, von [2fa.directory](https://2fa.directory).

Die Prüfungen von E-Mail und Passwort nutzen kostenlose Dienste, die keinen API-Schlüssel benötigen.

### Sicherheitsbericht
Die Schaltfläche **Bericht exportieren** speichert einen HTML-Bericht mit Sicherheitswert (0–100), Prioritätenliste und der Lösung für jedes Problem. Er lässt sich in jedem Browser öffnen, drucken oder als PDF speichern. E-Mail-Adressen und Telefonnummern sind im Bericht teilweise ausgeblendet.

Im Terminal: `boxsentry --report bericht.html`

### Updates, Design und Transparenz
- **Automatische Updates:** Beim Start prüft BoxSentry auf GitHub, ob es eine neue Version gibt, und installiert sie mit der Schaltfläche „Jetzt aktualisieren“ – unabhängig von der Installationsart (portabel, Installationsprogramm, macOS-App, AppImage, .deb/.rpm). Jede Datei wird anhand ihres veröffentlichten SHA-256-Fingerabdrucks geprüft; stimmt er nicht, wird das Update abgelehnt. Die Prüfung lässt sich unter „Über“ abschalten.
- **Helles, dunkles oder systemabhängiges Design** über die Schaltflächen unten links.
- **Hinweis beim ersten Start**, der erklärt, was auf dem Computer bleibt und was an welche Dienste gesendet wird. Er lässt sich unter „Über“ → „So funktioniert die Prüfung“ erneut lesen.

## Download

Laden Sie die neueste Version auf der Seite [Releases](https://github.com/marcogiannini/boxsentry/releases/latest) herunter. Für jedes System gibt es eine **portable** Version (startet ohne Installation und speichert ihre Einstellungen im eigenen Ordner) und eine **installierbare** Version.

| System | Portabel | Installierbar |
|---|---|---|
| Windows 10/11 (64 Bit) | `BoxSentry-X.Y.Z-windows-x64-portable.zip` | `BoxSentry-X.Y.Z-windows-x64-setup.exe` |
| macOS 11+ (Intel und Apple Silicon) | `BoxSentry-X.Y.Z-macos-universal.zip` | `BoxSentry-X.Y.Z-macos-universal.dmg` |
| Linux x86_64 | `BoxSentry-X.Y.Z-linux-x86_64.AppImage` / `.tar.gz` | `.deb` (Ubuntu/Debian) / `.rpm` (Fedora) |

**Windows:** SmartScreen kann eine Warnung anzeigen, weil die Programmdatei nicht signiert ist: Klicken Sie auf „Weitere Informationen“ → „Trotzdem ausführen“. Das Installationsprogramm benötigt keine Administratorrechte (es installiert für den aktuellen Benutzer) und lässt sich über Einstellungen → Apps deinstallieren. Manche Virenscanner (zum Beispiel Bitdefender) können ein neues, unsigniertes Programm fälschlich melden: Sie können die Datei mit `SHA256SUMS.txt` prüfen und den Fehlalarm dem Hersteller des Virenscanners melden.

**macOS:** Die App ist nicht mit einem Apple-Zertifikat signiert. Klicken Sie beim ersten Start mit der rechten Maustaste auf BoxSentry → Öffnen, oder gehen Sie zu Systemeinstellungen → Datenschutz & Sicherheit → Trotzdem öffnen.

**Linux (AppImage):** Führen Sie `chmod +x BoxSentry-*.AppImage` aus und starten Sie die Datei per Doppelklick.

## Aus dem Quellcode kompilieren

Sie benötigen [Rust](https://rustup.rs) (eine aktuelle stabile Version).

```bash
# Linux: Abhängigkeiten für die grafische Oberfläche
sudo apt install libxkbcommon-dev libwayland-dev libgl1-mesa-dev libx11-dev   # Ubuntu/Debian
sudo dnf install libxkbcommon-devel wayland-devel mesa-libGL-devel libX11-devel # Fedora

cargo run --release
```

Ohne grafische Oberfläche:

```bash
cargo run --release -- --cli                    # Textbericht im Terminal
cargo run --release -- --report bericht.html    # HTML-Bericht
```

## Eine neue Version veröffentlichen

Mit GitHub Actions läuft alles automatisch:

1. Ändern Sie `version` in `Cargo.toml` (z. B. `0.2.0`).
2. Optional: Beschreiben Sie die Neuerungen in `.github/release-notes/v0.2.0.md`.
3. Committen und pushen Sie auf `main`.

GitHub erstellt die portablen und installierbaren Versionen für Windows, macOS und Linux, legt den Tag `v0.2.0` an und veröffentlicht die Release mit allen Dateien. Die Pakete werden ohnehin bei jedem Push gebaut (herunterladbar im Tab Actions); eine Release wird nur erstellt, wenn sich die Version ändert.

## Übersetzungen

Die Texte stehen in den Dateien `locales/*.yml` (Format [rust-i18n](https://github.com/longbridge/rust-i18n)): Jeder Schlüssel enthält alle 5 Sprachen. Um eine Übersetzung zu korrigieren, bearbeiten Sie einfach die YAML-Datei; um eine Sprache hinzuzufügen, ergänzen Sie ihren Code bei jedem Schlüssel und in `src/i18n.rs`.

## Aufbau des Codes

```
src/
├── main.rs              Start der App und Modi --cli / --report
├── app.rs               grafische Oberfläche (egui)
├── i18n.rs              Sprachauswahl
├── config.rs            gespeicherte Einstellungen (Sprache, LeakCheck-Schlüssel)
├── report.rs            HTML- und Textbericht
├── model.rs             Ergebnisse (Finding) und Schweregrad
├── util.rs              Systembefehle, HTTP-Client, Versionsvergleich
└── checks/
    ├── system/          Prüfungen für Windows, macOS, Linux + offene Ports
    ├── browser.rs       Versionen, Safe Browsing, Erweiterungen
    ├── network.rs       Shodan InternetDB, UPnP, ONVIF-Kameras
    ├── leaks.rs         E-Mail, Telefon und Passwort
    └── sender.rs        verdächtige Absender
locales/                 Übersetzungen (IT, EN, FR, DE, ES)
```

## Grenzen

BoxSentry prüft den **Sicherheitsstatus** des Computers: Es ist kein Virenschutz und ersetzt keinen professionellen Schwachstellenscanner. Einige Ergebnisse hängen von externen Diensten ab, die sich ändern oder vorübergehend nicht verfügbar sein können.

## Lizenz

BoxSentry ist freie Software unter der [MIT](LICENSE)-Lizenz © 2026 Marco Giannini - Marco's Box.

<p align="center"><a href="https://www.marcosbox.com"><img src="assets/logo-on-light.png" width="300" alt="Marco's Box"></a></p>
