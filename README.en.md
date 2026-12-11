<p align="center"><img src="assets/boxsentry-512.png" width="128" alt="BoxSentry"></p>

<h1 align="center">BoxSentry</h1>

<p align="center"><a href="README.md">Italiano</a> · <b>English</b> · <a href="README.es.md">Español</a> · <a href="README.fr.md">Français</a> · <a href="README.de.md">Deutsch</a></p>

**Security and privacy check for Windows, macOS and Linux**, with a graphical interface written in Rust ([egui](https://github.com/emilk/egui)).
A [Marco's Box](https://www.marcosbox.com) project.

BoxSentry checks your computer, your browsers, your home network and leaks of your personal data. For every issue it finds, it explains **how to fix it**, step by step.

**Languages:** Italian, English, French, German and Spanish. BoxSentry uses the system language; if it is not one of these, it uses English. You can change the language from the menu in the bottom-left corner.

## What it checks

### System
| | Windows | macOS | Linux |
|---|---|---|---|
| Pending updates | Windows Update | softwareupdate | apt / dnf / pacman, Flatpak, Snap |
| System support | Windows 10 end of life | macOS version end of support | distribution end of support, restart required |
| Firewall | firewall profiles | Application Firewall | ufw / firewalld / nftables |
| Antivirus | Security Center (Defender or others) | – | – |
| Disk encryption | BitLocker / Device encryption | FileVault | LUKS |
| Secure Boot | ✓ | – | ✓ |
| System protections | UAC, SMBv1, Remote Desktop | SIP, Gatekeeper | SSH configuration |
| Services exposed on the network (FTP, Telnet, RDP, VNC, databases…) | ✓ | ✓ | ✓ |

All checks work **without administrator rights**.

Also:
- **Installed programs that need updating** via [winget](https://github.com/microsoft/winget-cli) (Windows) and [Homebrew](https://brew.sh) (macOS).
- **Known vulnerabilities fixed by pending updates** (Debian, Ubuntu, Pop!_OS, Alpine) via [OSV.dev](https://osv.dev): only flaws that the available update actually fixes are reported.
- **Programs that start automatically** (Run keys and Startup folder, LaunchAgents, autostart, user systemd services and crontab), with a warning for those in suspicious locations.
- **Windows:** privacy settings (advertising ID, optional diagnostic data, tailored experiences) and programs that used the camera or microphone in the last 30 days.
- **Linux:** automatic security updates, AppArmor/SELinux and processor-flaw mitigations.
- **Open source tools already installed:** with [ClamAV](https://www.clamav.net), BoxSentry checks that signatures are up to date and scans the Downloads folder; with [Lynis](https://cisofy.com/lynis/) (Linux and macOS), it shows its hardening index and warnings.

### Browsers
Chrome, Chromium, Edge, Brave, Vivaldi, Firefox and LibreWolf (including Snap and Flatpak on Linux):
- installed version compared with the latest **stable** version actually being shipped (Chrome, Edge, Brave, Vivaldi, Chromium, Firefox, Firefox ESR, LibreWolf): test builds and versions released in the last few days are not reported;
- **Thunderbird** version (stable or ESR);
- Safe Browsing / phishing protection turned off;
- HTTPS-Only Mode (Firefox);
- tracking protection: third-party cookies, secure DNS and an open source ad and tracker blocker (uBlock Origin, Privacy Badger…);
- extensions with access to every site or dangerous permissions.

BoxSentry only reads configuration files: **it never accesses cookies, history or saved passwords**.

### Network
- **Public IP** on [Shodan InternetDB](https://internetdb.shodan.io): open ports, known vulnerabilities (CVE) and signs of cameras or video recorders visible from the internet.
- **Router UPnP**: list of ports opened automatically, with a warning if they point to a camera.
- **Cameras on the local network** via ONVIF (WS-Discovery).
- **Current Wi-Fi**: warning if the network is open or uses outdated protection such as WEP or WPA.
- **Your connection**: local IP (assigned by the router or set manually), router, public IPv4 and IPv6 (with a hint whether it is probably static or dynamic), provider, reverse name and whether you are behind CGNAT or a second router.
- **DNS servers**: who answers your DNS requests (router, provider or well-known services such as Cloudflare and Quad9), with a warning for unknown servers, a typical sign of DNS hijacked by malware or a tampered router.
- **Speed test** on demand (download, upload, latency and jitter) with Cloudflare's test servers: it is not part of the full scan and does not count in the score.

BoxSentry only analyses your public IP and the network the computer is connected to.

### Leaks & privacy
- **Email** → [XposedOrNot](https://xposedornot.com) and the public [LeakCheck](https://leakcheck.io) API: the data breaches it appears in and which data was exposed.
- **Phone number** → no free service offers phone number search through an API. With a **LeakCheck Pro** key (optional, stored only on your computer) BoxSentry checks the number automatically; without a key it shows how to protect your number and the free check you can do in the browser.
- **Password** → [Pwned Passwords](https://haveibeenpwned.com/Passwords) with *k-anonymity*: the password is turned into a SHA-1 hash on your computer and **only the first 5 characters of the hash** are sent to the service. The password never leaves your computer and is wiped from memory after the check.
- **Password strength** calculated on your computer with [zxcvbn](https://github.com/dropbox/zxcvbn) (score and estimated time to guess it).
- **Suspicious email** → paste the sender of a message you received (name included, e.g. `PayPal <notice@pay-pal.xyz>`) and BoxSentry tells you whether it is probably a fake. On your computer it looks for imitations of banks, postal services, couriers, public bodies and well-known services: swapped letters (`paypa1.com`), characters from other alphabets, typos (`amazom.com`), a brand inside an unofficial domain (`paypal.com.secure-login.net`), a sender name that does not match the address, free mailboxes posing as companies and extensions favoured by scammers. Online, with free services that need no key, it checks whether the domain exists and receives email, whether it has SPF and DMARC (Cloudflare DNS-over-HTTPS), how long ago it was registered ([RDAP](https://rdap.org)), whether it is a disposable email service ([disposable-email-domains](https://github.com/disposable-email-domains/disposable-email-domains)) and whether the address is reported by [StopForumSpam](https://www.stopforumspam.com). The result does not count towards the security score.
- **Two-step verification**: for services involved in a breach, a link to the guide to turn it on, from [2fa.directory](https://2fa.directory).

Email and password checks use free services that require no API key.

### Security report
The **Export report** button saves an HTML report with a security score (0–100), a list of priorities and the fix for every issue. It opens in any browser and can be printed or saved as PDF. Email addresses and phone numbers are partially hidden in the report.

From the terminal: `boxsentry --report report.html`

### Updates, theme and transparency
- **Automatic updates:** at startup BoxSentry checks GitHub for a new version and installs it with the «Update now» button, whatever the installation type (portable, installer, macOS app, AppImage, .deb/.rpm). Every file is verified against its published SHA-256 fingerprint; if it doesn't match, the update is refused. The check can be turned off in «About».
- **Light, dark or system theme**, from the buttons in the bottom-left corner.
- **First-run notice** explaining what stays on the computer and what is sent, and to which services. It can be read again from «About» → «How the scan works».

## Download

Download the latest version from the [Releases](https://github.com/marcogiannini/boxsentry/releases/latest) page. For each system there is a **portable** version (runs without installing anything and keeps its settings in its own folder) and an **installable** one.

| System | Portable | Installable |
|---|---|---|
| Windows 10/11 (64-bit) | `BoxSentry-X.Y.Z-windows-x64-portable.zip` | `BoxSentry-X.Y.Z-windows-x64-setup.exe` |
| macOS 11+ (Intel and Apple Silicon) | `BoxSentry-X.Y.Z-macos-universal.zip` | `BoxSentry-X.Y.Z-macos-universal.dmg` |
| Linux x86_64 | `BoxSentry-X.Y.Z-linux-x86_64.AppImage` / `.tar.gz` | `.deb` (Ubuntu/Debian) / `.rpm` (Fedora) |

**Windows:** SmartScreen may show a warning because the executable is not signed: click «More info» → «Run anyway». The installer does not need administrator rights (it installs for the current user) and can be uninstalled from Settings → Apps. Some antivirus products (Bitdefender, for example) may wrongly flag a new, unsigned program: you can verify the file against `SHA256SUMS.txt` and report the false positive to the antivirus vendor.

**macOS:** the app is not signed with an Apple certificate. On first launch right-click BoxSentry → Open, or go to System Settings → Privacy & Security → Open Anyway.

**Linux (AppImage):** run `chmod +x BoxSentry-*.AppImage`, then double-click it.

## Building from source

You need [Rust](https://rustup.rs) (a recent stable version).

```bash
# Linux: dependencies for the graphical interface
sudo apt install libxkbcommon-dev libwayland-dev libgl1-mesa-dev libx11-dev   # Ubuntu/Debian
sudo dnf install libxkbcommon-devel wayland-devel mesa-libGL-devel libX11-devel # Fedora

cargo run --release
```

Without the graphical interface:

```bash
cargo run --release -- --cli                    # text report in the terminal
cargo run --release -- --report report.html     # HTML report
```

## Publishing a new version

Everything is automatic with GitHub Actions:

1. Update `version` in `Cargo.toml` (e.g. `0.2.0`).
2. Optional: write what's new in `.github/release-notes/v0.2.0.md`.
3. Commit and push to `main`.

GitHub builds the portable and installable versions for Windows, macOS and Linux, creates the `v0.2.0` tag and publishes the Release with all the files. Packages are built on every push anyway (downloadable from the Actions tab); a Release is created only when the version changes.

## Translations

The texts are in the `locales/*.yml` files ([rust-i18n](https://github.com/longbridge/rust-i18n) format): every key contains all 5 languages. To fix a translation, just edit the YAML file; to add a language, add its code to every key and to `src/i18n.rs`.

## Code structure

```
src/
├── main.rs              app start-up and --cli / --report modes
├── app.rs               graphical interface (egui)
├── i18n.rs              language selection
├── config.rs            saved settings (language, LeakCheck key)
├── report.rs            HTML and text report
├── model.rs             results (Finding) and severity
├── util.rs              system commands, HTTP client, version comparison
└── checks/
    ├── system/          Windows, macOS, Linux checks + listening ports
    ├── browser.rs       versions, Safe Browsing, extensions
    ├── network.rs       Shodan InternetDB, UPnP, ONVIF cameras
    ├── leaks.rs         email, phone and password
    └── sender.rs        suspicious senders
locales/                 translations (IT, EN, FR, DE, ES)
```

## Limitations

BoxSentry checks the computer's **security posture**: it is not an antivirus and does not replace a professional vulnerability scanner. Some results depend on external services that may change or be temporarily unavailable.

## License

BoxSentry is free software released under the [MIT](LICENSE) license © 2026 Marco Giannini - Marco's Box.

<p align="center"><a href="https://www.marcosbox.com"><img src="assets/logo-on-light.png" width="300" alt="Marco's Box"></a></p>
