<p align="center"><img src="assets/boxsentry-512.png" width="128" alt="BoxSentry"></p>

<h1 align="center">BoxSentry</h1>

<p align="center"><a href="README.md">Italiano</a> · <a href="README.en.md">English</a> · <a href="README.es.md">Español</a> · <b>Français</b> · <a href="README.de.md">Deutsch</a></p>

**Contrôle de sécurité et de confidentialité pour Windows, macOS et Linux**, avec une interface graphique écrite en Rust ([egui](https://github.com/emilk/egui)).
Un projet de [Marco's Box](https://www.marcosbox.com).

BoxSentry vérifie votre ordinateur, vos navigateurs, votre réseau domestique et les fuites de vos données personnelles. Pour chaque problème détecté, il explique **comment le corriger**, étape par étape.

**Langues :** italien, anglais, français, allemand et espagnol. BoxSentry utilise la langue du système ; si elle n'en fait pas partie, il utilise l'anglais. Vous pouvez changer de langue depuis le menu en bas à gauche.

## Ce qu'il vérifie

### Système
| | Windows | macOS | Linux |
|---|---|---|---|
| Mises à jour en attente | Windows Update | softwareupdate | apt / dnf / pacman, Flatpak, Snap |
| Support du système | fin de support de Windows 10 | fin de support de la version de macOS | fin de support de la distribution, redémarrage nécessaire |
| Pare-feu | profils du pare-feu | Application Firewall | ufw / firewalld / nftables |
| Antivirus | Centre de sécurité (Defender ou autres) | – | – |
| Chiffrement du disque | BitLocker / Chiffrement de l'appareil | FileVault | LUKS |
| Secure Boot | ✓ | – | ✓ |
| Protections du système | UAC, SMBv1, Bureau à distance | SIP, Gatekeeper | configuration SSH |
| Services exposés sur le réseau (FTP, Telnet, RDP, VNC, bases de données…) | ✓ | ✓ | ✓ |

Toutes les vérifications fonctionnent **sans droits d'administrateur**.

En plus :
- **Programmes installés à mettre à jour** avec [winget](https://github.com/microsoft/winget-cli) (Windows) et [Homebrew](https://brew.sh) (macOS).
- **Vulnérabilités connues corrigées par les mises à jour en attente** (Debian, Ubuntu, Pop!_OS, Alpine) avec [OSV.dev](https://osv.dev) : seules les failles réellement corrigées par la mise à jour disponible sont signalées.
- **Programmes lancés au démarrage** (clés Run et dossier Démarrage, LaunchAgents, autostart, services systemd de l'utilisateur et crontab), avec un avertissement pour ceux placés à des endroits suspects.
- **Windows :** paramètres de confidentialité (identifiant de publicité, données de diagnostic facultatives, expériences personnalisées) et programmes ayant utilisé la caméra ou le micro ces 30 derniers jours.
- **Linux :** mises à jour de sécurité automatiques, AppArmor/SELinux et protections contre les failles du processeur.
- **Outils open source déjà installés :** avec [ClamAV](https://www.clamav.net), BoxSentry vérifie que les signatures sont à jour et analyse le dossier Téléchargements ; avec [Lynis](https://cisofy.com/lynis/) (Linux et macOS), il affiche son indice de durcissement et ses avertissements.

### Navigateurs
Chrome, Chromium, Edge, Brave, Vivaldi, Firefox et LibreWolf (y compris Snap et Flatpak sous Linux) :
- version installée comparée à la dernière version **stable** réellement distribuée (Chrome, Edge, Brave, Vivaldi, Chromium, Firefox, Firefox ESR, LibreWolf) : les versions de test et celles publiées depuis quelques jours ne sont pas signalées ;
- version de **Thunderbird** (stable ou ESR) ;
- navigation sécurisée / protection contre l'hameçonnage désactivée ;
- mode HTTPS uniquement (Firefox) ;
- protection contre le pistage : cookies tiers, DNS sécurisé et présence d'un bloqueur open source de publicités et de traqueurs (uBlock Origin, Privacy Badger…) ;
- extensions ayant accès à tous les sites ou des autorisations dangereuses.

BoxSentry lit uniquement des fichiers de configuration : **il n'accède jamais aux cookies, à l'historique ni aux mots de passe enregistrés**.

### Réseau
- **IP publique** sur [Shodan InternetDB](https://internetdb.shodan.io) : ports ouverts, vulnérabilités connues (CVE) et signes de caméras ou d'enregistreurs vidéo visibles depuis Internet.
- **UPnP du routeur** : liste des ports ouverts automatiquement, avec un avertissement s'ils pointent vers une caméra.
- **Caméras du réseau local** via ONVIF (WS-Discovery).
- **Wi-Fi utilisé** : avertissement si le réseau est ouvert ou utilise une protection dépassée comme WEP ou WPA.
- **Votre connexion** : IP locale (attribuée par la box ou définie manuellement), box, IP publique IPv4 et IPv6 (avec une indication si elle est probablement fixe ou dynamique), opérateur, nom inverse et présence d'un CGNAT ou d'une seconde box.
- **Serveurs DNS** : qui répond à vos requêtes DNS (box, opérateur ou services connus comme Cloudflare et Quad9), avec un avertissement pour les serveurs inconnus, signe typique d'un DNS détourné par un logiciel malveillant ou une box compromise.
- **Test de vitesse** à la demande (téléchargement, envoi, latence et gigue) avec les serveurs de test de Cloudflare : il ne fait pas partie de l'analyse complète et ne compte pas dans le score.

BoxSentry analyse uniquement votre IP publique et le réseau auquel l'ordinateur est connecté.

### Fuites et confidentialité
- **E-mail** → [XposedOrNot](https://xposedornot.com) et l'API publique de [LeakCheck](https://leakcheck.io) : les fuites de données où il apparaît et les données exposées.
- **Numéro de téléphone** → aucun service gratuit ne propose la recherche de numéros de téléphone via une API. Avec une clé **LeakCheck Pro** (facultative, enregistrée uniquement sur votre ordinateur), BoxSentry vérifie le numéro automatiquement ; sans clé, il indique comment protéger votre numéro et la vérification gratuite à faire dans le navigateur.
- **Mot de passe** → [Pwned Passwords](https://haveibeenpwned.com/Passwords) avec *k-anonymat* : le mot de passe est transformé en empreinte SHA-1 sur votre ordinateur et **seuls les 5 premiers caractères de l'empreinte** sont envoyés au service. Le mot de passe ne quitte jamais votre ordinateur et est effacé de la mémoire après la vérification.
- **Robustesse du mot de passe** calculée sur votre ordinateur avec [zxcvbn](https://github.com/dropbox/zxcvbn) (score et temps estimé pour le deviner).
- **E-mail suspect** → collez l'expéditeur d'un message reçu (nom compris, ex. `PayPal <avis@pay-pal.xyz>`) et BoxSentry vous dit s'il est probablement faux. Sur votre ordinateur, il recherche les imitations de banques, de La Poste, de transporteurs, d'administrations et de services connus : lettres remplacées (`paypa1.com`), caractères d'autres alphabets, fautes de frappe (`amazom.fr`), marque dans un domaine non officiel (`laposte.fr.suivi-colis.net`), nom d'expéditeur qui ne correspond pas à l'adresse, boîtes gratuites se faisant passer pour des entreprises et extensions prisées des escrocs. En ligne, avec des services gratuits sans clé, il vérifie si le domaine existe et reçoit des e-mails, s'il a SPF et DMARC (DNS-over-HTTPS de Cloudflare), depuis quand il est enregistré ([RDAP](https://rdap.org)), s'il s'agit d'un service d'e-mails jetables ([disposable-email-domains](https://github.com/disposable-email-domains/disposable-email-domains)) et si l'adresse est signalée par [StopForumSpam](https://www.stopforumspam.com). Le résultat ne compte pas dans le score de sécurité.
- **Validation en deux étapes** : pour les services touchés par une fuite, le lien vers le guide pour l'activer, depuis [2fa.directory](https://2fa.directory).

Les vérifications de l'e-mail et du mot de passe utilisent des services gratuits qui ne demandent aucune clé API.

### Rapport de sécurité
Le bouton **Exporter le rapport** enregistre un rapport HTML avec un score de sécurité (0–100), la liste des priorités et la correction de chaque problème. Il s'ouvre dans n'importe quel navigateur et peut être imprimé ou enregistré en PDF. Dans le rapport, les e-mails et numéros de téléphone sont partiellement masqués.

Depuis le terminal : `boxsentry --report rapport.html`

### Mises à jour, thème et transparence
- **Mises à jour automatiques :** au démarrage, BoxSentry vérifie sur GitHub s'il existe une nouvelle version et l'installe avec le bouton « Mettre à jour », quel que soit le type d'installation (portable, installateur, app macOS, AppImage, .deb/.rpm). Chaque fichier est vérifié avec son empreinte SHA-256 publiée ; si elle ne correspond pas, la mise à jour est refusée. La vérification peut être désactivée dans « À propos ».
- **Thème clair, sombre ou comme le système**, avec les boutons en bas à gauche.
- **Avertissement au premier lancement** qui explique ce qui reste sur l'ordinateur et ce qui est envoyé, et à quels services. Il peut être relu depuis « À propos » → « Fonctionnement de l'analyse ».

## Téléchargement

Téléchargez la dernière version depuis la page [Releases](https://github.com/marcogiannini/boxsentry/releases/latest). Pour chaque système, il existe une version **portable** (se lance sans rien installer et garde ses réglages dans son propre dossier) et une version **installable**.

| Système | Portable | Installable |
|---|---|---|
| Windows 10/11 (64 bits) | `BoxSentry-X.Y.Z-windows-x64-portable.zip` | `BoxSentry-X.Y.Z-windows-x64-setup.exe` |
| macOS 11+ (Intel et Apple Silicon) | `BoxSentry-X.Y.Z-macos-universal.zip` | `BoxSentry-X.Y.Z-macos-universal.dmg` |
| Linux x86_64 | `BoxSentry-X.Y.Z-linux-x86_64.AppImage` / `.tar.gz` | `.deb` (Ubuntu/Debian) / `.rpm` (Fedora) |

**Windows :** SmartScreen peut afficher un avertissement car l'exécutable n'est pas signé : cliquez sur « Informations complémentaires » → « Exécuter quand même ». L'installateur ne demande pas de droits d'administrateur (il installe pour l'utilisateur actuel) et se désinstalle depuis Paramètres → Applications. Certains antivirus (Bitdefender, par exemple) peuvent signaler à tort un programme récent et non signé : vous pouvez vérifier le fichier avec `SHA256SUMS.txt` et signaler le faux positif à l'éditeur de l'antivirus.

**macOS :** l'app n'est pas signée avec un certificat Apple. Au premier lancement, faites un clic droit sur BoxSentry → Ouvrir, ou allez dans Réglages Système → Confidentialité et sécurité → Ouvrir quand même.

**Linux (AppImage) :** exécutez `chmod +x BoxSentry-*.AppImage`, puis lancez-le par un double-clic.

## Compiler depuis les sources

Il vous faut [Rust](https://rustup.rs) (une version stable récente).

```bash
# Linux : dépendances pour l'interface graphique
sudo apt install libxkbcommon-dev libwayland-dev libgl1-mesa-dev libx11-dev   # Ubuntu/Debian
sudo dnf install libxkbcommon-devel wayland-devel mesa-libGL-devel libX11-devel # Fedora

cargo run --release
```

Sans interface graphique :

```bash
cargo run --release -- --cli                    # rapport texte dans le terminal
cargo run --release -- --report rapport.html    # rapport HTML
```

## Publier une nouvelle version

Tout est automatique avec GitHub Actions :

1. Mettez à jour `version` dans `Cargo.toml` (par ex. `0.2.0`).
2. Facultatif : décrivez les nouveautés dans `.github/release-notes/v0.2.0.md`.
3. Faites un commit et un push sur `main`.

GitHub compile les versions portables et installables pour Windows, macOS et Linux, crée le tag `v0.2.0` et publie la Release avec tous les fichiers. Les paquets sont compilés à chaque push de toute façon (téléchargeables depuis l'onglet Actions) ; une Release n'est créée que lorsque la version change.

## Traductions

Les textes se trouvent dans les fichiers `locales/*.yml` (format [rust-i18n](https://github.com/longbridge/rust-i18n)) : chaque clé contient les 5 langues. Pour corriger une traduction, il suffit de modifier le fichier YAML ; pour ajouter une langue, ajoutez son code à chaque clé et dans `src/i18n.rs`.

## Structure du code

```
src/
├── main.rs              démarrage de l'app et modes --cli / --report
├── app.rs               interface graphique (egui)
├── i18n.rs              choix de la langue
├── config.rs            réglages enregistrés (langue, clé LeakCheck)
├── report.rs            rapport HTML et texte
├── model.rs             résultats (Finding) et gravité
├── util.rs              commandes système, client HTTP, comparaison de versions
└── checks/
    ├── system/          vérifications Windows, macOS, Linux + ports en écoute
    ├── browser.rs       versions, navigation sécurisée, extensions
    ├── network.rs       Shodan InternetDB, UPnP, caméras ONVIF
    ├── leaks.rs         e-mail, téléphone et mot de passe
    └── sender.rs        expéditeurs suspects
locales/                 traductions (IT, EN, FR, DE, ES)
```

## Limites

BoxSentry vérifie le **niveau de sécurité** de l'ordinateur : ce n'est pas un antivirus et il ne remplace pas un scanner de vulnérabilités professionnel. Certains résultats dépendent de services externes qui peuvent changer ou être temporairement indisponibles.

## Licence

BoxSentry est un logiciel libre publié sous licence [MIT](LICENSE) © 2026 Marco Giannini - Marco's Box.

<p align="center"><a href="https://www.marcosbox.com"><img src="assets/logo-on-light.png" width="300" alt="Marco's Box"></a></p>
