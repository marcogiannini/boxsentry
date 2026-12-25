//! Interfaccia grafica di BoxSentry (egui): stato e logica qui, una scheda per file nei
//! sottomoduli.

mod sidebar;
mod home;
mod sections;
mod tools;
mod cards;
mod leaks;
mod settings;
mod dialogs;

use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::thread;

use eframe::egui::{self, Color32, CornerRadius, Margin, RichText, Stroke, TextureHandle, Vec2};
use zeroize::Zeroizing;

use crate::checks;
use crate::config::{Config, DISCLAIMER_VERSION, Theme};
use crate::history;
use crate::i18n;
use crate::model::{Category, Finding, Severity, score};
use crate::report;
use crate::schedule::{self, Freq};
use crate::style::{self, card, pal, pill, primary_button, weak};
use crate::tr;
use crate::updater::{self, InstallKind, Progress, Release, Restart};

static ICON_PNG: &[u8] = include_bytes!("../../assets/boxsentry.png");
static LOGO_ON_DARK: &[u8] = include_bytes!("../../assets/logo-on-dark.png");
static LOGO_ON_LIGHT: &[u8] = include_bytes!("../../assets/logo-on-light.png");

type Tex = Option<(TextureHandle, Vec2)>;

/// Carica un'immagine PNG come texture egui.
fn texture(ctx: &egui::Context, name: &str, bytes: &[u8]) -> Tex {
    let icon = eframe::icon_data::from_png_bytes(bytes).ok()?;
    let img = egui::ColorImage::from_rgba_unmultiplied([icon.width as usize, icon.height as usize], &icon.rgba);
    Some((ctx.load_texture(name, img, egui::TextureOptions::LINEAR), Vec2::new(icon.width as f32, icon.height as f32)))
}

/// Disegna un'immagine alla larghezza indicata, mantenendo le proporzioni.
fn image(ui: &mut egui::Ui, tex: &Tex, width: f32) -> Option<egui::Response> {
    let (t, size) = tex.as_ref()?;
    let h = width * size.y / size.x;
    Some(ui.add(egui::Image::new((t.id(), Vec2::new(width, h)))))
}

enum UpdateState {
    Idle,
    Checking,
    UpToDate,
    Available(Release),
    Installing(Release, Arc<Progress>),
    Failed(String),
}

enum UpdateMsg {
    Checked(Result<Option<Release>, String>),
    Installed(Result<Restart, String>),
}

fn apply_theme(ctx: &egui::Context, theme: Theme) {
    ctx.set_theme(match theme {
        Theme::System => egui::ThemePreference::System,
        Theme::Light => egui::ThemePreference::Light,
        Theme::Dark => egui::ThemePreference::Dark,
    });
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Tab {
    Home,
    Section(Category),
    Tools,
    Settings,
    About,
}

/// Ogni scansione gira in un thread separato.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
enum Job {
    System,
    Access,
    Browser,
    Privacy,
    Network,
    Email,
    Phone,
    Password,
    /// Controllo di un indirizzo email sospetto ricevuto: non riguarda la sicurezza
    /// del computer, quindi non conta nel punteggio né nel report.
    Sender,
    /// Controllo SPF/DKIM/DMARC di un dominio: come sopra, non conta nel punteggio.
    Domain,
    /// Strumenti: controllo di un link e di un file (non contano nel punteggio).
    Link,
    File,
    /// Codice QR letto da un'immagine (e controllo del link che contiene).
    Qr,
    /// Analisi di un'email sospetta (intestazioni e testo).
    Headers,
    /// Password esportate dal browser o dal password manager (CSV).
    PwAudit,
    /// Test della VPN (IPv4, IPv6 e DNS escono dalla stessa rete?).
    Vpn,
    /// Documenti sensibili dimenticati in Download, Desktop, Documenti e Immagini.
    Sensitive,
}

impl Job {
    fn category(self) -> Category {
        match self {
            Job::System => Category::System,
            Job::Access => Category::Access,
            Job::Browser => Category::Browser,
            Job::Privacy => Category::Privacy,
            Job::Network => Category::Network,
            Job::Email | Job::Phone | Job::Password | Job::Sender | Job::Domain | Job::Link | Job::File | Job::Qr | Job::Headers | Job::PwAudit | Job::Vpn | Job::Sensitive => Category::Leaks,
        }
    }

    /// Il risultato conta nel punteggio, nei contatori e nel report.
    fn scored(self) -> bool {
        !matches!(self, Job::Sender | Job::Domain | Job::Link | Job::File | Job::Qr | Job::Headers | Job::PwAudit | Job::Vpn | Job::Sensitive)
    }

    /// Scansione della sezione indicata (per le sezioni del computer).
    fn for_category(c: Category) -> Option<Job> {
        match c {
            Category::System => Some(Job::System),
            Category::Access => Some(Job::Access),
            Category::Browser => Some(Job::Browser),
            Category::Privacy => Some(Job::Privacy),
            Category::Network => Some(Job::Network),
            Category::Leaks => None,
        }
    }
}

const SCAN_JOBS: [Job; 5] = [Job::System, Job::Access, Job::Browser, Job::Privacy, Job::Network];

fn cat_icon(c: Category) -> &'static str {
    match c {
        Category::System => "💻",
        Category::Access => "🔐",
        Category::Browser => "🌐",
        Category::Privacy => "👁",
        Category::Network => "📡",
        Category::Leaks => "🔑",
    }
}

fn cat_description(c: Category) -> String {
    match c {
        Category::System => tr!("ui.section.system"),
        // Su Windows i controlli su password e chiavi salvate non ci sono (antivirus).
        Category::Access => tr!(if cfg!(windows) { "ui.section.access_win" } else { "ui.section.access" }),
        Category::Browser => tr!("ui.section.browser"),
        Category::Privacy => tr!("ui.section.privacy"),
        Category::Network => tr!("ui.section.network"),
        Category::Leaks => tr!("ui.leaks.intro"),
    }
}

/// Riassunto dello stato di una categoria (testo e colore).
fn cat_status(list: &[&Finding], running: bool, cat: Category, p: &style::Palette) -> (String, Color32) {
    if running {
        return (tr!("ui.scanning"), p.accent);
    }
    if list.is_empty() {
        return if cat == Category::Leaks { (tr!("home.cat.leaks_todo"), p.weak) } else { (tr!("home.cat.todo"), p.weak) };
    }
    let n = |s: Severity| list.iter().filter(|f| f.severity == s).count();
    let (c, w, i) = (n(Severity::Critical), n(Severity::Warning), n(Severity::Info));
    if c > 0 {
        (tr!(crate::i18n::plural("count.crit", c), n = c), p.crit)
    } else if w > 0 {
        (tr!(crate::i18n::plural("count.warn", w), n = w), p.warn)
    } else if i > 0 {
        (format!("{} · {}", tr!("home.cat.ok"), tr!(crate::i18n::plural("count.info", i), n = i)), p.ok)
    } else {
        (tr!("home.cat.ok"), p.ok)
    }
}

/// Estrae un comando da copiare da un consiglio ("… con: sudo apt upgrade").
/// Legge i codici QR di un'immagine e, se contengono un link, lo controlla.
fn qr_job(path: Option<&std::path::Path>) -> Vec<Finding> {
    let Some(path) = path else { return vec![] };
    match checks::qr::decode_file(path) {
        Err(e) => vec![Finding::new(Category::Leaks, Severity::Info, tr!("qr.error")).detail(e)],
        Ok(texts) if texts.is_empty() => vec![Finding::new(Category::Leaks, Severity::Info, tr!("qr.none")).detail(tr!("qr.none.detail"))],
        Ok(texts) => {
            let mut out = vec![Finding::new(Category::Leaks, Severity::Info, tr!("qr.read")).detail(texts.iter().map(|t| format!("• {t}")).collect::<Vec<_>>().join("\n"))];
            match checks::qr::first_link(&texts) {
                Some(link) => out.extend(checks::link::check(&link)),
                None => out[0].advice.push(tr!("qr.nolink")),
            }
            out
        }
    }
}

fn command_in(text: &str) -> Option<String> {
    const STARTS: &[&str] = &[
        "sudo ", "csrutil ", "systemctl ", "flatpak ", "winget ", "brew ", "ssh-keygen ", "bluetoothctl ", "fwupdmgr ", "ubuntu-report ",
        "git config ", "chmod ", "Get-NetTCPConnection ", "Disable-LocalUser ", "spctl ", "softwareupdate ", "defaults ", "ufw ",
    ];
    let start = STARTS
        .iter()
        // Solo all'inizio di una parola ("flatpak" dentro "Flatpak" non conta).
        .filter_map(|k| text.match_indices(k).map(|(i, _)| i).find(|i| *i == 0 || text[..*i].ends_with([' ', ':', '«'])))
        .min()?;
    let mut cmd = &text[start..];
    for stop in [" (", "»", " — "] {
        if let Some(i) = cmd.find(stop) {
            cmd = &cmd[..i];
        }
    }
    Some(cmd.trim().trim_end_matches('.').to_string())
}

/// Pagina Ko-fi di Marco's Box per le donazioni.
pub(crate) const KOFI_URL: &str = "https://ko-fi.com/marcosbox";
/// Chi ha creato BoxSentry e come contattarlo.
pub(crate) const AUTHOR: &str = "Marco Giannini";
pub(crate) const CONTACT_EMAIL: &str = "info@marcosbox.com";

pub struct BoxSentryApp {
    tab: Tab,
    config: Config,
    results: HashMap<Job, Vec<Finding>>,
    running: HashSet<Job>,
    tx: Sender<(Job, Vec<Finding>)>,
    rx: Receiver<(Job, Vec<Finding>)>,
    email: String,
    phone: String,
    sender: String,
    domain: String,
    link: String,
    file: Option<PathBuf>,
    qr_file: Option<PathBuf>,
    headers: String,
    pw_csv: Option<PathBuf>,
    pw_csv_confirm: bool,
    accounts_open: bool,
    /// Generatore: passphrase (true) o password, lunghezza, simboli, parole, risultato.
    pg_phrase: bool,
    pg_len: usize,
    pg_symbols: bool,
    pg_words: usize,
    pg_out: Zeroizing<String>,
    lan: Arc<std::sync::Mutex<LanState>>,
    watch_email: String,
    password: Zeroizing<String>,
    key_input: Zeroizing<String>,
    status: Option<(bool, String)>,
    last_scan: Option<String>,
    icon: Tex,
    logo_dark: Tex,
    logo_light: Tex,
    disclaimer_open: bool,
    disclaimer_ack: bool,
    update: UpdateState,
    update_banner: bool,
    /// Il controllo in corso è stato chiesto dall'utente (non quello automatico all'avvio).
    update_manual: bool,
    update_notes_open: bool,
    update_tx: Sender<UpdateMsg>,
    update_rx: Receiver<UpdateMsg>,
    install_kind: InstallKind,
    speed: Arc<std::sync::Mutex<SpeedState>>,
    /// Storico delle scansioni complete.
    history: Vec<history::Entry>,
    /// È in corso una scansione completa: alla fine va salvata nello storico.
    full_pending: bool,
    photos: Arc<std::sync::Mutex<PhotoState>>,
    photo_progress: Arc<AtomicUsize>,
    photo_cancel: Arc<AtomicBool>,
    photo_folder: Option<PathBuf>,
    photo_confirm: bool,
}

/// Stato della ricerca dei dispositivi sulla rete.
#[derive(Clone)]
enum LanState {
    Idle,
    Scanning,
    Done(Option<Vec<checks::lan::Device>>),
}

/// Stato della ricerca delle foto con la posizione.
#[derive(Clone)]
enum PhotoState {
    Idle,
    Scanning,
    Done(checks::photos::ScanResult),
    Removing(usize),
    Removed { ok: usize, failed: Vec<String> },
}

/// Stato della misura della velocità (fatta in un thread a parte).
#[derive(Clone)]
enum SpeedState {
    Idle,
    Running(checks::speedtest::Phase),
    Done(checks::speedtest::SpeedResult),
    Failed(String),
}

/// Larghezza massima del contenuto: oltre, le righe di testo diventano troppo lunghe da leggere.
const MAX_CONTENT_WIDTH: f32 = 1160.0;

impl BoxSentryApp {
    pub fn new(cc: &eframe::CreationContext<'_>, config: Config) -> Self {
        style::install(&cc.egui_ctx);
        apply_theme(&cc.egui_ctx, config.theme);
        let (tx, rx) = channel();
        let (update_tx, update_rx) = channel();
        let key_input = Zeroizing::new(config.leakcheck_key.clone());
        let disclaimer_open = config.disclaimer_accepted < DISCLAIMER_VERSION;
        let check_updates = config.check_updates;
        let mut app = Self {
            tab: Tab::Home,
            config,
            results: HashMap::new(),
            running: HashSet::new(),
            tx,
            rx,
            email: String::new(),
            phone: String::new(),
            sender: String::new(),
            domain: String::new(),
            link: String::new(),
            file: None,
            qr_file: None,
            headers: String::new(),
            pw_csv: None,
            pw_csv_confirm: false,
            accounts_open: false,
            pg_phrase: false,
            pg_len: 20,
            pg_symbols: true,
            pg_words: 6,
            pg_out: Zeroizing::new(String::new()),
            lan: Arc::new(std::sync::Mutex::new(LanState::Idle)),
            watch_email: String::new(),
            password: Zeroizing::new(String::new()),
            key_input,
            status: None,
            last_scan: None,
            icon: texture(&cc.egui_ctx, "icon", ICON_PNG),
            logo_dark: texture(&cc.egui_ctx, "logo-on-dark", LOGO_ON_DARK),
            logo_light: texture(&cc.egui_ctx, "logo-on-light", LOGO_ON_LIGHT),
            disclaimer_open,
            disclaimer_ack: false,
            update: UpdateState::Idle,
            update_banner: true,
            update_manual: false,
            update_notes_open: false,
            update_tx,
            update_rx,
            install_kind: updater::install_kind(),
            speed: Arc::new(std::sync::Mutex::new(SpeedState::Idle)),
            history: history::load(),
            full_pending: false,
            photos: Arc::new(std::sync::Mutex::new(PhotoState::Idle)),
            photo_progress: Arc::default(),
            photo_cancel: Arc::default(),
            photo_folder: checks::photos::default_folder(),
            photo_confirm: false,
        };
        // Chi ha già fatto delle scansioni conosce il programma: niente guida iniziale.
        if !app.config.welcome_done && !app.history.is_empty() {
            app.config.welcome_done = true;
            app.config.save();
        }
        if check_updates {
            app.check_updates(&cc.egui_ctx, false);
        }
        app
    }

    // -----------------------------------------------------------------------
    // Logica
    // -----------------------------------------------------------------------

    fn check_updates(&mut self, ctx: &egui::Context, manual: bool) {
        // Versione del Microsoft Store: gli aggiornamenti arrivano dallo Store.
        if self.install_kind == InstallKind::MicrosoftStore {
            return;
        }
        if matches!(self.update, UpdateState::Checking | UpdateState::Installing(..)) {
            return;
        }
        self.update = UpdateState::Checking;
        self.update_banner = true;
        self.update_manual = manual;
        let tx = self.update_tx.clone();
        let ctx = ctx.clone();
        thread::spawn(move || {
            let _ = tx.send(UpdateMsg::Checked(updater::check()));
            ctx.request_repaint();
        });
    }

    fn install_update(&mut self, release: Release, ctx: &egui::Context) {
        if !self.install_kind.can_self_update() {
            crate::util::open_path(&release.page);
            return;
        }
        let progress = Arc::new(Progress::default());
        self.update = UpdateState::Installing(release.clone(), progress.clone());
        let tx = self.update_tx.clone();
        let ctx = ctx.clone();
        let kind = self.install_kind.clone();
        thread::spawn(move || {
            let _ = tx.send(UpdateMsg::Installed(updater::install(&release, &kind, progress)));
            ctx.request_repaint();
        });
    }

    fn set_theme(&mut self, theme: Theme, ctx: &egui::Context) {
        self.config.theme = theme;
        self.config.save();
        apply_theme(ctx, theme);
    }

    fn start(&mut self, job: Job, ctx: &egui::Context) {
        if !self.running.insert(job) {
            return;
        }
        let tx = self.tx.clone();
        let ctx = ctx.clone();
        let email = self.email.clone();
        let phone = self.phone.clone();
        let sender = self.sender.clone();
        let domain = self.domain.clone();
        let link = self.link.clone();
        let file = self.file.as_ref().map(|f| f.to_string_lossy().to_string()).unwrap_or_default();
        let qr_file = self.qr_file.clone();
        let headers = self.headers.clone();
        let pw_csv = self.pw_csv.as_ref().map(|f| f.to_string_lossy().to_string()).unwrap_or_default();
        let key = self.config.leakcheck_key.clone();
        // La password viene spostata (non copiata) nel thread e azzerata dopo il controllo.
        let password = if job == Job::Password { Zeroizing::new(std::mem::take(&mut *self.password)) } else { Zeroizing::new(String::new()) };
        thread::spawn(move || {
            let res = match job {
                Job::System => checks::system::scan(),
                Job::Access => checks::access::scan(),
                Job::Browser => checks::browser::scan(),
                Job::Privacy => checks::privacy::scan(),
                Job::Network => checks::network::scan(),
                Job::Email => checks::leaks::check_email(&email),
                Job::Phone => checks::leaks::check_phone(&phone, &key),
                Job::Password => checks::leaks::check_password(password),
                Job::Sender => checks::sender::check(&sender),
                Job::Domain => checks::domain::check(&domain),
                Job::Link => checks::link::check(&link),
                Job::File => checks::filecheck::check(&file),
                Job::Qr => qr_job(qr_file.as_deref()),
                Job::Headers => checks::headers::check(&headers),
                Job::PwAudit => checks::pwaudit::check(&pw_csv),
                Job::Vpn => checks::vpntest::check(),
                Job::Sensitive => checks::sensitive::scan(),
            };
            let _ = tx.send((job, res));
            ctx.request_repaint();
        });
    }

    fn start_full_scan(&mut self, ctx: &egui::Context) {
        self.full_pending = true;
        for job in SCAN_JOBS {
            self.start(job, ctx);
        }
    }

    /// Salva nello storico la scansione completa appena finita (solo le aree del computer,
    /// come la scansione automatica, così i punteggi sono confrontabili).
    fn save_history(&mut self) {
        let list: Vec<&Finding> = self.results.iter().filter(|(j, _)| SCAN_JOBS.contains(j)).flat_map(|(_, f)| f.iter()).filter(|f| !self.config.is_ignored(f)).collect();
        if list.is_empty() {
            return;
        }
        history::append(history::Entry::from_findings(&list, false));
        self.history = history::load();
    }

    fn set_auto_scan(&mut self, freq: Freq) {
        match schedule::apply(freq) {
            Ok(()) => {
                self.config.auto_scan = freq.as_str().to_string();
                self.config.save();
                self.status = Some((true, tr!(if freq == Freq::Off { "auto.disabled" } else { "auto.enabled" })));
            }
            Err(e) => self.status = Some((false, tr!("auto.error", error = e))),
        }
    }

    fn start_photo_scan(&mut self, ctx: &egui::Context) {
        let Some(folder) = self.photo_folder.clone() else { return };
        if let Ok(mut s) = self.photos.lock() {
            *s = PhotoState::Scanning;
        }
        self.photo_confirm = false;
        self.photo_progress.store(0, Ordering::Relaxed);
        self.photo_cancel.store(false, Ordering::Relaxed);
        let (state, progress, cancel, ctx) = (self.photos.clone(), self.photo_progress.clone(), self.photo_cancel.clone(), ctx.clone());
        thread::spawn(move || {
            let res = checks::photos::scan(&folder, progress, cancel);
            if let Ok(mut s) = state.lock() {
                *s = PhotoState::Done(res);
            }
            ctx.request_repaint();
        });
    }

    fn start_photo_removal(&mut self, list: Vec<checks::photos::PhotoGps>, ctx: &egui::Context) {
        self.photo_confirm = false;
        if let Ok(mut s) = self.photos.lock() {
            *s = PhotoState::Removing(list.len());
        }
        self.photo_progress.store(0, Ordering::Relaxed);
        let (state, progress, ctx) = (self.photos.clone(), self.photo_progress.clone(), ctx.clone());
        thread::spawn(move || {
            let (mut ok, mut failed) = (0, Vec::new());
            for (i, ph) in list.iter().enumerate() {
                match checks::photos::remove_gps(&ph.path) {
                    Ok(true) => ok += 1,
                    Ok(false) => failed.push(ph.path.display().to_string()),
                    Err(e) => failed.push(format!("{} ({e})", ph.path.display())),
                }
                progress.store(i + 1, Ordering::Relaxed);
            }
            if let Ok(mut s) = state.lock() {
                *s = PhotoState::Removed { ok, failed };
            }
            ctx.request_repaint();
        });
    }

    /// Risultati di un'area, esclusi i problemi ignorati dall'utente.
    fn findings(&self, cat: Category) -> Vec<&Finding> {
        let mut v: Vec<&Finding> = self
            .results
            .iter()
            .filter(|(j, _)| j.category() == cat && j.scored())
            .flat_map(|(_, f)| f.iter())
            .filter(|f| !self.config.is_ignored(f))
            .collect();
        v.sort_by_key(|f| std::cmp::Reverse(f.severity));
        v
    }

    /// Problemi di un'area che l'utente ha deciso di ignorare.
    fn ignored_findings(&self, cat: Category) -> Vec<Finding> {
        self.results
            .iter()
            .filter(|(j, _)| j.category() == cat && j.scored())
            .flat_map(|(_, f)| f.iter())
            .filter(|f| self.config.is_ignored(f))
            .cloned()
            .collect()
    }

    fn set_ignored(&mut self, key: String, ignore: bool) {
        self.config.ignored.retain(|k| *k != key);
        if ignore {
            self.config.ignored.push(key);
        }
        self.config.save();
        self.status = Some((true, tr!(if ignore { "ignore.done" } else { "ignore.restored" })));
    }

    fn all_findings(&self) -> Vec<&Finding> {
        let mut v: Vec<&Finding> = Category::ALL.iter().flat_map(|c| self.findings(*c)).collect();
        v.sort_by_key(|f| std::cmp::Reverse(f.severity));
        v
    }

    fn is_running(&self, cat: Category) -> bool {
        self.running.iter().any(|j| j.category() == cat)
    }

    fn scan_busy(&self) -> bool {
        SCAN_JOBS.iter().any(|j| self.running.contains(j))
    }

    fn problems(&self, cat: Category) -> usize {
        self.findings(cat).iter().filter(|f| f.severity >= Severity::Warning).count()
    }

    fn export_report(&mut self) {
        let html = report::html(&self.all_findings());
        let Some(path) = rfd::FileDialog::new()
            .set_title(tr!("ui.report.save_title"))
            .set_file_name(report::file_name())
            .add_filter("HTML", &["html"])
            .save_file()
        else {
            return;
        };
        match std::fs::write(&path, html) {
            Ok(()) => {
                crate::util::open_path(&path.to_string_lossy());
                self.status = Some((true, tr!("ui.report.saved", path = path.display())));
            }
            Err(e) => self.status = Some((false, tr!("ui.report.error", error = e))),
        }
    }

    fn logo(&self, ui: &egui::Ui) -> &Tex {
        if ui.visuals().dark_mode { &self.logo_dark } else { &self.logo_light }
    }

    fn change_language(&mut self, code: Option<String>, ctx: &egui::Context) {
        let effective = code.clone().unwrap_or_else(|| i18n::detect(&sys_locale::get_locale().unwrap_or_default()));
        i18n::set(&effective);
        self.config.language = code;
        self.config.save();
        // I risultati sono testi già tradotti: ripetiamo le scansioni di sistema, browser e rete.
        let jobs: Vec<Job> = SCAN_JOBS.into_iter().filter(|j| self.results.contains_key(j)).collect();
        for job in jobs {
            self.start(job, ctx);
        }
    }
}

// ---------------------------------------------------------------------------
// Schede dei risultati
// ---------------------------------------------------------------------------

/// Scheda di un problema: gravità, titolo, spiegazione e passaggi numerati per risolverlo.
/// `ignore`: se presente, mostra il pulsante «Ignora» e vi scrive la chiave del problema.
fn finding_card(ui: &mut egui::Ui, f: &Finding, with_category: bool, status: &mut Option<(bool, String)>, ignore: Option<&mut Option<String>>) {
    let p = pal(ui);
    let color = p.severity(f.severity);
    card(ui, Some(color), |ui| {
        ui.horizontal(|ui| {
            pill(ui, &f.severity.label(), color);
            if with_category {
                ui.label(RichText::new(format!("{}  {}", cat_icon(f.category), f.category.label())).color(p.weak));
            }
            if let Some(ignore) = ignore {
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.small_button(format!("🙈 {}", tr!("ignore.button"))).on_hover_text(tr!("ignore.hint")).clicked() {
                        *ignore = Some(f.ignore_key());
                    }
                    // Falsi allarmi: apre su GitHub una segnalazione già compilata, che l'utente
                    // rilegge e invia lui (BoxSentry non invia nulla da solo).
                    if f.severity >= Severity::Warning && ui.small_button(format!("⚑ {}", tr!("report.wrong.button"))).on_hover_text(tr!("report.wrong.hint")).clicked() {
                        crate::util::open_path(&false_alarm_url(f));
                    }
                });
            }
        });
        ui.add_space(2.0);
        ui.add(egui::Label::new(RichText::new(&f.title).strong().size(16.5)).wrap());
        if !f.detail.is_empty() {
            weak(ui, f.detail.clone());
        }
        if !f.advice.is_empty() {
            ui.add_space(6.0);
            ui.label(RichText::new(tr!("common.how_to_fix")).strong().color(p.text));
            for (i, a) in f.advice.iter().enumerate() {
                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new(format!("{}.", i + 1)).strong().color(p.accent));
                    ui.label(a);
                    if let Some(cmd) = command_in(a)
                        && ui.small_button(format!("📋 {}", tr!("common.copy"))).on_hover_text(&cmd).clicked()
                    {
                        ui.ctx().copy_text(cmd);
                        *status = Some((true, tr!("common.copied")));
                    }
                });
            }
        }
    });
    ui.add_space(10.0);
}

/// Indirizzo di una nuova issue su GitHub per segnalare un falso allarme: titolo, gravità, area,
/// codice del controllo, versione e sistema. Il dettaglio non c'è, perché può contenere dati
/// personali (percorsi, indirizzi email).
fn false_alarm_url(f: &Finding) -> String {
    let title = format!("Falso allarme: {}", f.title);
    let body = format!(
        "**Controllo:** {}\n**Codice:** `{}`\n**Gravità:** {:?}\n**Area:** {}\n**Versione:** {}\n**Sistema:** {} {}\n\n**Perché è sbagliato** (spiega la tua situazione):\n\n",
        f.title,
        f.ignore_key(),
        f.severity,
        f.category.label(),
        updater::current_version(),
        std::env::consts::OS,
        std::env::consts::ARCH,
    );
    let mut u = reqwest::Url::parse("https://github.com/marcogiannini/boxsentry/issues/new").expect("indirizzo valido");
    u.query_pairs_mut().append_pair("title", &title).append_pair("body", &body).append_pair("labels", "falso allarme");
    u.to_string()
}

/// Elenco dei risultati di una sezione: prima i problemi, poi i suggerimenti, poi i controlli superati (raggruppati).
fn findings_list(ui: &mut egui::Ui, list: &[&Finding], id: &str, status: &mut Option<(bool, String)>, ignore: &mut Option<String>) {
    let p = pal(ui);
    for f in list.iter().filter(|f| f.severity != Severity::Ok) {
        finding_card(ui, f, false, status, Some(&mut *ignore));
    }
    let passed: Vec<&&Finding> = list.iter().filter(|f| f.severity == Severity::Ok).collect();
    if passed.is_empty() {
        return;
    }
    card(ui, Some(p.ok), |ui| {
        egui::CollapsingHeader::new(RichText::new(format!("✓  {}", tr!(crate::i18n::plural("section.passed", passed.len()), n = passed.len()))).strong().color(p.ok))
            .id_salt(("passed", id))
            .default_open(false)
            .show(ui, |ui| {
                for f in passed {
                    ui.horizontal_wrapped(|ui| {
                        ui.label(RichText::new("✓").color(p.ok));
                        ui.label(&f.title);
                    });
                    if !f.detail.is_empty() {
                        ui.indent(("d", &f.title), |ui| weak(ui, f.detail.clone()));
                    }
                }
            });
    });
    ui.add_space(10.0);
}

// ---------------------------------------------------------------------------
// Interfaccia
// ---------------------------------------------------------------------------

impl eframe::App for BoxSentryApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        let was_busy = self.scan_busy();
        while let Ok((job, res)) = self.rx.try_recv() {
            self.running.remove(&job);
            self.results.insert(job, res);
        }
        if was_busy && !self.scan_busy() {
            self.last_scan = Some(chrono::Local::now().format("%H:%M").to_string());
            if self.full_pending {
                self.full_pending = false;
                self.save_history();
            }
        }
        while let Ok(msg) = self.update_rx.try_recv() {
            match msg {
                UpdateMsg::Checked(Ok(Some(r))) => {
                    // Versione saltata: all'avvio non si propone più (dalle Impostazioni sì).
                    if !self.update_manual && r.version == self.config.skipped_update {
                        self.update_banner = false;
                    }
                    self.update = UpdateState::Available(r);
                }
                UpdateMsg::Checked(Ok(None)) => self.update = UpdateState::UpToDate,
                UpdateMsg::Checked(Err(e)) => {
                    // Senza connessione all'avvio non serve un avviso: si riproverà alla prossima apertura.
                    if !self.update_manual {
                        self.update_banner = false;
                    }
                    self.update = UpdateState::Failed(e);
                }
                UpdateMsg::Installed(Ok(restart)) => restart.run(),
                UpdateMsg::Installed(Err(e)) => self.update = UpdateState::Failed(e),
            }
        }
        let photos_busy = self.photos.lock().is_ok_and(|s| matches!(*s, PhotoState::Scanning | PhotoState::Removing(_)))
            || self.lan.lock().is_ok_and(|s| matches!(*s, LanState::Scanning));
        // File trascinato nella finestra: si controlla nella sezione Strumenti.
        if let Some(path) = ctx.input(|i| i.raw.dropped_files.iter().map(|f| f.path().to_path_buf()).find(|p| !p.as_os_str().is_empty())) {
            // Un'immagine può contenere un codice QR: si legge anche quello.
            if checks::qr::is_image(&path) {
                self.qr_file = Some(path.clone());
                self.running.remove(&Job::Qr);
                self.start(Job::Qr, &ctx);
            }
            self.file = Some(path);
            self.tab = Tab::Tools;
            self.running.remove(&Job::File);
            self.start(Job::File, &ctx);
        }
        if !self.running.is_empty() || photos_busy || matches!(self.update, UpdateState::Installing(..)) {
            ctx.request_repaint_after(std::time::Duration::from_millis(150));
        }
        self.disclaimer(&ctx);

        let p = pal(ui);
        egui::Panel::left("nav")
            .resizable(false)
            .exact_size(232.0)
            .frame(egui::Frame::new().fill(p.sidebar).inner_margin(Margin::symmetric(12, 14)).stroke(Stroke::new(1.0, p.card_border)))
            .show(ui, |ui| self.sidebar(ui, &ctx));

        egui::CentralPanel::default_margins().frame(egui::Frame::new().fill(p.bg).inner_margin(Margin::symmetric(28, 20))).show(ui, |ui| {
            self.update_banner_ui(ui, &ctx);
            if let Some((ok, msg)) = self.status.clone() {
                ui.horizontal(|ui| {
                    ui.label(RichText::new(msg).color(if ok { p.ok } else { p.crit }));
                    if ui.small_button("✖").clicked() {
                        self.status = None;
                    }
                });
                ui.add_space(4.0);
            }
            egui::ScrollArea::vertical().auto_shrink(false).show(ui, |ui| {
                // La larghezza massima non deve mai superare lo spazio visibile, altrimenti il
                // contenuto viene impaginato più largo della finestra e tagliato a destra.
                // Un po' di margine a destra lascia spazio alla barra di scorrimento.
                let w = (ui.available_width() - 12.0).clamp(200.0, MAX_CONTENT_WIDTH);
                ui.set_max_width(w);
                ui.set_width(w);
                match self.tab {
                    Tab::Home => self.home(ui, &ctx),
                    Tab::Section(Category::Leaks) => self.leaks(ui, &ctx),
                    Tab::Section(cat) => self.section(ui, cat, &ctx),
                    Tab::Tools => self.tools(ui, &ctx),
                    Tab::Settings => self.settings(ui, &ctx),
                    Tab::About => self.about(ui),
                }
                ui.add_space(20.0);
            });
        });
    }
}

/// Icona "ⓘ" con la spiegazione: compare passando il mouse sopra (senza dover tenere il
/// puntatore perfettamente fermo) e si apre o chiude anche con un clic, così funziona pure
/// con touchpad e schermi touch. Quando è aperta, il testo resta visibile sotto il titolo.
fn info_tip(ui: &mut egui::Ui, key: &str, text: impl Into<String>) {
    let text = text.into();
    let p = pal(ui);
    let id = egui::Id::unique(("info_tip", key));
    let open = ui.ctx().data(|d| d.get_temp::<bool>(id)).unwrap_or(false);
    let resp = ui
        .add(egui::Button::new(RichText::new("ⓘ").size(17.0).color(if open { p.accent } else { p.weak })).frame(false).min_size(Vec2::splat(26.0)))
        .on_hover_cursor(egui::CursorIcon::PointingHand);
    let resp = if open { resp } else { resp.on_hover_text(&text) };
    if resp.clicked() {
        ui.ctx().data_mut(|d| d.insert_temp(id, !open));
    }
    if open {
        // Il testo va nella riga successiva della scheda.
        ui.ctx().data_mut(|d| d.insert_temp(id.with("text"), text));
    }
}

/// Testo della spiegazione aperta con un clic su "ⓘ", da mostrare sotto il titolo della scheda.
fn info_tip_text(ui: &mut egui::Ui, key: &str) {
    let id = egui::Id::unique(("info_tip", key));
    if ui.ctx().data(|d| d.get_temp::<bool>(id)).unwrap_or(false)
        && let Some(t) = ui.ctx().data(|d| d.get_temp::<String>(id.with("text")))
    {
        let p = pal(ui);
        egui::Frame::new()
            .fill(p.accent.gamma_multiply(0.08))
            .stroke(egui::Stroke::new(1.0, p.accent.gamma_multiply(0.35)))
            .corner_radius(8.0)
            .inner_margin(Margin::symmetric(10, 8))
            .show(ui, |ui| {
                ui.add(egui::Label::new(RichText::new(t).size(13.5)).wrap());
            });
        ui.add_space(4.0);
    }
}


#[cfg(test)]
mod tests {
    use super::command_in;

    #[test]
    fn segnalazione_falso_allarme() {
        let f = crate::model::Finding::new(crate::model::Category::System, crate::model::Severity::Warning, "Firewall & spento?").detail("/home/marco/segreto");
        let u = super::false_alarm_url(&f);
        assert!(u.starts_with("https://github.com/marcogiannini/boxsentry/issues/new?title=Falso+allarme"));
        assert!(u.contains("Firewall+%26+spento%3F"));
        assert!(!u.contains("segreto"));
    }

    #[test]
    fn commands() {
        assert_eq!(command_in("Fedora: sudo systemctl enable --now firewalld").as_deref(), Some("sudo systemctl enable --now firewalld"));
        assert_eq!(command_in("Ubuntu/Debian: sudo ufw enable (oppure installa gufw).").as_deref(), Some("sudo ufw enable"));
        assert_eq!(command_in("Riavvia ed esegui: csrutil enable").as_deref(), Some("csrutil enable"));
        assert_eq!(command_in("Attiva il firewall."), None);
    }
}
