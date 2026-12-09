//! Interfaccia grafica di BoxSentry (egui).

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::sync::mpsc::{Receiver, Sender, channel};
use std::thread;

use eframe::egui::{self, Color32, RichText, TextureHandle, Vec2};
use zeroize::Zeroizing;

use crate::checks;
use crate::config::{Config, DISCLAIMER_VERSION, Theme};
use crate::i18n;
use crate::model::{Category, Finding, Severity, score};
use crate::report;
use crate::tr;
use crate::updater::{self, InstallKind, Progress, Release, Restart};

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

static ICON_PNG: &[u8] = include_bytes!("../assets/boxsentry.png");
static LOGO_ON_DARK: &[u8] = include_bytes!("../assets/logo-on-dark.png");
static LOGO_ON_LIGHT: &[u8] = include_bytes!("../assets/logo-on-light.png");

/// Carica un'immagine PNG come texture egui.
fn texture(ctx: &egui::Context, name: &str, bytes: &[u8]) -> Option<(TextureHandle, Vec2)> {
    let icon = eframe::icon_data::from_png_bytes(bytes).ok()?;
    let img = egui::ColorImage::from_rgba_unmultiplied([icon.width as usize, icon.height as usize], &icon.rgba);
    Some((ctx.load_texture(name, img, egui::TextureOptions::LINEAR), Vec2::new(icon.width as f32, icon.height as f32)))
}

/// Disegna un'immagine alla larghezza indicata, mantenendo le proporzioni.
fn image(ui: &mut egui::Ui, tex: &Option<(TextureHandle, Vec2)>, width: f32) -> Option<egui::Response> {
    let (t, size) = tex.as_ref()?;
    let h = width * size.y / size.x;
    Some(ui.add(egui::Image::new((t.id(), Vec2::new(width, h)))))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Tab {
    Overview,
    Section(Category),
    About,
}

/// Ogni scansione gira in un thread separato.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum Job {
    System,
    Browser,
    Network,
    Email,
    Phone,
    Password,
}

impl Job {
    fn category(self) -> Category {
        match self {
            Job::System => Category::System,
            Job::Browser => Category::Browser,
            Job::Network => Category::Network,
            Job::Email | Job::Phone | Job::Password => Category::Leaks,
        }
    }
}

pub struct BoxSentryApp {
    tab: Tab,
    config: Config,
    results: HashMap<Job, Vec<Finding>>,
    running: HashSet<Job>,
    tx: Sender<(Job, Vec<Finding>)>,
    rx: Receiver<(Job, Vec<Finding>)>,
    email: String,
    phone: String,
    password: Zeroizing<String>,
    key_input: Zeroizing<String>,
    status: Option<(bool, String)>,
    icon: Option<(TextureHandle, Vec2)>,
    logo_dark: Option<(TextureHandle, Vec2)>,
    logo_light: Option<(TextureHandle, Vec2)>,
    disclaimer_open: bool,
    disclaimer_ack: bool,
    update: UpdateState,
    update_banner: bool,
    update_tx: Sender<UpdateMsg>,
    update_rx: Receiver<UpdateMsg>,
    install_kind: InstallKind,
}

impl BoxSentryApp {
    pub fn new(cc: &eframe::CreationContext<'_>, config: Config) -> Self {
        cc.egui_ctx.set_zoom_factor(1.1);
        let (tx, rx) = channel();
        let key_input = Zeroizing::new(config.leakcheck_key.clone());
        apply_theme(&cc.egui_ctx, config.theme);
        let (update_tx, update_rx) = channel();
        let disclaimer_open = config.disclaimer_accepted < DISCLAIMER_VERSION;
        let check_updates = config.check_updates;
        let mut app = Self {
            tab: Tab::Overview,
            config,
            results: HashMap::new(),
            running: HashSet::new(),
            tx,
            rx,
            email: String::new(),
            phone: String::new(),
            password: Zeroizing::new(String::new()),
            key_input,
            status: None,
            icon: texture(&cc.egui_ctx, "icon", ICON_PNG),
            logo_dark: texture(&cc.egui_ctx, "logo-on-dark", LOGO_ON_DARK),
            logo_light: texture(&cc.egui_ctx, "logo-on-light", LOGO_ON_LIGHT),
            disclaimer_open,
            disclaimer_ack: false,
            update: UpdateState::Idle,
            update_banner: true,
            update_tx,
            update_rx,
            install_kind: updater::install_kind(),
        };
        if check_updates {
            app.check_updates(&cc.egui_ctx);
        }
        app
    }

    fn check_updates(&mut self, ctx: &egui::Context) {
        if matches!(self.update, UpdateState::Checking | UpdateState::Installing(..)) {
            return;
        }
        self.update = UpdateState::Checking;
        self.update_banner = true;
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
        let key = self.config.leakcheck_key.clone();
        // La password viene spostata (non copiata) nel thread e azzerata dopo il controllo.
        let password = if job == Job::Password {
            Zeroizing::new(std::mem::take(&mut *self.password))
        } else {
            Zeroizing::new(String::new())
        };
        thread::spawn(move || {
            let res = match job {
                Job::System => checks::system::scan(),
                Job::Browser => checks::browser::scan(),
                Job::Network => checks::network::scan(),
                Job::Email => checks::leaks::check_email(&email),
                Job::Phone => checks::leaks::check_phone(&phone, &key),
                Job::Password => checks::leaks::check_password(password),
            };
            let _ = tx.send((job, res));
            ctx.request_repaint();
        });
    }

    fn start_full_scan(&mut self, ctx: &egui::Context) {
        for job in [Job::System, Job::Browser, Job::Network] {
            self.start(job, ctx);
        }
    }

    fn findings(&self, cat: Category) -> Vec<&Finding> {
        let mut v: Vec<&Finding> = self.results.iter().filter(|(j, _)| j.category() == cat).flat_map(|(_, f)| f.iter()).collect();
        v.sort_by_key(|f| std::cmp::Reverse(f.severity));
        v
    }

    fn all_findings(&self) -> Vec<&Finding> {
        let mut v: Vec<&Finding> = Vec::new();
        for cat in Category::ALL {
            v.extend(self.findings(cat));
        }
        v.sort_by_key(|f| std::cmp::Reverse(f.severity));
        v
    }

    fn is_running(&self, cat: Category) -> bool {
        self.running.iter().any(|j| j.category() == cat)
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

    fn logo(&self, ui: &egui::Ui) -> &Option<(TextureHandle, Vec2)> {
        if ui.visuals().dark_mode { &self.logo_dark } else { &self.logo_light }
    }

    fn change_language(&mut self, code: Option<String>, ctx: &egui::Context) {
        let effective = code.clone().unwrap_or_else(|| i18n::detect(&sys_locale::get_locale().unwrap_or_default()));
        i18n::set(&effective);
        self.config.language = code;
        self.config.save();
        // I risultati sono testi già tradotti: ripetiamo le scansioni di sistema, browser e rete.
        let jobs: Vec<Job> = [Job::System, Job::Browser, Job::Network].into_iter().filter(|j| self.results.contains_key(j)).collect();
        for job in jobs {
            self.start(job, ctx);
        }
    }
}

fn color(sev: Severity) -> Color32 {
    match sev {
        Severity::Ok => Color32::from_rgb(46, 160, 67),
        Severity::Info => Color32::from_rgb(56, 132, 255),
        Severity::Warning => Color32::from_rgb(230, 140, 20),
        Severity::Critical => Color32::from_rgb(218, 54, 51),
    }
}

fn score_color(sc: u32) -> Color32 {
    if sc >= 85 {
        color(Severity::Ok)
    } else if sc >= 60 {
        color(Severity::Warning)
    } else {
        color(Severity::Critical)
    }
}

fn badge(ui: &mut egui::Ui, sev: Severity) {
    egui::Frame::new().fill(color(sev)).corner_radius(4).inner_margin(egui::Margin::symmetric(6, 1)).show(ui, |ui| {
        ui.label(RichText::new(sev.label()).color(Color32::WHITE).strong().small());
    });
}

fn show_finding(ui: &mut egui::Ui, f: &Finding, idx: usize, with_category: bool) {
    let title = if with_category { format!("{} · {}", f.category.label(), f.title) } else { f.title.clone() };
    let has_body = !f.detail.is_empty() || !f.advice.is_empty();
    if !has_body {
        ui.horizontal(|ui| {
            ui.add_space(18.0);
            badge(ui, f.severity);
            ui.label(RichText::new(&title).strong());
        });
        ui.add_space(4.0);
        return;
    }
    // Nella sezione Leak i risultati sono pochi e vanno letti: li mostriamo già aperti.
    let open = matches!(f.severity, Severity::Critical | Severity::Warning) || (f.category == Category::Leaks && f.severity != Severity::Ok);
    let id = ui.make_persistent_id(("finding", idx, &f.title));
    egui::collapsing_header::CollapsingState::load_with_default_open(ui.ctx(), id, open)
        .show_header(ui, |ui| {
            badge(ui, f.severity);
            ui.label(RichText::new(&title).strong());
        })
        .body(|ui| {
            if !f.detail.is_empty() {
                ui.label(&f.detail);
            }
            if !f.advice.is_empty() {
                ui.add_space(4.0);
                ui.label(RichText::new(tr!("common.how_to_fix")).strong());
                for a in &f.advice {
                    ui.horizontal_wrapped(|ui| {
                        ui.label("→");
                        ui.label(a);
                    });
                }
            }
        });
    ui.add_space(4.0);
}

fn show_list(ui: &mut egui::Ui, list: &[&Finding]) {
    for (i, f) in list.iter().enumerate() {
        show_finding(ui, f, i, false);
    }
}

fn note(ui: &mut egui::Ui, text: String) {
    ui.label(RichText::new(text).weak());
}

impl eframe::App for BoxSentryApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        while let Ok((job, res)) = self.rx.try_recv() {
            self.running.remove(&job);
            self.results.insert(job, res);
        }
        while let Ok(msg) = self.update_rx.try_recv() {
            match msg {
                UpdateMsg::Checked(Ok(Some(r))) => self.update = UpdateState::Available(r),
                UpdateMsg::Checked(Ok(None)) => self.update = UpdateState::UpToDate,
                UpdateMsg::Checked(Err(e)) => self.update = UpdateState::Failed(e),
                UpdateMsg::Installed(Ok(restart)) => restart.run(),
                UpdateMsg::Installed(Err(e)) => self.update = UpdateState::Failed(e),
            }
        }
        if matches!(self.update, UpdateState::Installing(..)) {
            ctx.request_repaint_after(std::time::Duration::from_millis(100));
        }
        self.disclaimer(&ctx);
        if !self.running.is_empty() {
            ctx.request_repaint_after(std::time::Duration::from_millis(200));
        }

        egui::Panel::left("nav").resizable(false).exact_size(200.0).show(ui, |ui| {
            ui.add_space(10.0);
            ui.horizontal(|ui| {
                image(ui, &self.icon, 32.0);
                ui.heading(RichText::new("BoxSentry").strong());
            });
            ui.label(RichText::new(tr!("ui.tagline")).small());
            ui.separator();
            let tabs = [
                (Tab::Overview, tr!("ui.tab.overview")),
                (Tab::Section(Category::System), Category::System.label()),
                (Tab::Section(Category::Browser), Category::Browser.label()),
                (Tab::Section(Category::Network), Category::Network.label()),
                (Tab::Section(Category::Leaks), Category::Leaks.label()),
                (Tab::About, tr!("ui.tab.about")),
            ];
            for (tab, label) in tabs {
                let label = match tab {
                    Tab::Section(c) if self.is_running(c) => format!("{label} ⏳"),
                    _ => label,
                };
                if ui.selectable_label(self.tab == tab, label).clicked() {
                    self.tab = tab;
                }
            }
            ui.add_space(16.0);
            let busy = !self.running.is_empty();
            let full = egui::Button::new(RichText::new(tr!("ui.full_scan")).strong()).min_size([180.0, 32.0].into());
            if ui.add_enabled(!busy, full).clicked() {
                self.start_full_scan(&ctx);
                self.tab = Tab::Overview;
            }
            let has_results = !self.results.is_empty();
            let export = egui::Button::new(tr!("ui.report.export")).min_size([180.0, 28.0].into());
            if ui.add_enabled(has_results && !busy, export).on_hover_text(tr!("ui.report.hint")).clicked() {
                self.export_report();
            }
            if busy {
                ui.horizontal(|ui| {
                    ui.spinner();
                    ui.label(tr!("ui.scanning"));
                });
            }
            if let Some((ok, msg)) = &self.status {
                ui.add_space(6.0);
                ui.label(RichText::new(msg).small().color(if *ok { color(Severity::Ok) } else { color(Severity::Critical) }));
            }

            // Selettore della lingua, in fondo alla barra laterale.
            ui.with_layout(egui::Layout::bottom_up(egui::Align::Min), |ui| {
                ui.add_space(8.0);
                let current = self.config.language.clone();
                let selected_text = match &current {
                    None => tr!("ui.lang.auto"),
                    Some(c) => i18n::LANGUAGES.iter().find(|(code, _)| code == c).map(|(_, n)| n.to_string()).unwrap_or_default(),
                };
                let mut choice: Option<Option<String>> = None;
                egui::ComboBox::from_id_salt("lang").selected_text(selected_text).width(180.0).show_ui(ui, |ui| {
                    if ui.selectable_label(current.is_none(), tr!("ui.lang.auto")).clicked() {
                        choice = Some(None);
                    }
                    for (code, name) in i18n::LANGUAGES {
                        if ui.selectable_label(current.as_deref() == Some(*code), *name).clicked() {
                            choice = Some(Some(code.to_string()));
                        }
                    }
                });
                ui.label(RichText::new(tr!("ui.lang.label")).small());
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    for (theme, icon, tip) in [
                        (Theme::Light, "☀", tr!("ui.theme.light")),
                        (Theme::Dark, "🌙", tr!("ui.theme.dark")),
                        (Theme::System, "💻", tr!("ui.theme.system")),
                    ] {
                        let b = egui::Button::selectable(self.config.theme == theme, RichText::new(icon).size(16.0)).min_size([54.0, 26.0].into());
                        if ui.add(b).on_hover_text(tip).clicked() {
                            self.set_theme(theme, &ctx);
                        }
                    }
                });
                ui.label(RichText::new(tr!("ui.theme.label")).small());
                ui.add_space(10.0);
                let logo = self.logo(ui).clone();
                if let Some(r) = image(ui, &logo, 170.0) {
                    let r = r.interact(egui::Sense::click()).on_hover_cursor(egui::CursorIcon::PointingHand);
                    if r.on_hover_text("marcosbox.com").clicked() {
                        crate::util::open_path("https://www.marcosbox.com");
                    }
                }
                if let Some(c) = choice
                    && c != current
                {
                    self.change_language(c, &ctx);
                }
            });
        });

        egui::CentralPanel::default_margins().show(ui, |ui| {
            self.update_banner_ui(ui, &ctx);
            egui::ScrollArea::vertical().auto_shrink(false).show(ui, |ui| match self.tab {
                Tab::Overview => self.overview(ui),
                Tab::Section(Category::Leaks) => self.leaks(ui, &ctx),
                Tab::Section(cat) => self.section(ui, cat, &ctx),
                Tab::About => {
                    let logo = self.logo(ui).clone();
                    about(ui, &self.icon, &logo);
                    ui.add_space(12.0);
                    if ui.button(format!("ℹ {}", tr!("disclaimer.open"))).clicked() {
                        self.disclaimer_open = true;
                    }
                    ui.add_space(12.0);
                    self.updates_section(ui, &ctx);
                }
            });
        });
    }
}

impl BoxSentryApp {
    /// Avviso sul funzionamento della scansione: al primo avvio e su richiesta.
    fn disclaimer(&mut self, ctx: &egui::Context) {
        if !self.disclaimer_open {
            return;
        }
        let first_time = self.config.disclaimer_accepted < DISCLAIMER_VERSION;
        egui::Modal::new(egui::Id::unique("boxsentry-disclaimer")).show(ctx, |ui| {
            ui.set_max_width(640.0);
            ui.horizontal(|ui| {
                image(ui, &self.icon, 40.0);
                ui.heading(tr!("disclaimer.title"));
            });
            ui.add_space(6.0);
            egui::ScrollArea::vertical().max_height(ctx.content_rect().height() * 0.6).show(ui, |ui| {
                ui.label(tr!("disclaimer.intro"));
                for (head, keys) in [
                    ("disclaimer.local.title", &["disclaimer.local.1", "disclaimer.local.2"][..]),
                    (
                        "disclaimer.online.title",
                        &["disclaimer.online.ip", "disclaimer.online.versions", "disclaimer.online.email", "disclaimer.online.phone", "disclaimer.online.password", "disclaimer.online.updates"][..],
                    ),
                    ("disclaimer.privacy.title", &["disclaimer.privacy.1", "disclaimer.privacy.2"][..]),
                    ("disclaimer.limits.title", &["disclaimer.limits.1", "disclaimer.limits.2", "disclaimer.limits.3"][..]),
                ] {
                    ui.add_space(8.0);
                    ui.label(RichText::new(rust_i18n::t!(head).to_string()).strong());
                    for k in keys {
                        ui.horizontal_wrapped(|ui| {
                            ui.label("•");
                            ui.label(rust_i18n::t!(*k).to_string());
                        });
                    }
                }
            });
            ui.separator();
            if first_time {
                ui.checkbox(&mut self.disclaimer_ack, tr!("disclaimer.ack"));
                ui.add_space(4.0);
                if ui.add_enabled(self.disclaimer_ack, egui::Button::new(RichText::new(tr!("disclaimer.continue")).strong())).clicked() {
                    self.config.disclaimer_accepted = DISCLAIMER_VERSION;
                    self.config.save();
                    self.disclaimer_open = false;
                }
            } else if ui.button(tr!("disclaimer.close")).clicked() {
                self.disclaimer_open = false;
            }
        });
    }

    /// Barra in cima alla pagina quando c'è un aggiornamento.
    fn update_banner_ui(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let mut action: Option<Release> = None;
        match &self.update {
            UpdateState::Available(r) if self.update_banner => {
                egui::Frame::new().fill(color(Severity::Info).gamma_multiply(0.25)).corner_radius(6).inner_margin(8).show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal_wrapped(|ui| {
                        ui.label(RichText::new(format!("🔔 {}", tr!("update.available", new = r.version, current = updater::current_version()))).strong());
                        let label = if self.install_kind.can_self_update() { tr!("update.install") } else { tr!("update.download") };
                        if ui.button(RichText::new(label).strong()).clicked() {
                            action = Some(r.clone());
                        }
                        if ui.button(tr!("update.notes")).clicked() {
                            crate::util::open_path(&r.page);
                        }
                        if ui.button(tr!("update.later")).clicked() {
                            self.update_banner = false;
                        }
                    });
                });
                ui.add_space(6.0);
            }
            UpdateState::Installing(r, p) => {
                egui::Frame::new().fill(color(Severity::Info).gamma_multiply(0.25)).corner_radius(6).inner_margin(8).show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.label(RichText::new(tr!("update.installing", new = r.version)).strong());
                    ui.add(egui::ProgressBar::new(p.fraction()).show_percentage().animate(true));
                });
                ui.add_space(6.0);
            }
            UpdateState::Failed(e) if self.update_banner => {
                let e = e.clone();
                egui::Frame::new().fill(color(Severity::Warning).gamma_multiply(0.25)).corner_radius(6).inner_margin(8).show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal_wrapped(|ui| {
                        ui.label(tr!("update.failed", error = e));
                        if ui.button(tr!("update.download")).clicked() {
                            crate::util::open_path(updater::RELEASES_URL);
                        }
                        if ui.button("✖").clicked() {
                            self.update_banner = false;
                        }
                    });
                });
                ui.add_space(6.0);
            }
            _ => {}
        }
        if let Some(r) = action {
            self.install_update(r, ctx);
        }
    }

    /// Sezione «Aggiornamenti» nella pagina Informazioni.
    fn updates_section(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        ui.label(RichText::new(tr!("update.section")).strong());
        if ui.checkbox(&mut self.config.check_updates, tr!("update.auto_check")).changed() {
            self.config.save();
        }
        ui.horizontal(|ui| {
            let busy = matches!(self.update, UpdateState::Checking | UpdateState::Installing(..));
            if ui.add_enabled(!busy, egui::Button::new(tr!("update.check_now"))).clicked() {
                self.check_updates(ctx);
            }
            match &self.update {
                UpdateState::Checking => {
                    ui.spinner();
                }
                UpdateState::UpToDate => {
                    ui.label(RichText::new(tr!("update.uptodate")).color(color(Severity::Ok)));
                }
                UpdateState::Available(r) => {
                    ui.label(RichText::new(tr!("update.available_short", new = r.version)).color(color(Severity::Info)));
                    self.update_banner = true;
                }
                UpdateState::Failed(e) => {
                    ui.label(RichText::new(tr!("update.failed", error = e)).color(color(Severity::Warning)));
                }
                _ => {}
            }
        });
        note(ui, tr!("update.how"));
    }

    fn overview(&mut self, ui: &mut egui::Ui) {
        ui.heading(tr!("ui.tab.overview"));
        ui.add_space(6.0);
        let all = self.all_findings();
        if all.is_empty() {
            ui.label(tr!("ui.overview.empty"));
            return;
        }
        let sc = score(&all);
        let count = |s: Severity| all.iter().filter(|f| f.severity == s).count();
        ui.columns(5, |cols| {
            egui::Frame::group(cols[0].style()).show(&mut cols[0], |ui| {
                ui.vertical_centered(|ui| {
                    ui.label(RichText::new(format!("{sc}")).size(30.0).strong().color(score_color(sc)));
                    ui.label(tr!("report.score"));
                });
            });
            for (col, sev) in cols[1..].iter_mut().zip([Severity::Critical, Severity::Warning, Severity::Info, Severity::Ok]) {
                egui::Frame::group(col.style()).show(col, |ui| {
                    ui.vertical_centered(|ui| {
                        ui.label(RichText::new(count(sev).to_string()).size(26.0).strong().color(color(sev)));
                        ui.label(sev.label());
                    });
                });
            }
        });
        ui.add_space(10.0);
        let problems: Vec<&Finding> = all.into_iter().filter(|f| f.severity >= Severity::Warning).collect();
        if problems.is_empty() {
            ui.label(RichText::new(tr!("report.nothing")).strong());
        } else {
            ui.label(RichText::new(tr!("ui.overview.todo")).strong());
            ui.add_space(4.0);
            for (i, f) in problems.iter().enumerate() {
                show_finding(ui, f, i, true);
            }
        }
    }

    fn section(&mut self, ui: &mut egui::Ui, cat: Category, ctx: &egui::Context) {
        let job = match cat {
            Category::System => Job::System,
            Category::Browser => Job::Browser,
            _ => Job::Network,
        };
        ui.horizontal(|ui| {
            ui.heading(cat.label());
            let running = self.running.contains(&job);
            if ui.add_enabled(!running, egui::Button::new(tr!("ui.scan"))).clicked() {
                self.start(job, ctx);
            }
            if running {
                ui.spinner();
            }
        });
        note(
            ui,
            match cat {
                Category::System => tr!("ui.section.system"),
                Category::Browser => tr!("ui.section.browser"),
                _ => tr!("ui.section.network"),
            },
        );
        ui.separator();
        let list = self.findings(cat);
        if list.is_empty() && !self.is_running(cat) {
            ui.label(tr!("ui.no_results"));
        }
        show_list(ui, &list);
    }

    fn leaks(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        ui.heading(Category::Leaks.label());
        note(ui, tr!("ui.leaks.intro"));
        ui.add_space(8.0);

        // Email
        egui::Frame::group(ui.style()).show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(RichText::new(format!("📧 {}", tr!("ui.leaks.email"))).strong());
            ui.horizontal(|ui| {
                let resp = ui.add(egui::TextEdit::singleline(&mut self.email).hint_text(tr!("ui.leaks.email_hint")).desired_width(300.0));
                let ok = checks::leaks::valid_email(&self.email) && !self.running.contains(&Job::Email);
                if ui.add_enabled(ok, egui::Button::new(tr!("ui.leaks.check"))).clicked()
                    || (ok && resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)))
                {
                    self.start(Job::Email, ctx);
                }
                if self.running.contains(&Job::Email) {
                    ui.spinner();
                }
            });
            note(ui, tr!("ui.leaks.email_note"));
            if let Some(list) = self.results.get(&Job::Email) {
                ui.add_space(4.0);
                show_list(ui, &list.iter().collect::<Vec<_>>());
            }
        });
        ui.add_space(6.0);

        // Telefono
        egui::Frame::group(ui.style()).show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(RichText::new(format!("📱 {}", tr!("ui.leaks.phone"))).strong());
            ui.horizontal(|ui| {
                let resp = ui.add(egui::TextEdit::singleline(&mut self.phone).hint_text(tr!("ui.leaks.phone_hint")).desired_width(300.0));
                let ok = !self.phone.trim().is_empty() && !self.running.contains(&Job::Phone);
                if ui.add_enabled(ok, egui::Button::new(tr!("ui.leaks.check"))).clicked()
                    || (ok && resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)))
                {
                    self.start(Job::Phone, ctx);
                }
                if self.running.contains(&Job::Phone) {
                    ui.spinner();
                }
            });
            note(
                ui,
                if self.config.leakcheck_key.is_empty() { tr!("ui.leaks.phone_note_nokey") } else { tr!("ui.leaks.phone_note_key") },
            );
            egui::CollapsingHeader::new(tr!("ui.leaks.key_title")).id_salt("lc_key").show(ui, |ui| {
                note(ui, tr!("ui.leaks.key_note"));
                ui.horizontal(|ui| {
                    ui.add(egui::TextEdit::singleline(&mut *self.key_input).password(true).desired_width(300.0).hint_text("API key"));
                    if ui.button(tr!("ui.leaks.key_save")).clicked() {
                        self.config.leakcheck_key = self.key_input.trim().to_string();
                        self.config.save();
                        self.status = Some((true, tr!("ui.leaks.key_saved")));
                    }
                    if !self.config.leakcheck_key.is_empty() && ui.button(tr!("ui.leaks.key_remove")).clicked() {
                        self.config.leakcheck_key.clear();
                        self.key_input.clear();
                        self.config.save();
                    }
                });
                ui.hyperlink_to(tr!("ui.leaks.key_get"), "https://leakcheck.io/pricing");
            });
            if let Some(list) = self.results.get(&Job::Phone) {
                ui.add_space(4.0);
                show_list(ui, &list.iter().collect::<Vec<_>>());
            }
        });
        ui.add_space(6.0);

        // Password
        egui::Frame::group(ui.style()).show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(RichText::new(format!("🔑 {}", tr!("ui.leaks.password"))).strong());
            ui.horizontal(|ui| {
                let resp = ui.add(egui::TextEdit::singleline(&mut *self.password).password(true).desired_width(300.0));
                let ok = !self.password.is_empty() && !self.running.contains(&Job::Password);
                if ui.add_enabled(ok, egui::Button::new(tr!("ui.leaks.check"))).clicked()
                    || (ok && resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)))
                {
                    self.start(Job::Password, ctx);
                }
                if self.running.contains(&Job::Password) {
                    ui.spinner();
                }
            });
            note(ui, tr!("ui.leaks.password_note"));
            if let Some(list) = self.results.get(&Job::Password) {
                ui.add_space(4.0);
                show_list(ui, &list.iter().collect::<Vec<_>>());
            }
        });
    }
}

fn about(ui: &mut egui::Ui, icon: &Option<(TextureHandle, Vec2)>, logo: &Option<(TextureHandle, Vec2)>) {
    ui.horizontal(|ui| {
        image(ui, icon, 64.0);
        ui.heading(RichText::new("BoxSentry").size(28.0).strong());
    });
    ui.label(tr!("common.version", v = env!("CARGO_PKG_VERSION")));
    ui.add_space(6.0);
    ui.label(tr!("ui.about.desc"));
    ui.add_space(8.0);
    image(ui, logo, 320.0);
    ui.add_space(4.0);
    ui.hyperlink_to("www.marcosbox.com", "https://www.marcosbox.com");
    ui.hyperlink_to("github.com/marcogiannini/boxsentry", "https://github.com/marcogiannini/boxsentry");
    ui.add_space(10.0);
    ui.label(RichText::new(tr!("ui.about.services")).strong());
    for (name, url) in [
        ("XposedOrNot", "https://xposedornot.com"),
        ("Powered by LeakCheck", "https://leakcheck.io"),
        ("Have I Been Pwned – Pwned Passwords", "https://haveibeenpwned.com/Passwords"),
        ("Shodan InternetDB", "https://internetdb.shodan.io"),
        ("ipify", "https://www.ipify.org"),
    ] {
        ui.hyperlink_to(name, url);
    }
    ui.add_space(10.0);
    note(ui, tr!("ui.about.disclaimer"));
    ui.add_space(6.0);
    note(ui, tr!("ui.about.license"));
}
