//! Panoramica.

use super::*;

impl BoxSentryApp {
    // -----------------------------------------------------------------------
    // Home
    // -----------------------------------------------------------------------

    pub(super) fn home(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let p = pal(ui);
        ui.label(RichText::new(tr!("home.title")).size(26.0).strong());
        weak(ui, tr!("home.subtitle"));
        ui.add_space(14.0);

        let all: Vec<Finding> = self.all_findings().into_iter().cloned().collect();
        let refs: Vec<&Finding> = all.iter().collect();
        let scanned = SCAN_JOBS.iter().any(|j| self.results.contains_key(j)) || !all.is_empty();
        let busy = self.scan_busy();
        // Durante la scansione il punteggio sarebbe parziale: lo mostriamo solo alla fine.
        let sc = (scanned && !busy).then(|| score(&refs));
        let grade = match sc {
            Some(s) if s >= 85 => tr!("report.grade.good"),
            Some(s) if s >= 60 => tr!("report.grade.fair"),
            Some(_) => tr!("report.grade.poor"),
            None => String::new(),
        };
        let count = |s: Severity| all.iter().filter(|f| f.severity == s).count();
        let counts = [
            (count(Severity::Critical), tr!(crate::i18n::plural("count.crit", count(Severity::Critical)), n = count(Severity::Critical)), p.crit),
            (count(Severity::Warning), tr!(crate::i18n::plural("count.warn", count(Severity::Warning)), n = count(Severity::Warning)), p.warn),
            (count(Severity::Info), tr!(crate::i18n::plural("count.info", count(Severity::Info)), n = count(Severity::Info)), p.info),
            (count(Severity::Ok), tr!(crate::i18n::plural("count.ok", count(Severity::Ok)), n = count(Severity::Ok)), p.ok),
        ];
        let mut start = false;
        let mut export = false;

        card(ui, None, |ui| {
            ui.horizontal(|ui| {
                style::score_ring(ui, 160.0, sc, &tr!("home.out_of"), &grade);
                ui.add_space(20.0);
                ui.vertical(|ui| {
                    ui.add_space(10.0);
                    if busy {
                        ui.label(RichText::new(tr!("ui.scanning")).strong().size(18.0));
                        ui.add_space(6.0);
                        for job in SCAN_JOBS {
                            let c = job.category();
                            ui.horizontal(|ui| {
                                if self.running.contains(&job) {
                                    ui.add(egui::Spinner::new().size(16.0).color(p.accent));
                                } else {
                                    ui.label(RichText::new("✓").strong().color(p.ok));
                                }
                                ui.label(format!("{}  {}", cat_icon(c), c.label()));
                            });
                        }
                    } else {
                        let label = if scanned { tr!("home.rescan") } else { tr!("home.start") };
                        if primary_button(ui, &format!("▶  {label}"), true).clicked() {
                            start = true;
                        }
                        ui.add_space(6.0);
                        if let Some(t) = &self.last_scan {
                            weak(ui, tr!("home.last_scan", time = t));
                        } else {
                            weak(ui, tr!("home.duration"));
                        }
                        if scanned {
                            ui.add_space(8.0);
                            ui.horizontal_wrapped(|ui| {
                                for (n, text, color) in &counts {
                                    if *n > 0 {
                                        pill(ui, text, *color);
                                    }
                                }
                            });
                            ui.add_space(8.0);
                            if ui.button(tr!("ui.report.export")).on_hover_text(tr!("ui.report.hint")).clicked() {
                                export = true;
                            }
                        }
                    }
                });
            });
        });
        if start {
            self.start_full_scan(ctx);
        }
        if export {
            self.export_report();
        }
        ui.add_space(14.0);

        if !self.config.welcome_done {
            self.welcome_card(ui, ctx, scanned && !busy, &all);
            ui.add_space(14.0);
        }

        // Le cose più importanti da sistemare, subito sotto il punteggio.
        let mut top = self.top_priorities(ui, &all);
        if let Some(c) = top.take() {
            self.tab = Tab::Section(c);
        }

        // Le quattro aree controllate.
        let mut go: Option<Category> = None;
        let cats: Vec<(Category, String, Color32)> = Category::ALL
            .iter()
            .map(|c| {
                let (s, col) = cat_status(&self.findings(*c), self.is_running(*c), *c, &p);
                (*c, s, col)
            })
            .collect();
        // Sei aree: tre schede per riga se c'è spazio, altrimenti due. Il testo di stato ha
        // sempre spazio per due righe, così le schede restano alte uguali.
        let ncols = if ui.available_width() >= 900.0 { 3 } else { 2 };
        let lines = 2.0;
        let status_h = ui.text_style_height(&egui::TextStyle::Body) * lines + 2.0;
        ui.columns(ncols, |cols| {
            for (i, (cat, status, color)) in cats.iter().enumerate() {
                let ui = &mut cols[i % ncols];
                let resp = card(ui, Some(*color), |ui| {
                    ui.horizontal_top(|ui| {
                        ui.label(RichText::new(cat_icon(*cat)).size(28.0));
                        // Il testo va a capo invece di uscire dalla scheda; a destra resta
                        // lo spazio per la freccia, disegnata dopo.
                        let text_w = (ui.available_width() - 22.0).max(60.0);
                        ui.vertical(|ui| {
                            ui.set_max_width(text_w);
                            ui.set_min_width(text_w);
                            ui.add(egui::Label::new(RichText::new(cat.label()).strong().size(17.0)).wrap());
                            ui.scope(|ui| {
                                ui.set_min_height(status_h);
                                ui.add(egui::Label::new(RichText::new(status).color(*color)).wrap());
                            });
                        });
                    });
                    // Tutta la larghezza della scheda: la freccia va sul bordo destro.
                    let r = egui::Rect::from_min_max(ui.min_rect().min, egui::pos2(ui.max_rect().right(), ui.min_rect().bottom()));
                    ui.painter().text(
                        egui::pos2(r.right() - 4.0, r.center().y),
                        egui::Align2::RIGHT_CENTER,
                        "›",
                        egui::FontId::proportional(26.0),
                        p.weak,
                    );
                    ui.interact(r, ui.scope_id().with(("open", i)), egui::Sense::click())
                });
                if resp.on_hover_cursor(egui::CursorIcon::PointingHand).clicked() {
                    go = Some(*cat);
                }
                ui.add_space(10.0);
            }
        });
        if let Some(c) = go {
            self.tab = Tab::Section(c);
        }
        if !busy {
            ui.add_space(4.0);
            self.history_card(ui);
        }

        if scanned && !busy && !all.iter().any(|f| f.severity >= Severity::Warning) {
            ui.add_space(8.0);
            card(ui, Some(p.ok), |ui| {
                ui.label(RichText::new(tr!("report.nothing")).strong().size(16.0).color(p.ok));
            });
        }
    }

    /// Le tre cose più importanti da sistemare (le più gravi), con il pulsante per aprire la
    /// sezione. Restituisce la sezione da aprire.
    fn top_priorities(&mut self, ui: &mut egui::Ui, all: &[Finding]) -> Option<Category> {
        let problems: Vec<&Finding> = all.iter().filter(|f| f.severity >= Severity::Warning).take(3).collect();
        if problems.is_empty() || self.scan_busy() {
            return None;
        }
        let rest = all.iter().filter(|f| f.severity >= Severity::Warning).count() - problems.len();
        ui.label(RichText::new(tr!("home.priorities")).size(19.0).strong());
        weak(ui, tr!("home.priorities.desc"));
        ui.add_space(6.0);
        let mut status = self.status.take();
        let mut ignore = None;
        let mut go = None;
        for f in problems {
            finding_card(ui, f, true, &mut status, Some(&mut ignore));
            ui.add_space(-6.0);
            if ui.small_button(format!("{}  {} ›", cat_icon(f.category), tr!("home.priorities.open", area = f.category.label()))).clicked() {
                go = Some(f.category);
            }
            ui.add_space(10.0);
        }
        if rest > 0 {
            weak(ui, tr!(crate::i18n::plural("home.priorities.more", rest), n = rest));
        }
        ui.add_space(14.0);
        self.status = status;
        if let Some(key) = ignore {
            self.set_ignored(key, true);
        }
        go
    }

    /// Guida della prima apertura: tre passi, ognuno con la spunta quando è fatto.
    fn welcome_card(&mut self, ui: &mut egui::Ui, ctx: &egui::Context, scanned: bool, all: &[Finding]) {
        let p = pal(ui);
        let auto_on = Freq::parse(&self.config.auto_scan) != Freq::Off;
        let serious = all.iter().filter(|f| f.severity == Severity::Critical).count();
        let steps = [
            (scanned, tr!("welcome.step1"), tr!("welcome.step1.desc")),
            (scanned && serious == 0, tr!("welcome.step2"), tr!("welcome.step2.desc")),
            (auto_on, tr!("welcome.step3"), tr!("welcome.step3.desc")),
        ];
        let mut scan = false;
        let mut auto = false;
        let mut close = false;
        card(ui, Some(p.accent), |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new(tr!("welcome.title")).strong().size(18.0));
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.small_button(tr!("welcome.close")).clicked() {
                        close = true;
                    }
                });
            });
            weak(ui, tr!("welcome.desc"));
            ui.add_space(8.0);
            for (i, (done, title, desc)) in steps.iter().enumerate() {
                ui.horizontal(|ui| {
                    let mark = if *done { RichText::new("✓").strong().color(p.ok).size(18.0) } else { RichText::new(format!("{}", i + 1)).strong().color(p.accent).size(18.0) };
                    ui.add_sized([20.0, 22.0], egui::Label::new(mark));
                    ui.vertical(|ui| {
                        ui.label(RichText::new(title).strong());
                        weak(ui, desc.clone());
                        if !*done && i == 0 && !self.scan_busy() && ui.button(format!("▶  {}", tr!("home.start"))).clicked() {
                            scan = true;
                        }
                        if !*done && i == 2 && ui.button(tr!("welcome.step3.button")).clicked() {
                            auto = true;
                        }
                    });
                });
                ui.add_space(6.0);
            }
            if steps.iter().all(|(d, _, _)| *d) {
                ui.label(RichText::new(tr!("welcome.done")).strong().color(p.ok));
            }
        });
        if scan {
            self.start_full_scan(ctx);
        }
        if auto {
            self.set_auto_scan(Freq::Weekly);
        }
        if close {
            self.config.welcome_done = true;
            self.config.save();
        }
    }
}
