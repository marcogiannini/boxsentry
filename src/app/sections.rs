//! Pagine delle aree (Sistema, Accesso, Browser, Privacy, Rete) e dispositivi in rete.

use super::*;

impl BoxSentryApp {
    // -----------------------------------------------------------------------
    // Sezioni
    // -----------------------------------------------------------------------

    pub(super) fn section_header(&self, ui: &mut egui::Ui, cat: Category) {
        ui.horizontal(|ui| {
            ui.label(RichText::new(cat_icon(cat)).size(30.0));
            ui.label(RichText::new(cat.label()).size(26.0).strong());
        });
        weak(ui, cat_description(cat));
        ui.add_space(12.0);
    }

    pub(super) fn section(&mut self, ui: &mut egui::Ui, cat: Category, ctx: &egui::Context) {
        let Some(job) = Job::for_category(cat) else { return };
        self.section_header(ui, cat);
        let running = self.running.contains(&job);
        let has = self.results.contains_key(&job);
        ui.horizontal(|ui| {
            let label = if has { tr!("section.rescan") } else { tr!("ui.scan") };
            if ui.add_enabled(!running, egui::Button::new(RichText::new(format!("↻  {label}")).strong())).clicked() {
                self.start(job, ctx);
            }
            if running {
                ui.add(egui::Spinner::new().color(pal(ui).accent));
                weak(ui, tr!("section.running"));
            }
        });
        ui.add_space(12.0);
        if cat == Category::Network {
            self.connection_cards(ui, ctx);
            self.lan_card(ui, ctx);
        }
        if cat == Category::Privacy {
            self.photos_card(ui, ctx);
        }
        let list: Vec<Finding> = self.findings(cat).into_iter().cloned().collect();
        let refs: Vec<&Finding> = list.iter().collect();
        if refs.is_empty() && !running {
            card(ui, None, |ui| weak(ui, tr!("ui.no_results")));
        }
        let mut status = self.status.take();
        let mut ignore = None;
        findings_list(ui, &refs, &format!("{job:?}"), &mut status, &mut ignore);
        self.status = status;
        if let Some(key) = ignore {
            self.set_ignored(key, true);
        }
        // Problemi ignorati: non contano nel punteggio, ma si possono ripristinare.
        let ignored = self.ignored_findings(cat);
        if !ignored.is_empty() {
            let p = pal(ui);
            let mut restore = None;
            card(ui, Some(p.weak), |ui| {
                egui::CollapsingHeader::new(RichText::new(format!("🙈  {}", tr!(crate::i18n::plural("ignore.list", ignored.len()), n = ignored.len()))).strong().color(p.weak))
                    .id_salt(("ignored", cat.key()))
                    .show(ui, |ui| {
                        weak(ui, tr!("ignore.list_desc"));
                        for f in &ignored {
                            ui.horizontal_wrapped(|ui| {
                                pill(ui, &f.severity.label(), p.severity(f.severity));
                                ui.label(&f.title);
                                if ui.small_button(tr!("ignore.restore")).clicked() {
                                    restore = Some(f.ignore_key());
                                }
                            });
                        }
                    });
            });
            ui.add_space(10.0);
            if let Some(key) = restore {
                self.set_ignored(key, false);
            }
        }
    }

    /// Scheda "Dispositivi sulla rete" nella sezione Rete.
    pub(super) fn lan_card(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let p = pal(ui);
        let state = self.lan.lock().map(|s| s.clone()).unwrap_or(LanState::Idle);
        let mut start = false;
        let mut remember: Option<Vec<checks::lan::Device>> = None;
        card(ui, None, |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new("📶").size(24.0));
                ui.label(RichText::new(tr!("lan.title")).strong().size(17.0));
                info_tip(ui, "lan_info", tr!("lan.note"));
            });
            info_tip_text(ui, "lan_info");
            weak(ui, tr!("lan.desc"));
            ui.add_space(6.0);
            match &state {
                LanState::Idle => {
                    if primary_button(ui, &format!("🔍  {}", tr!("lan.search")), true).clicked() {
                        start = true;
                    }
                }
                LanState::Scanning => {
                    ui.horizontal(|ui| {
                        ui.add(egui::Spinner::new().color(p.accent));
                        ui.label(tr!("lan.scanning"));
                    });
                }
                LanState::Done(None) => {
                    ui.label(RichText::new(tr!("lan.no_network")).color(p.warn));
                    if ui.button(format!("↻  {}", tr!("lan.again"))).clicked() {
                        start = true;
                    }
                }
                LanState::Done(Some(list)) => {
                    let new = list.iter().filter(|d| d.new).count();
                    ui.horizontal_wrapped(|ui| {
                        ui.label(RichText::new(tr!(crate::i18n::plural("lan.found", list.len()), n = list.len())).strong());
                        if new > 0 {
                            pill(ui, &tr!(crate::i18n::plural("lan.new_count", new), n = new), p.warn);
                        }
                    });
                    ui.add_space(4.0);
                    egui::Grid::new("lan_grid").num_columns(4).spacing([18.0, 6.0]).striped(true).show(ui, |ui| {
                        for d in list {
                            let icon = if d.is_router {
                                "📡"
                            } else if d.is_me {
                                "💻"
                            } else if d.random_mac {
                                "📱"
                            } else {
                                "🔌"
                            };
                            let mut name = d.name.clone().unwrap_or_else(|| "—".into());
                            if d.is_me {
                                name = format!("{name} ({})", tr!("lan.me"));
                            } else if d.is_router {
                                name = format!("{name} ({})", tr!("lan.router"));
                            }
                            ui.horizontal(|ui| {
                                ui.label(icon);
                                ui.label(RichText::new(name).strong());
                                if d.new {
                                    pill(ui, &tr!("lan.new"), p.warn);
                                }
                            });
                            let vendor = if d.random_mac { tr!("lan.private_mac") } else { d.vendor.clone().unwrap_or_else(|| "—".into()) };
                            ui.label(RichText::new(vendor).color(p.weak));
                            ui.label(&d.ip);
                            ui.label(RichText::new(&d.mac).monospace().color(p.weak));
                            ui.end_row();
                        }
                    });
                    ui.add_space(6.0);
                    weak(ui, tr!("lan.hint"));
                    ui.horizontal_wrapped(|ui| {
                        if new > 0 && ui.button(format!("✓  {}", tr!("lan.remember"))).clicked() {
                            remember = Some(list.clone());
                        }
                        if ui.button(format!("↻  {}", tr!("lan.again"))).clicked() {
                            start = true;
                        }
                    });
                }
            }
        });
        ui.add_space(12.0);
        if let Some(list) = remember {
            checks::lan::remember(&list);
            if let Ok(mut s) = self.lan.lock() {
                *s = LanState::Done(Some(list.into_iter().map(|mut d| {
                    d.new = false;
                    d
                }).collect()));
            }
        }
        if start {
            if let Ok(mut s) = self.lan.lock() {
                *s = LanState::Scanning;
            }
            let (state, ctx) = (self.lan.clone(), ctx.clone());
            thread::spawn(move || {
                let res = checks::lan::scan();
                if let Ok(mut s) = state.lock() {
                    *s = LanState::Done(res);
                }
                ctx.request_repaint();
            });
        }
    }
}
