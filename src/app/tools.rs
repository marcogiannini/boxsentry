//! Scheda Strumenti.

use super::*;

impl BoxSentryApp {
    /// Sezione Strumenti: controllo di un link, di un file e generatore di password.
    pub(super) fn tools(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let p = pal(ui);
        ui.label(RichText::new(format!("🧰  {}", tr!("nav.tools"))).size(26.0).strong());
        ui.add_space(4.0);
        weak(ui, tr!("tools.intro"));
        ui.add_space(14.0);
        let mut run: Option<Job> = None;

        // Link sospetto.
        card(ui, None, |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new("🔗").size(24.0));
                ui.label(RichText::new(tr!("link.card")).strong().size(17.0));
                info_tip(ui, "tool_link", tr!("link.note"));
            });
            info_tip_text(ui, "tool_link");
            weak(ui, tr!("link.desc"));
            ui.add_space(6.0);
            let resp = ui.add(egui::TextEdit::singleline(&mut self.link).hint_text("https://…").desired_width(f32::INFINITY).margin(Margin::symmetric(8, 6)));
            let ok = checks::link::valid(&self.link) && !self.running.contains(&Job::Link);
            ui.horizontal(|ui| {
                if ui.add_enabled(ok, egui::Button::new(RichText::new(tr!("ui.leaks.check")).strong())).clicked()
                    || (ok && resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)))
                {
                    run = Some(Job::Link);
                }
                if ui
                    .add_enabled(!self.running.contains(&Job::Qr), egui::Button::new(format!("▦  {}", tr!("qr.button"))))
                    .on_hover_text(tr!("qr.hint"))
                    .clicked()
                    && let Some(f) = rfd::FileDialog::new().set_title(tr!("qr.button")).add_filter(tr!("qr.images"), &["png", "jpg", "jpeg", "webp", "bmp", "gif"]).pick_file()
                {
                    self.qr_file = Some(f);
                    run = Some(Job::Qr);
                }
                if self.running.contains(&Job::Link) || self.running.contains(&Job::Qr) {
                    ui.spinner();
                }
            });
        });
        ui.add_space(8.0);
        self.tool_results(ui, Job::Qr);
        self.tool_results(ui, Job::Link);

        // Email sospetta: messaggio originale.
        card(ui, None, |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new("✉").size(24.0));
                ui.label(RichText::new(tr!("headers.card")).strong().size(17.0));
                info_tip(ui, "tool_headers", tr!("headers.how"));
            });
            info_tip_text(ui, "tool_headers");
            weak(ui, tr!("headers.desc"));
            ui.add_space(6.0);
            egui::ScrollArea::vertical().id_salt("headers_text").max_height(180.0).show(ui, |ui| {
                ui.add(
                    egui::TextEdit::multiline(&mut self.headers)
                        .hint_text(tr!("headers.hint"))
                        .font(egui::TextStyle::Monospace)
                        .desired_rows(6)
                        .desired_width(f32::INFINITY)
                        .margin(Margin::symmetric(8, 6)),
                );
            });
            let ok = checks::headers::valid(&self.headers) && !self.running.contains(&Job::Headers);
            ui.horizontal(|ui| {
                if ui.add_enabled(ok, egui::Button::new(RichText::new(tr!("headers.analyze")).strong())).clicked() {
                    run = Some(Job::Headers);
                }
                if !self.headers.is_empty() && ui.button(tr!("headers.clear")).clicked() {
                    self.headers.clear();
                    self.results.remove(&Job::Headers);
                }
                if self.running.contains(&Job::Headers) {
                    ui.spinner();
                }
            });
        });
        ui.add_space(8.0);
        self.tool_results(ui, Job::Headers);

        // Password esportate (CSV).
        card(ui, None, |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new("🔑").size(24.0));
                ui.label(RichText::new(tr!("pwaudit.card")).strong().size(17.0));
                info_tip(ui, "tool_pwaudit", tr!("pwaudit.how"));
            });
            info_tip_text(ui, "tool_pwaudit");
            weak(ui, tr!("pwaudit.desc"));
            ui.add_space(6.0);
            ui.horizontal_wrapped(|ui| {
                let busy = self.running.contains(&Job::PwAudit);
                if ui.add_enabled(!busy, egui::Button::new(RichText::new(tr!("pwaudit.choose")).strong())).clicked()
                    && let Some(f) = rfd::FileDialog::new().set_title(tr!("pwaudit.choose")).add_filter("CSV", &["csv", "txt"]).pick_file()
                {
                    self.pw_csv = Some(f);
                    self.pw_csv_confirm = false;
                    run = Some(Job::PwAudit);
                }
                if busy {
                    ui.spinner();
                }
                if let Some(path) = self.pw_csv.clone()
                    && path.exists()
                    && self.results.contains_key(&Job::PwAudit)
                {
                    if !self.pw_csv_confirm {
                        if ui.button(format!("🗑  {}", tr!("pwaudit.delete.button"))).clicked() {
                            self.pw_csv_confirm = true;
                        }
                    } else {
                        ui.label(RichText::new(tr!("pwaudit.delete.confirm")).color(p.warn));
                        if ui.button(RichText::new(tr!("pwaudit.delete.yes")).color(p.crit).strong()).clicked() {
                            self.status = Some(match std::fs::remove_file(&path) {
                                Ok(()) => (true, tr!("pwaudit.delete.done")),
                                Err(e) => (false, format!("{}: {e}", tr!("pwaudit.delete.failed"))),
                            });
                            self.pw_csv_confirm = false;
                        }
                        if ui.button(tr!("photos.cancel")).clicked() {
                            self.pw_csv_confirm = false;
                        }
                    }
                }
            });
            if let Some(path) = &self.pw_csv {
                weak(ui, path.display().to_string());
            }
        });
        ui.add_space(8.0);
        self.tool_results(ui, Job::PwAudit);

        // Test della VPN.
        card(ui, None, |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new("🛰").size(24.0));
                ui.label(RichText::new(tr!("vpn.card")).strong().size(17.0));
            });
            weak(ui, tr!("vpn.desc"));
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                let busy = self.running.contains(&Job::Vpn);
                if ui.add_enabled(!busy, egui::Button::new(RichText::new(tr!("vpn.run")).strong())).clicked() {
                    run = Some(Job::Vpn);
                }
                if busy {
                    ui.spinner();
                }
            });
        });
        ui.add_space(8.0);
        self.tool_results(ui, Job::Vpn);

        // Documenti sensibili dimenticati.
        card(ui, None, |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new("🗂").size(24.0));
                ui.label(RichText::new(tr!("sensitive.card")).strong().size(17.0));
            });
            weak(ui, tr!("sensitive.desc"));
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                let busy = self.running.contains(&Job::Sensitive);
                if ui.add_enabled(!busy, egui::Button::new(RichText::new(tr!("sensitive.run")).strong())).clicked() {
                    run = Some(Job::Sensitive);
                }
                if busy {
                    ui.spinner();
                }
            });
        });
        ui.add_space(8.0);
        self.tool_results(ui, Job::Sensitive);

        // File scaricato.
        card(ui, None, |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new("📄").size(24.0));
                ui.label(RichText::new(tr!("file.card")).strong().size(17.0));
                info_tip(ui, "tool_file", tr!("file.note"));
            });
            info_tip_text(ui, "tool_file");
            weak(ui, tr!("file.desc"));
            ui.add_space(6.0);
            ui.horizontal_wrapped(|ui| {
                if ui.add_enabled(!self.running.contains(&Job::File), egui::Button::new(RichText::new(format!("📁  {}", tr!("file.choose"))).strong())).clicked()
                    && let Some(f) = rfd::FileDialog::new().set_title(tr!("file.choose")).pick_file()
                {
                    self.file = Some(f);
                    run = Some(Job::File);
                }
                if let Some(f) = &self.file {
                    ui.label(RichText::new(f.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default()).color(p.weak));
                }
                if self.running.contains(&Job::File) {
                    ui.spinner();
                }
            });
        });
        ui.add_space(8.0);
        self.tool_results(ui, Job::File);

        // Generatore di password.
        card(ui, None, |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new("🔑").size(24.0));
                ui.label(RichText::new(tr!("gen.card")).strong().size(17.0));
            });
            weak(ui, tr!("gen.desc"));
            ui.add_space(6.0);
            let mut changed = false;
            ui.horizontal(|ui| {
                changed |= ui.selectable_value(&mut self.pg_phrase, false, tr!("gen.password")).changed();
                changed |= ui.selectable_value(&mut self.pg_phrase, true, tr!("gen.passphrase")).changed();
            });
            ui.horizontal_wrapped(|ui| {
                if self.pg_phrase {
                    changed |= ui.add(egui::Slider::new(&mut self.pg_words, 4..=10).text(tr!("gen.words"))).changed();
                } else {
                    changed |= ui.add(egui::Slider::new(&mut self.pg_len, 12..=64).text(tr!("gen.length"))).changed();
                    changed |= ui.checkbox(&mut self.pg_symbols, tr!("gen.symbols")).changed();
                }
            });
            let again = ui.button(format!("↻  {}", tr!("gen.new"))).clicked();
            if again || changed || self.pg_out.is_empty() {
                *self.pg_out = if self.pg_phrase { checks::passgen::passphrase(self.pg_words, "-") } else { checks::passgen::password(self.pg_len, self.pg_symbols) };
            }
            ui.add_space(4.0);
            ui.horizontal_wrapped(|ui| {
                ui.add(egui::Label::new(RichText::new(self.pg_out.as_str()).monospace().size(17.0).strong()).wrap());
                if ui.button(format!("📋 {}", tr!("common.copy"))).clicked() {
                    ui.ctx().copy_text(self.pg_out.to_string());
                    self.status = Some((true, tr!("gen.copied")));
                }
            });
            let bits = if self.pg_phrase { checks::passgen::passphrase_bits(self.pg_words) } else { checks::passgen::password_bits(self.pg_len, self.pg_symbols) };
            let (txt, color) = if bits >= 80.0 { (tr!("gen.strong", bits = bits as u32), p.ok) } else { (tr!("gen.ok", bits = bits as u32), p.warn) };
            ui.label(RichText::new(txt).color(color));
        });
        if let Some(job) = run {
            self.start(job, ctx);
        }
    }

    /// Risultati di uno strumento (link o file), sotto la sua scheda.
    pub(super) fn tool_results(&mut self, ui: &mut egui::Ui, job: Job) {
        let Some(list) = self.results.get(&job).cloned() else {
            ui.add_space(4.0);
            return;
        };
        let p = pal(ui);
        let mut status = self.status.take();
        for f in &list {
            if f.severity == Severity::Ok {
                card(ui, Some(p.ok), |ui| {
                    ui.label(RichText::new(format!("✓  {}", f.title)).strong().color(p.ok));
                    if !f.detail.is_empty() {
                        weak(ui, f.detail.clone());
                    }
                    for a in &f.advice {
                        weak(ui, format!("• {a}"));
                    }
                });
                ui.add_space(10.0);
            } else {
                finding_card(ui, f, false, &mut status, None);
            }
        }
        self.status = status;
        ui.add_space(6.0);
    }
}
