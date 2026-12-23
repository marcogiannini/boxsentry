//! Leak e identità.

use super::*;

impl BoxSentryApp {
    pub(super) fn email_card(&mut self, ui: &mut egui::Ui, run: &mut Option<Job>) {
        card(ui, None, |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new("📧").size(24.0));
                ui.label(RichText::new(tr!("ui.leaks.email")).strong().size(17.0));
                info_tip(ui, "leak_info_1", tr!("ui.leaks.email_note"));
            });
            info_tip_text(ui, "leak_info_1");
            weak(ui, tr!("leaks.email_desc"));
            ui.add_space(6.0);
            let resp = ui.add(egui::TextEdit::singleline(&mut self.email).hint_text(tr!("ui.leaks.email_hint")).desired_width(f32::INFINITY).margin(Margin::symmetric(8, 6)));
            let ok = checks::leaks::valid_email(&self.email) && !self.running.contains(&Job::Email);
            ui.horizontal(|ui| {
                if ui.add_enabled(ok, egui::Button::new(RichText::new(tr!("ui.leaks.check")).strong())).clicked()
                    || (ok && resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)))
                {
                    *run = Some(Job::Email);
                }
                if self.running.contains(&Job::Email) {
                    ui.spinner();
                }
            });
        });
    }

    pub(super) fn phone_card(&mut self, ui: &mut egui::Ui, run: &mut Option<Job>, goto: &mut bool) {
        card(ui, None, |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new("📱").size(24.0));
                ui.label(RichText::new(tr!("ui.leaks.phone")).strong().size(17.0));
                let note = if self.config.leakcheck_key.is_empty() { tr!("ui.leaks.phone_note_nokey") } else { tr!("ui.leaks.phone_note_key") };
                info_tip(ui, "leak_info_2", note);
            });
            info_tip_text(ui, "leak_info_2");
            weak(ui, tr!("leaks.phone_desc"));
            ui.add_space(6.0);
            let resp = ui.add(egui::TextEdit::singleline(&mut self.phone).hint_text(tr!("ui.leaks.phone_hint")).desired_width(f32::INFINITY).margin(Margin::symmetric(8, 6)));
            let ok = !self.phone.trim().is_empty() && !self.running.contains(&Job::Phone);
            ui.horizontal_wrapped(|ui| {
                if ui.add_enabled(ok, egui::Button::new(RichText::new(tr!("ui.leaks.check")).strong())).clicked()
                    || (ok && resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)))
                {
                    *run = Some(Job::Phone);
                }
                if self.running.contains(&Job::Phone) {
                    ui.spinner();
                }
                if self.config.leakcheck_key.is_empty() && ui.link(tr!("leaks.configure_key")).clicked() {
                    *goto = true;
                }
            });
        });
    }

    pub(super) fn password_card(&mut self, ui: &mut egui::Ui, run: &mut Option<Job>) {
        card(ui, None, |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new("🔒").size(24.0));
                ui.label(RichText::new(tr!("ui.leaks.password")).strong().size(17.0));
                info_tip(ui, "leak_info_3", tr!("ui.leaks.password_note"));
            });
            info_tip_text(ui, "leak_info_3");
            weak(ui, tr!("leaks.password_desc"));
            ui.add_space(6.0);
            let resp = ui.add(egui::TextEdit::singleline(&mut *self.password).password(true).desired_width(f32::INFINITY).margin(Margin::symmetric(8, 6)));
            let ok = !self.password.is_empty() && !self.running.contains(&Job::Password);
            ui.horizontal(|ui| {
                if ui.add_enabled(ok, egui::Button::new(RichText::new(tr!("ui.leaks.check")).strong())).clicked()
                    || (ok && resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)))
                {
                    *run = Some(Job::Password);
                }
                if self.running.contains(&Job::Password) {
                    ui.spinner();
                }
            });
        });
    }

    pub(super) fn sender_card(&mut self, ui: &mut egui::Ui, run: &mut Option<Job>) {
        card(ui, None, |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new("🔍").size(24.0));
                ui.label(RichText::new(tr!("ui.leaks.sender")).strong().size(17.0));
                info_tip(ui, "leak_info_4", tr!("ui.leaks.sender_note"));
            });
            info_tip_text(ui, "leak_info_4");
            weak(ui, tr!("leaks.sender_desc"));
            ui.add_space(6.0);
            let resp = ui.add(egui::TextEdit::singleline(&mut self.sender).hint_text(tr!("ui.leaks.sender_hint")).desired_width(f32::INFINITY).margin(Margin::symmetric(8, 6)));
            let ok = checks::sender::valid(&self.sender) && !self.running.contains(&Job::Sender);
            ui.horizontal(|ui| {
                if ui.add_enabled(ok, egui::Button::new(RichText::new(tr!("ui.leaks.check")).strong())).clicked()
                    || (ok && resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)))
                {
                    *run = Some(Job::Sender);
                }
                if self.running.contains(&Job::Sender) {
                    ui.spinner();
                }
            });
        });
    }

    pub(super) fn domain_card(&mut self, ui: &mut egui::Ui, run: &mut Option<Job>) {
        card(ui, None, |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new("✉").size(24.0));
                ui.label(RichText::new(tr!("ui.leaks.domain")).strong().size(17.0));
                info_tip(ui, "leak_info_5", tr!("ui.leaks.domain_note"));
            });
            info_tip_text(ui, "leak_info_5");
            weak(ui, tr!("leaks.domain_desc"));
            ui.add_space(6.0);
            let resp = ui.add(egui::TextEdit::singleline(&mut self.domain).hint_text(tr!("ui.leaks.domain_hint")).desired_width(f32::INFINITY).margin(Margin::symmetric(8, 6)));
            let ok = checks::domain::valid(&self.domain) && !self.running.contains(&Job::Domain);
            ui.horizontal(|ui| {
                if ui.add_enabled(ok, egui::Button::new(RichText::new(tr!("ui.leaks.check")).strong())).clicked()
                    || (ok && resp.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)))
                {
                    *run = Some(Job::Domain);
                }
                if self.running.contains(&Job::Domain) {
                    ui.spinner();
                }
            });
        });
    }

    pub(super) fn leaks(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let p = pal(ui);
        self.section_header(ui, Category::Leaks);
        let wide = ui.available_width() > 860.0;
        let mut run: Option<Job> = None;
        let mut goto_settings = false;
        if wide {
            ui.columns(2, |cols| {
                self.email_card(&mut cols[0], &mut run);
                self.phone_card(&mut cols[1], &mut run, &mut goto_settings);
            });
            ui.add_space(10.0);
            ui.columns(2, |cols| {
                self.password_card(&mut cols[0], &mut run);
                self.sender_card(&mut cols[1], &mut run);
            });
            ui.add_space(10.0);
            self.domain_card(ui, &mut run);
        } else {
            self.email_card(ui, &mut run);
            ui.add_space(10.0);
            self.phone_card(ui, &mut run, &mut goto_settings);
            ui.add_space(10.0);
            self.password_card(ui, &mut run);
            ui.add_space(10.0);
            self.sender_card(ui, &mut run);
            ui.add_space(10.0);
            self.domain_card(ui, &mut run);
        }
        if let Some(j) = run {
            self.start(j, ctx);
        }
        if goto_settings {
            self.tab = Tab::Settings;
        }

        ui.add_space(16.0);
        let mut status = self.status.take();
        for (job, title) in [(Job::Email, tr!("ui.leaks.email")), (Job::Phone, tr!("ui.leaks.phone")), (Job::Password, tr!("ui.leaks.password")), (Job::Sender, tr!("ui.leaks.sender")), (Job::Domain, tr!("ui.leaks.domain"))] {
            let Some(list) = self.results.get(&job).cloned() else { continue };
            ui.label(RichText::new(title).size(18.0).strong());
            ui.add_space(4.0);
            for f in &list {
                if f.severity == Severity::Ok {
                    card(ui, Some(p.ok), |ui| {
                        ui.label(RichText::new(format!("✓  {}", f.title)).strong().color(p.ok));
                        if !f.detail.is_empty() {
                            weak(ui, f.detail.clone());
                        }
                    });
                    ui.add_space(10.0);
                } else {
                    finding_card(ui, f, false, &mut status, None);
                }
            }
        }
        self.status = status;
        ui.add_space(16.0);
        self.accounts_card(ui);
    }

    /// Lista di controllo della sicurezza degli account (spunte salvate nelle impostazioni).
    pub(super) fn accounts_card(&mut self, ui: &mut egui::Ui) {
        let p = pal(ui);
        let done = crate::accounts::SERVICES.iter().flat_map(|s| s.items.iter().map(move |i| crate::accounts::key(s.id, i))).filter(|k| self.config.account_checks.contains(k)).count();
        let total = crate::accounts::total();
        let mut changed = false;
        card(ui, None, |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new("🛡").size(24.0));
                ui.label(RichText::new(tr!("accounts.card")).strong().size(17.0));
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let color = if done == total { p.ok } else { p.weak };
                    ui.label(RichText::new(tr!("accounts.progress", done = done, total = total)).color(color).strong());
                });
            });
            weak(ui, tr!("accounts.desc"));
            ui.add(egui::ProgressBar::new(done as f32 / total.max(1) as f32).desired_height(6.0));
            ui.add_space(4.0);
            let label = if self.accounts_open { format!("▾  {}", tr!("accounts.hide")) } else { format!("▸  {}", tr!("accounts.show")) };
            if ui.button(label).clicked() {
                self.accounts_open = !self.accounts_open;
            }
            if !self.accounts_open {
                return;
            }
            for s in crate::accounts::SERVICES {
                ui.add_space(8.0);
                let n_done = s.items.iter().filter(|i| self.config.account_checks.contains(&crate::accounts::key(s.id, i))).count();
                ui.horizontal(|ui| {
                    let mark = if n_done == s.items.len() { RichText::new("✓").color(p.ok).strong() } else { RichText::new(format!("{n_done}/{}", s.items.len())).color(p.weak) };
                    ui.label(mark);
                    ui.label(RichText::new(s.name).strong().size(15.5));
                    if let Some(url) = s.url {
                        ui.hyperlink_to(format!("{}  ↗", tr!("accounts.open")), url);
                    }
                });
                let hint = format!("accounts.{}.where", s.id);
                let hint_text = tr!(hint.as_str());
                if hint_text != hint {
                    weak(ui, hint_text);
                }
                for item in s.items {
                    let k = crate::accounts::key(s.id, item);
                    let mut on = self.config.account_checks.contains(&k);
                    let item_key = format!("accounts.item.{item}");
                    if ui.checkbox(&mut on, tr!(item_key.as_str())).changed() {
                        if on {
                            self.config.account_checks.push(k);
                        } else {
                            self.config.account_checks.retain(|x| *x != k);
                        }
                        changed = true;
                    }
                }
            }
        });
        if changed {
            self.config.save();
        }
    }
}
