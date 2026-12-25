//! Impostazioni e informazioni.

use super::*;

impl BoxSentryApp {
    // -----------------------------------------------------------------------
    // Impostazioni e informazioni
    // -----------------------------------------------------------------------

    pub(super) fn settings(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let p = pal(ui);
        ui.horizontal(|ui| {
            ui.label(RichText::new("⚙").size(30.0));
            ui.label(RichText::new(tr!("nav.settings")).size(26.0).strong());
        });
        ui.add_space(12.0);

        // Aspetto: tema e lingua.
        let mut new_theme: Option<Theme> = None;
        let mut new_lang: Option<Option<String>> = None;
        card(ui, None, |ui| {
            ui.label(RichText::new(tr!("settings.appearance")).strong().size(17.0));
            ui.add_space(6.0);
            ui.label(tr!("ui.theme.label"));
            ui.horizontal_wrapped(|ui| {
                for (theme, label) in [
                    (Theme::Light, format!("☀  {}", tr!("ui.theme.light"))),
                    (Theme::Dark, format!("🌙  {}", tr!("ui.theme.dark"))),
                    (Theme::System, format!("💻  {}", tr!("ui.theme.system"))),
                ] {
                    if ui.add(egui::Button::selectable(self.config.theme == theme, label).min_size(Vec2::new(150.0, 34.0))).clicked() {
                        new_theme = Some(theme);
                    }
                }
            });
            ui.add_space(10.0);
            ui.label(tr!("ui.lang.label"));
            let current = self.config.language.clone();
            let selected_text = match &current {
                None => tr!("ui.lang.auto"),
                Some(c) => i18n::LANGUAGES.iter().find(|(code, _)| code == c).map(|(_, n)| n.to_string()).unwrap_or_default(),
            };
            egui::ComboBox::from_id_salt("lang").selected_text(selected_text).width(260.0).show_ui(ui, |ui| {
                if ui.selectable_label(current.is_none(), tr!("ui.lang.auto")).clicked() {
                    new_lang = Some(None);
                }
                for (code, name) in i18n::LANGUAGES {
                    if ui.selectable_label(current.as_deref() == Some(*code), *name).clicked() {
                        new_lang = Some(Some(code.to_string()));
                    }
                }
            });
            if new_lang.as_ref() == Some(&current) {
                new_lang = None;
            }
        });
        if let Some(t) = new_theme {
            self.set_theme(t, ctx);
        }
        if let Some(l) = new_lang {
            self.change_language(l, ctx);
        }
        ui.add_space(12.0);

        // Aggiornamenti.
        let mut install: Option<Release> = None;
        let mut check = false;
        card(ui, None, |ui| {
            ui.label(RichText::new(tr!("update.section")).strong().size(17.0));
            ui.add_space(4.0);
            ui.label(tr!("common.version", v = updater::current_version()));
            if self.install_kind == InstallKind::MicrosoftStore {
                weak(ui, tr!("update.store"));
                return;
            }
            if ui.checkbox(&mut self.config.check_updates, tr!("update.auto_check")).changed() {
                self.config.save();
            }
            ui.horizontal_wrapped(|ui| {
                let busy = matches!(self.update, UpdateState::Checking | UpdateState::Installing(..));
                if ui.add_enabled(!busy, egui::Button::new(tr!("update.check_now"))).clicked() {
                    check = true;
                }
                match &self.update {
                    UpdateState::Checking => {
                        ui.spinner();
                    }
                    UpdateState::UpToDate => {
                        ui.label(RichText::new(format!("✓ {}", tr!("update.uptodate"))).color(p.ok));
                    }
                    UpdateState::Available(r) => {
                        ui.label(RichText::new(tr!("update.available_short", new = r.version)).color(p.info));
                        if ui.button(RichText::new(tr!("update.install")).strong()).clicked() {
                            install = Some(r.clone());
                        }
                    }
                    UpdateState::Failed(e) => {
                        ui.label(RichText::new(tr!("update.failed", error = e)).color(p.warn));
                    }
                    _ => {}
                }
            });
            weak(ui, tr!("update.how"));
        });
        if check {
            self.check_updates(ctx, true);
        }
        if let Some(r) = install {
            self.install_update(r, ctx);
        }
        ui.add_space(12.0);

        // Scansione automatica e storico.
        let current = Freq::parse(&self.config.auto_scan);
        let mut set: Option<Freq> = None;
        let mut clear = false;
        card(ui, None, |ui| {
            ui.label(RichText::new(tr!("auto.title")).strong().size(17.0));
            weak(ui, tr!("auto.desc"));
            ui.add_space(6.0);
            ui.horizontal_wrapped(|ui| {
                for (freq, label) in [(Freq::Off, tr!("auto.off")), (Freq::Daily, tr!("auto.daily")), (Freq::Weekly, tr!("auto.weekly"))] {
                    if ui.add(egui::Button::selectable(current == freq, label).min_size(Vec2::new(150.0, 34.0))).clicked() && current != freq {
                        set = Some(freq);
                    }
                }
            });
            ui.add_space(4.0);
            weak(ui, tr!(if cfg!(windows) { "auto.how_win" } else if cfg!(target_os = "macos") { "auto.how_mac" } else { "auto.how_linux" }));
            // Cosa controllare in più durante la scansione automatica.
            ui.add_space(8.0);
            ui.label(RichText::new(tr!("watch.title")).strong());
            ui.horizontal_wrapped(|ui| {
                if ui.checkbox(&mut self.config.watch_devices, tr!("watch.devices")).changed() {
                    self.config.save();
                }
                if ui.small_button(tr!("watch.forget")).on_hover_text(tr!("watch.forget_hint")).clicked() {
                    checks::lan::forget_all();
                    self.status = Some((true, tr!("watch.forgotten")));
                }
            });
            weak(ui, tr!("watch.emails_desc"));
            ui.horizontal(|ui| {
                ui.add(egui::TextEdit::singleline(&mut self.watch_email).hint_text("nome@esempio.it").desired_width(260.0));
                let e = self.watch_email.trim().to_lowercase();
                let ok = checks::leaks::valid_email(&e) && !self.config.watch_emails.contains(&e);
                if ui.add_enabled(ok, egui::Button::new(tr!("watch.add"))).clicked() {
                    self.config.watch_emails.push(e);
                    self.config.save();
                    self.watch_email.clear();
                }
            });
            let mut remove = None;
            for (i, e) in self.config.watch_emails.iter().enumerate() {
                ui.horizontal(|ui| {
                    ui.label(format!("✉  {e}"));
                    if ui.small_button("✕").on_hover_text(tr!("watch.remove")).clicked() {
                        remove = Some(i);
                    }
                });
            }
            if let Some(i) = remove {
                self.config.watch_emails.remove(i);
                self.config.save();
            }
            if let Some(last) = self.history.iter().rev().find(|e| e.auto) {
                ui.add_space(4.0);
                ui.label(tr!("auto.last", date = last.date_local(), score = last.score));
            }
            ui.add_space(10.0);
            ui.label(RichText::new(tr!("history.title")).strong());
            ui.horizontal_wrapped(|ui| {
                weak(ui, tr!(crate::i18n::plural("history.count", self.history.len()), n = self.history.len()));
                if !self.history.is_empty() && ui.button(tr!("history.clear")).clicked() {
                    clear = true;
                }
            });
        });
        if let Some(f) = set {
            self.set_auto_scan(f);
        }
        if clear {
            history::clear();
            crate::inventory::clear();
            self.history.clear();
        }
        ui.add_space(12.0);

        // Chiave LeakCheck.
        card(ui, None, |ui| {
            ui.label(RichText::new(tr!("ui.leaks.key_title")).strong().size(17.0));
            weak(ui, tr!("ui.leaks.key_note"));
            ui.add_space(4.0);
            ui.horizontal_wrapped(|ui| {
                ui.add(egui::TextEdit::singleline(&mut *self.key_input).password(true).desired_width(320.0).hint_text("API key").margin(Margin::symmetric(8, 6)));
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
        ui.add_space(12.0);

        // Privacy.
        card(ui, None, |ui| {
            ui.label(RichText::new(tr!("settings.privacy")).strong().size(17.0));
            weak(ui, tr!("disclaimer.privacy.1"));
            ui.add_space(4.0);
            if ui.button(format!("ℹ  {}", tr!("disclaimer.open"))).clicked() {
                self.disclaimer_open = true;
            }
        });
    }

    pub(super) fn about(&mut self, ui: &mut egui::Ui) {
        let p = pal(ui);
        let logo = self.logo(ui).clone();
        card(ui, None, |ui| {
            ui.horizontal(|ui| {
                image(ui, &self.icon, 72.0);
                ui.vertical(|ui| {
                    ui.label(RichText::new("BoxSentry").size(30.0).strong());
                    ui.label(RichText::new(tr!("common.version", v = updater::current_version())).color(p.weak));
                });
            });
            ui.add_space(6.0);
            ui.label(tr!("ui.about.desc"));
            ui.add_space(10.0);
            image(ui, &logo, 300.0);
            ui.add_space(4.0);
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing.x = 0.0;
                ui.label(format!("{} ", tr!("ui.about.by")));
                ui.label(RichText::new(AUTHOR).strong());
                ui.label(" · Marco's Box");
            });
            ui.horizontal_wrapped(|ui| {
                ui.hyperlink_to(format!("✉ {CONTACT_EMAIL}"), format!("mailto:{CONTACT_EMAIL}"));
                ui.label("·");
                ui.hyperlink_to("🌐 www.marcosbox.com", "https://www.marcosbox.com");
                ui.label("·");
                ui.hyperlink_to("GitHub", "https://github.com/marcogiannini/boxsentry");
            });
        });
        ui.add_space(12.0);
        card(ui, Some(p.accent), |ui| {
            ui.label(RichText::new(format!("♥  {}", tr!("support.title"))).strong().size(17.0));
            ui.add_space(4.0);
            ui.label(tr!("support.desc"));
            ui.add_space(8.0);
            if style::primary_button(ui, &format!("☕  {}", tr!("support.cta")), true).clicked() {
                crate::util::open_path(KOFI_URL);
            }
        });
        ui.add_space(12.0);
        card(ui, None, |ui| {
            ui.label(RichText::new(tr!("ui.about.services")).strong().size(17.0));
            ui.add_space(4.0);
            for (name, url) in [
                ("XposedOrNot", "https://xposedornot.com"),
                ("Powered by LeakCheck", "https://leakcheck.io"),
                ("Have I Been Pwned – Pwned Passwords", "https://haveibeenpwned.com/Passwords"),
                ("Shodan InternetDB", "https://internetdb.shodan.io"),
                ("ipify", "https://www.ipify.org"),
            ] {
                ui.hyperlink_to(name, url);
            }
        });
        ui.add_space(12.0);
        let mut open = false;
        card(ui, None, |ui| {
            weak(ui, tr!("ui.about.disclaimer"));
            ui.add_space(4.0);
            weak(ui, tr!("ui.about.license"));
            ui.add_space(6.0);
            open = ui.button(format!("ℹ  {}", tr!("disclaimer.open"))).clicked();
        });
        if open {
            self.disclaimer_open = true;
        }
    }
}
