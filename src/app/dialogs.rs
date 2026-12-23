//! Avviso iniziale e avviso di aggiornamento.

use super::*;

impl BoxSentryApp {
    // -----------------------------------------------------------------------
    // Avviso iniziale e aggiornamenti
    // -----------------------------------------------------------------------

    /// Avviso sul funzionamento della scansione: al primo avvio e su richiesta.
    pub(super) fn disclaimer(&mut self, ctx: &egui::Context) {
        if !self.disclaimer_open {
            return;
        }
        let first_time = self.config.disclaimer_accepted < DISCLAIMER_VERSION;
        egui::Modal::new(egui::Id::unique("boxsentry-disclaimer")).show(ctx, |ui| {
            let p = pal(ui);
            ui.set_max_width(680.0);
            ui.horizontal(|ui| {
                image(ui, &self.icon, 44.0);
                ui.label(RichText::new(tr!("disclaimer.title")).size(21.0).strong());
            });
            ui.add_space(6.0);
            egui::ScrollArea::vertical().max_height(ctx.content_rect().height() * 0.6).show(ui, |ui| {
                weak(ui, tr!("disclaimer.intro"));
                for (icon, head, keys) in [
                    ("💻", "disclaimer.local.title", &["disclaimer.local.1", "disclaimer.local.3", "disclaimer.local.2", "disclaimer.local.4"][..]),
                    (
                        "🌐",
                        "disclaimer.online.title",
                        &["disclaimer.online.ip", "disclaimer.online.versions", "disclaimer.online.email", "disclaimer.online.phone", "disclaimer.online.password", "disclaimer.online.domain", "disclaimer.online.tools", "disclaimer.online.watch", "disclaimer.online.updates"][..],
                    ),
                    ("🔒", "disclaimer.privacy.title", &["disclaimer.privacy.1", "disclaimer.privacy.2"][..]),
                    ("⚠", "disclaimer.limits.title", &["disclaimer.limits.1", "disclaimer.limits.2", "disclaimer.limits.3"][..]),
                ] {
                    ui.add_space(10.0);
                    ui.label(RichText::new(format!("{icon}  {}", rust_i18n::t!(head))).strong().size(16.0).color(p.text));
                    for k in keys {
                        ui.horizontal_wrapped(|ui| {
                            ui.label(RichText::new("•").color(p.accent));
                            ui.label(rust_i18n::t!(*k).to_string());
                        });
                    }
                }
            });
            ui.separator();
            if first_time {
                ui.checkbox(&mut self.disclaimer_ack, tr!("disclaimer.ack"));
                ui.add_space(6.0);
                if primary_button(ui, &tr!("disclaimer.continue"), self.disclaimer_ack).clicked() {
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
    pub(super) fn update_banner_ui(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let p = pal(ui);
        let banner = |ui: &mut egui::Ui, color: Color32, add: &mut dyn FnMut(&mut egui::Ui)| {
            egui::Frame::new()
                .fill(color.gamma_multiply(0.14))
                .stroke(Stroke::new(1.0, color.gamma_multiply(0.6)))
                .corner_radius(CornerRadius::same(10))
                .inner_margin(Margin::symmetric(14, 10))
                .show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    add(ui);
                });
            ui.add_space(10.0);
        };
        let mut action: Option<Release> = None;
        let mut hide = false;
        let mut skip: Option<String> = None;
        let mut notes_open = self.update_notes_open;
        let can = self.install_kind.can_self_update();
        match &self.update {
            UpdateState::Available(r) if self.update_banner => {
                banner(ui, p.info, &mut |ui| {
                    ui.horizontal_wrapped(|ui| {
                        ui.label(RichText::new(format!("🔔  {}", tr!("update.available", new = r.version, current = updater::current_version()))).strong());
                        let label = if can { tr!("update.install") } else { tr!("update.download") };
                        if ui.button(RichText::new(label).strong()).clicked() {
                            action = Some(r.clone());
                        }
                        if ui.button(tr!("update.notes")).clicked() {
                            if r.notes.is_empty() {
                                crate::util::open_path(&r.page);
                            } else {
                                notes_open = !notes_open;
                            }
                        }
                        if ui.button(tr!("update.later")).clicked() {
                            hide = true;
                        }
                        if ui.button(tr!("update.skip")).on_hover_text(tr!("update.skip.hint")).clicked() {
                            skip = Some(r.version.clone());
                        }
                    });
                    if notes_open && !r.notes.is_empty() {
                        ui.add_space(6.0);
                        egui::ScrollArea::vertical().id_salt("update_notes").max_height(220.0).show(ui, |ui| {
                            ui.label(RichText::new(&r.notes).size(13.0));
                        });
                        if ui.link(tr!("update.notes.page")).clicked() {
                            crate::util::open_path(&r.page);
                        }
                    }
                });
            }
            UpdateState::Installing(r, prog) => {
                banner(ui, p.info, &mut |ui| {
                    ui.label(RichText::new(tr!("update.installing", new = r.version)).strong());
                    let stage = match prog.stage() {
                        1 => tr!("update.stage.verify"),
                        2 => tr!("update.stage.install"),
                        3 => tr!("update.stage.retry"),
                        _ => tr!("update.stage.download"),
                    };
                    ui.label(RichText::new(stage).size(12.5));
                    ui.add(egui::ProgressBar::new(prog.fraction()).show_percentage().animate(true));
                });
            }
            UpdateState::Failed(e) if self.update_banner => {
                banner(ui, p.warn, &mut |ui| {
                    ui.horizontal_wrapped(|ui| {
                        ui.label(tr!("update.failed", error = e));
                        if ui.button(tr!("update.download")).clicked() {
                            crate::util::open_path(updater::RELEASES_URL);
                        }
                        if ui.button("✖").clicked() {
                            hide = true;
                        }
                    });
                });
            }
            _ => {}
        }
        self.update_notes_open = notes_open;
        if let Some(v) = skip {
            self.config.skipped_update = v;
            self.config.save();
            hide = true;
        }
        if hide {
            self.update_banner = false;
        }
        if let Some(r) = action {
            self.install_update(r, ctx);
        }
    }
}
