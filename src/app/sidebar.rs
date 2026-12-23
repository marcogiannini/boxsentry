//! Barra laterale.

use super::*;

impl BoxSentryApp {
    pub(super) fn sidebar(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let p = pal(ui);
        ui.horizontal(|ui| {
            image(ui, &self.icon, 36.0);
            ui.vertical(|ui| {
                ui.label(RichText::new("BoxSentry").strong().size(19.0));
                ui.label(RichText::new(tr!("ui.tagline")).size(12.0).color(p.weak));
            });
        });
        ui.add_space(18.0);

        let total: usize = Category::ALL.iter().map(|c| self.problems(*c)).sum();
        let badge = |n: usize, cat: Option<Category>, me: &Self| -> Option<(usize, Color32)> {
            if n == 0 {
                return None;
            }
            let crit = match cat {
                Some(c) => me.findings(c).iter().any(|f| f.severity == Severity::Critical),
                None => me.all_findings().iter().any(|f| f.severity == Severity::Critical),
            };
            Some((n, if crit { p.crit } else { p.warn }))
        };
        if style::nav_item(ui, self.tab == Tab::Home, "🏠", &tr!("ui.tab.overview"), badge(total, None, self), self.scan_busy()).clicked() {
            self.tab = Tab::Home;
        }
        for cat in Category::ALL {
            let b = badge(self.problems(cat), Some(cat), self);
            if style::nav_item(ui, self.tab == Tab::Section(cat), cat_icon(cat), &cat.label(), b, self.is_running(cat)).clicked() {
                self.tab = Tab::Section(cat);
            }
        }
        ui.add_space(8.0);
        ui.separator();
        ui.add_space(8.0);
        if style::nav_item(ui, self.tab == Tab::Tools, "🧰", &tr!("nav.tools"), None, self.running.contains(&Job::Link) || self.running.contains(&Job::File) || self.running.contains(&Job::Qr) || self.running.contains(&Job::Headers) || self.running.contains(&Job::PwAudit) || self.running.contains(&Job::Vpn) || self.running.contains(&Job::Sensitive)).clicked() {
            self.tab = Tab::Tools;
        }
        let upd = matches!(self.update, UpdateState::Available(_)).then_some((1, p.info));
        if style::nav_item(ui, self.tab == Tab::Settings, "⚙", &tr!("nav.settings"), upd, false).clicked() {
            self.tab = Tab::Settings;
        }
        if style::nav_item(ui, self.tab == Tab::About, "ℹ", &tr!("ui.tab.about"), None, false).clicked() {
            self.tab = Tab::About;
        }

        ui.with_layout(egui::Layout::bottom_up(egui::Align::Min), |ui| {
            ui.add_space(4.0);
            ui.label(RichText::new(format!("v{}", updater::current_version())).size(12.0).color(p.weak));
            let logo = self.logo(ui).clone();
            // Con la finestra bassa il logo lascerebbe poco spazio alle voci del menu.
            let room = ui.available_height() > 120.0;
            if let Some(r) = image(ui, &if room { logo } else { None }, 180.0) {
                let r = r.interact(egui::Sense::click()).on_hover_cursor(egui::CursorIcon::PointingHand);
                if r.on_hover_text("www.marcosbox.com").clicked() {
                    crate::util::open_path("https://www.marcosbox.com");
                }
            }
            ui.add_space(6.0);
            // Cambio rapido del tema.
            let dark = ui.visuals().dark_mode;
            let (icon, tip, next) = if dark { ("☀", tr!("ui.theme.light"), Theme::Light) } else { ("🌙", tr!("ui.theme.dark"), Theme::Dark) };
            if ui.add(egui::Button::new(RichText::new(format!("{icon}  {tip}")).size(13.5)).min_size(Vec2::new(ui.available_width(), 30.0))).clicked() {
                self.set_theme(next, ctx);
            }
            ui.add_space(4.0);
            let support = egui::Button::new(RichText::new(format!("♥  {}", tr!("support.button"))).size(13.5).color(p.accent))
                .min_size(Vec2::new(ui.available_width(), 30.0));
            if ui.add(support).on_hover_text(tr!("support.hover")).clicked() {
                crate::util::open_path(KOFI_URL);
            }
        });
    }
}
