//! Storico, foto con la posizione e schede della connessione.

use super::*;

impl BoxSentryApp {
    /// Andamento: confronto con la scansione precedente e grafico dei punteggi.
    pub(super) fn history_card(&mut self, ui: &mut egui::Ui) {
        let Some(last) = self.history.last().cloned() else { return };
        let p = pal(ui);
        card(ui, None, |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new("📈").size(22.0));
                ui.label(RichText::new(tr!("history.trend")).strong().size(17.0));
            });
            let prev = self.history.len().checked_sub(2).and_then(|i| self.history.get(i)).cloned();
            let Some(prev) = prev else {
                weak(ui, tr!("history.first", date = last.date_local(), score = last.score));
                return;
            };
            let delta = last.score as i64 - prev.score as i64;
            let (text, color) = match delta {
                d if d > 0 => (tr!("history.better", n = d), p.ok),
                d if d < 0 => (tr!("history.worse", n = -d), p.crit),
                _ => (tr!("history.same"), p.weak),
            };
            ui.horizontal_wrapped(|ui| {
                ui.label(tr!("history.compare", date = prev.date_local()));
                ui.label(RichText::new(text).strong().color(color));
            });
            // Grafico dei punteggi delle ultime scansioni.
            let scores: Vec<u32> = self.history.iter().rev().take(20).rev().map(|e| e.score).collect();
            if scores.len() >= 2 {
                let (rect, _) = ui.allocate_exact_size(Vec2::new(ui.available_width().min(520.0), 54.0), egui::Sense::hover());
                let painter = ui.painter_at(rect);
                painter.line_segment([rect.left_bottom(), rect.right_bottom()], Stroke::new(1.0, p.card_border));
                let pts: Vec<egui::Pos2> = scores
                    .iter()
                    .enumerate()
                    .map(|(i, s)| egui::pos2(rect.left() + rect.width() * i as f32 / (scores.len() - 1) as f32, rect.bottom() - 4.0 - (rect.height() - 8.0) * *s as f32 / 100.0))
                    .collect();
                painter.add(egui::Shape::line(pts.clone(), Stroke::new(2.0, p.accent)));
                for pt in pts {
                    painter.circle_filled(pt, 3.0, p.accent);
                }
            }
            let (resolved, new) = history::diff(&prev, &last);
            if !resolved.is_empty() || !new.is_empty() {
                ui.horizontal_wrapped(|ui| {
                    if !resolved.is_empty() {
                        pill(ui, &tr!(crate::i18n::plural("history.resolved", resolved.len()), n = resolved.len()), p.ok);
                    }
                    if !new.is_empty() {
                        pill(ui, &tr!(crate::i18n::plural("history.new", new.len()), n = new.len()), p.warn);
                    }
                });
                egui::CollapsingHeader::new(tr!("history.details")).id_salt("history_details").show(ui, |ui| {
                    for r in &resolved {
                        ui.horizontal_wrapped(|ui| {
                            ui.label(RichText::new("✓").color(p.ok));
                            ui.label(r);
                        });
                    }
                    for n in &new {
                        ui.horizontal_wrapped(|ui| {
                            ui.label(RichText::new("＋").color(p.warn));
                            ui.label(n);
                        });
                    }
                });
            }
        });
        ui.add_space(14.0);
    }

    /// Scheda "Foto con la posizione" nella sezione Privacy.
    pub(super) fn photos_card(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let p = pal(ui);
        let state = self.photos.lock().map(|s| s.clone()).unwrap_or(PhotoState::Idle);
        let mut scan = false;
        let mut remove: Option<Vec<checks::photos::PhotoGps>> = None;
        card(ui, None, |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new("📍").size(24.0));
                ui.label(RichText::new(tr!("photos.title")).strong().size(17.0));
                info_tip(ui, "photos_info", tr!("photos.note"));
            });
            info_tip_text(ui, "photos_info");
            weak(ui, tr!("photos.desc"));
            ui.add_space(6.0);
            let idle = !matches!(state, PhotoState::Scanning | PhotoState::Removing(_));
            ui.horizontal_wrapped(|ui| {
                let folder = self.photo_folder.as_ref().map(|f| f.display().to_string()).unwrap_or_else(|| "-".into());
                ui.label(tr!("photos.folder", path = folder));
                if ui.add_enabled(idle, egui::Button::new(format!("📁  {}", tr!("photos.change")))).clicked()
                    && let Some(dir) = rfd::FileDialog::new().set_title(tr!("photos.change")).pick_folder()
                {
                    self.photo_folder = Some(dir);
                    if let Ok(mut s) = self.photos.lock() {
                        *s = PhotoState::Idle;
                    }
                }
            });
            ui.add_space(6.0);
            match &state {
                PhotoState::Idle => {
                    if primary_button(ui, &format!("🔍  {}", tr!("photos.search")), self.photo_folder.is_some()).clicked() {
                        scan = true;
                    }
                }
                PhotoState::Scanning => {
                    ui.horizontal(|ui| {
                        ui.add(egui::Spinner::new().color(p.accent));
                        ui.label(tr!("photos.scanning", n = self.photo_progress.load(Ordering::Relaxed)));
                        if ui.button(tr!("photos.stop")).clicked() {
                            self.photo_cancel.store(true, Ordering::Relaxed);
                        }
                    });
                }
                PhotoState::Done(res) => {
                    if res.found.is_empty() {
                        ui.label(RichText::new(format!("✓  {}", tr!("photos.none", n = res.scanned))).strong().color(p.ok));
                    } else {
                        ui.label(RichText::new(tr!(crate::i18n::plural("photos.found", res.found.len()), n = res.found.len(), total = res.scanned)).strong().color(p.warn));
                        let base = self.photo_folder.clone().unwrap_or_default();
                        egui::CollapsingHeader::new(tr!("photos.list")).id_salt("photos_list").show(ui, |ui| {
                            for ph in res.found.iter().take(300) {
                                ui.horizontal_wrapped(|ui| {
                                    let name = ph.path.strip_prefix(&base).unwrap_or(&ph.path).display().to_string();
                                    ui.label(name);
                                    let coords = format!("{:.4}, {:.4}", ph.lat, ph.lon);
                                    ui.hyperlink_to(RichText::new(format!("🗺 {coords}")).color(p.weak), format!("https://www.openstreetmap.org/?mlat={:.5}&mlon={:.5}#map=16/{:.5}/{:.5}", ph.lat, ph.lon, ph.lat, ph.lon));
                                });
                            }
                            if res.found.len() > 300 {
                                weak(ui, format!("… (+{})", res.found.len() - 300));
                            }
                        });
                        ui.add_space(6.0);
                        if self.photo_confirm {
                            ui.label(RichText::new(tr!("photos.confirm", n = res.found.len())).color(p.warn));
                            ui.horizontal(|ui| {
                                if ui.button(RichText::new(tr!("photos.confirm_yes")).strong()).clicked() {
                                    remove = Some(res.found.clone());
                                }
                                if ui.button(tr!("photos.cancel")).clicked() {
                                    self.photo_confirm = false;
                                }
                            });
                        } else if primary_button(ui, &format!("🧹  {}", tr!("photos.remove", n = res.found.len())), true).clicked() {
                            self.photo_confirm = true;
                        }
                    }
                    if res.truncated {
                        weak(ui, tr!("photos.truncated", n = res.scanned));
                    }
                    ui.add_space(4.0);
                    if ui.button(format!("↻  {}", tr!("photos.again"))).clicked() {
                        scan = true;
                    }
                }
                PhotoState::Removing(total) => {
                    ui.horizontal(|ui| {
                        ui.add(egui::Spinner::new().color(p.accent));
                        ui.label(tr!("photos.removing", n = self.photo_progress.load(Ordering::Relaxed), total = total));
                    });
                }
                PhotoState::Removed { ok, failed } => {
                    ui.label(RichText::new(format!("✓  {}", tr!("photos.removed", n = ok))).strong().color(p.ok));
                    if !failed.is_empty() {
                        ui.label(RichText::new(tr!("photos.failed", n = failed.len())).color(p.warn));
                        for f in failed.iter().take(20) {
                            weak(ui, format!("• {f}"));
                        }
                    }
                    if ui.button(format!("↻  {}", tr!("photos.again"))).clicked() {
                        scan = true;
                    }
                }
            }
        });
        ui.add_space(12.0);
        if scan {
            self.start_photo_scan(ctx);
        }
        if let Some(list) = remove {
            self.start_photo_removal(list, ctx);
        }
    }

    /// Schede "La tua connessione" e "Velocità della connessione" nella sezione Rete.
    pub(super) fn connection_cards(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        use checks::netinfo::IpKind;
        let p = pal(ui);
        let wide = ui.available_width() >= 860.0;
        let info = checks::netinfo::last();
        let speed = self.speed.lock().map(|s| s.clone()).unwrap_or(SpeedState::Idle);
        let mut start_speed = false;

        let info_card = |ui: &mut egui::Ui| {
            card(ui, None, |ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new("🔌").size(22.0));
                    ui.label(RichText::new(tr!("netinfo.title")).strong().size(17.0));
                });
                ui.add_space(4.0);
                let Some(i) = &info else {
                    weak(ui, tr!("netinfo.empty"));
                    return;
                };
                let dash = || "—".to_string();
                let local = if i.local_v4.is_empty() { dash() } else { i.local_v4.join(", ") };
                let assign = match i.dhcp {
                    Some(true) => tr!("netinfo.dhcp"),
                    Some(false) => tr!("netinfo.static"),
                    None => String::new(),
                };
                let kind = match i.ip_kind {
                    IpKind::ProbablyStatic => tr!("netinfo.ip.static"),
                    IpKind::ProbablyDynamic => tr!("netinfo.ip.dynamic"),
                    IpKind::Changed => tr!("netinfo.ip.changed"),
                    IpKind::SameSince(d) => tr!("netinfo.ip.same", days = d),
                    IpKind::Unknown => String::new(),
                };
                let mut rows: Vec<(String, String)> = vec![
                    (tr!("netinfo.row.local"), if assign.is_empty() { local } else { format!("{local} · {assign}") }),
                    (tr!("netinfo.row.gateway"), i.gateway.clone().unwrap_or_else(dash)),
                    (
                        tr!("netinfo.row.public"),
                        match &i.public_v4 {
                            Some(ip) if kind.is_empty() => ip.clone(),
                            Some(ip) => format!("{ip} · {kind}"),
                            None => dash(),
                        },
                    ),
                    (tr!("netinfo.row.ipv6"), i.public_v6.clone().or_else(|| i.local_v6.first().cloned()).unwrap_or_else(|| tr!("netinfo.ipv6.none"))),
                    (tr!("netinfo.row.isp"), i.isp.clone().unwrap_or_else(dash)),
                ];
                if let Some(r) = &i.rdns {
                    rows.push((tr!("netinfo.row.rdns"), r.clone()));
                }
                let dns = if i.dns.is_empty() {
                    dash()
                } else {
                    i.dns.iter().map(|d| format!("{} — {}", d.ip, checks::netinfo::dns_label(d))).collect::<Vec<_>>().join("\n")
                };
                rows.push((tr!("netinfo.row.dns"), dns));
                if let Some(c) = i.cgnat {
                    let v = if c { tr!("netinfo.cgnat.yes") } else { tr!("netinfo.cgnat.no") };
                    let v = match &i.router_wan {
                        Some(w) => format!("{v} · {}", tr!("netinfo.cgnat.router", ip = w)),
                        None => v,
                    };
                    rows.push((tr!("netinfo.row.cgnat"), v));
                }
                if let Some(ifc) = &i.iface {
                    rows.push((tr!("netinfo.row.iface"), ifc.clone()));
                }
                egui::Grid::new("netinfo_grid").num_columns(2).spacing([16.0, 6.0]).show(ui, |ui| {
                    for (k, v) in rows {
                        ui.label(RichText::new(k).color(p.weak));
                        ui.add(egui::Label::new(RichText::new(v)).wrap());
                        ui.end_row();
                    }
                });
            });
        };

        let mut speed_card = |ui: &mut egui::Ui| {
            card(ui, None, |ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new("🚀").size(22.0));
                    ui.label(RichText::new(tr!("speed.title")).strong().size(17.0));
                });
                ui.add_space(4.0);
                weak(ui, tr!("speed.desc"));
                ui.add_space(8.0);
                let running = matches!(speed, SpeedState::Running(_));
                ui.horizontal_wrapped(|ui| {
                    let label = if matches!(speed, SpeedState::Done(_)) { tr!("speed.again") } else { tr!("speed.start") };
                    if ui.add_enabled(!running, egui::Button::new(RichText::new(label).strong())).clicked() {
                        start_speed = true;
                    }
                    if let SpeedState::Running(ph) = &speed {
                        ui.add(egui::Spinner::new().color(p.accent));
                        weak(
                            ui,
                            match ph {
                                checks::speedtest::Phase::Ping => tr!("speed.phase.ping"),
                                checks::speedtest::Phase::Download => tr!("speed.phase.down"),
                                checks::speedtest::Phase::Upload => tr!("speed.phase.up"),
                            },
                        );
                    }
                });
                match &speed {
                    SpeedState::Done(r) => {
                        ui.add_space(10.0);
                        ui.horizontal_wrapped(|ui| {
                            for (label, value, unit) in [
                                (tr!("speed.down"), format!("{:.0}", r.down_mbps), "Mbit/s"),
                                (tr!("speed.up"), format!("{:.0}", r.up_mbps), "Mbit/s"),
                                (tr!("speed.ping"), format!("{:.0}", r.ping_ms), "ms"),
                                (tr!("speed.jitter"), format!("{:.0}", r.jitter_ms), "ms"),
                            ] {
                                ui.vertical(|ui| {
                                    weak(ui, label);
                                    ui.horizontal(|ui| {
                                        ui.label(RichText::new(value).size(26.0).strong());
                                        ui.label(RichText::new(unit).color(p.weak));
                                    });
                                });
                                ui.add_space(18.0);
                            }
                        });
                        if let Some(sv) = &r.server {
                            weak(ui, tr!("speed.server", server = sv));
                        }
                    }
                    SpeedState::Failed(e) => {
                        ui.add_space(6.0);
                        ui.label(RichText::new(e).color(p.warn));
                    }
                    _ => {}
                }
            });
        };

        if wide {
            ui.columns(2, |cols| {
                info_card(&mut cols[0]);
                speed_card(&mut cols[1]);
            });
        } else {
            info_card(ui);
            ui.add_space(12.0);
            speed_card(ui);
        }
        ui.add_space(12.0);

        if start_speed {
            if let Ok(mut s) = self.speed.lock() {
                *s = SpeedState::Running(checks::speedtest::Phase::Ping);
            }
            let state = self.speed.clone();
            let ctx = ctx.clone();
            thread::spawn(move || {
                let st = state.clone();
                let c2 = ctx.clone();
                let res = checks::speedtest::run(move |ph| {
                    if let Ok(mut s) = st.lock() {
                        *s = SpeedState::Running(ph);
                    }
                    c2.request_repaint();
                });
                if let Ok(mut s) = state.lock() {
                    *s = match res {
                        Ok(r) => SpeedState::Done(r),
                        Err(e) => SpeedState::Failed(e),
                    };
                }
                ctx.request_repaint();
            });
        }
    }
}
