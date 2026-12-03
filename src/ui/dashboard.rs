use crate::app::{AppAction, NetSentinelState};
use crate::core::Severity;
use crate::theme::{
    self, CRIT_RED, HIGH_ORANGE, NEON_BLUE, NEON_CYAN, SAFE_GREEN, TEXT_MUTED, TEXT_PRIMARY,
    TEXT_SECONDARY, WARN_AMBER,
};
use crate::ui::components::cards;
use egui::{RichText, TextureHandle, Ui};
use egui_plot::{Line, Plot, PlotPoints};

pub fn render(
    ui: &mut Ui,
    state: &mut NetSentinelState,
    audit_play_icon: &TextureHandle,
) -> Option<AppAction> {
    let mut action = None;
    let time = ui.input(|i| i.time);
    let score_target = state.compute_security_score() as f32;
    let animated_score = ui.ctx().animate_value_with_time(
        ui.make_persistent_id("dash_sec_score"),
        score_target,
        0.35,
    );

    let total_hosts = state.hosts.len();
    let online_hosts = state.hosts.iter().filter(|h| h.online).count();
    let total_ports: usize = state.hosts.iter().map(|h| h.open_ports.len()).sum();
    let total_findings = state.findings.len();
    let crit_count = state
        .findings
        .iter()
        .filter(|f| f.severity == Severity::Critical)
        .count();
    let high_count = state
        .findings
        .iter()
        .filter(|f| f.severity == Severity::High)
        .count();
    let med_count = state
        .findings
        .iter()
        .filter(|f| f.severity == Severity::Medium)
        .count();
    let low_count = state
        .findings
        .iter()
        .filter(|f| f.severity == Severity::Low)
        .count();

    ui.horizontal(|ui| {
        ui.vertical(|ui| {
            ui.label(
                RichText::new("ОБЗОР БЕЗОПАСНОСТИ")
                    .size(11.5)
                    .color(NEON_CYAN),
            );
            ui.label(
                RichText::new("Состояние сети и компьютера")
                    .size(22.0)
                    .strong()
                    .color(TEXT_PRIMARY),
            );
        });
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            let btn = egui::Button::image_and_text(
                egui::Image::new((audit_play_icon.id(), egui::vec2(22.0, 22.0)))
                    .fit_to_exact_size(egui::vec2(22.0, 22.0)),
                RichText::new(if state.scan_status.active {
                    "Проверка выполняется…"
                } else {
                    "Запустить полный аудит"
                })
                .strong()
                .color(egui::Color32::BLACK),
            )
            .fill(egui::Color32::WHITE)
            .min_size(egui::vec2(215.0, 36.0));
            if ui.add_enabled(!state.scan_status.active, btn).clicked() {
                action = Some(AppAction::RunFullAudit);
            }
        });
    });

    ui.add_space(10.0);

    if state.scan_status.active {
        cards::animated_scan_banner(
            ui,
            &state.scan_status.task_name,
            state.scan_status.progress,
            &state.scan_status.detail,
            time,
        );
        ui.add_space(10.0);
    }

    // Top row: Score Gauge + 4 KPI cards
    ui.columns(5, |cols| {
        cols[0].allocate_ui_with_layout(
            egui::vec2(cols[0].available_width(), 150.0),
            egui::Layout::top_down(egui::Align::Center),
            |ui| {
                theme::card_frame().show(ui, |ui| {
                    ui.centered_and_justified(|ui| {
                        cards::security_score_gauge(ui, animated_score);
                    });
                });
            },
        );

        cards::kpi_card(
            &mut cols[1],
            "Устройства в сети",
            &format!("{online_hosts}"),
            &format!("Всего найдено: {total_hosts}"),
            NEON_CYAN,
        );

        cards::kpi_card(
            &mut cols[2],
            "Открытые порты",
            &format!("{total_ports}"),
            "На проверенных устройствах",
            NEON_BLUE,
        );

        cards::kpi_card(
            &mut cols[3],
            "Замечания безопасности",
            &format!("{total_findings}"),
            &format!("Критических: {crit_count} · высоких: {high_count}"),
            if crit_count > 0 {
                CRIT_RED
            } else if high_count > 0 {
                HIGH_ORANGE
            } else {
                SAFE_GREEN
            },
        );

        let fw_status = state.firewall_summary();
        cards::kpi_card(
            &mut cols[4],
            "Брандмауэр",
            &fw_status.0,
            &fw_status.1,
            fw_status.2,
        );
    });

    ui.add_space(12.0);

    // Middle row: Network Activity Plot + Severity Distribution
    let avail = ui.available_width();
    ui.horizontal_top(|ui| {
        let left_w = (avail * 0.64).max(360.0);
        let right_w = (avail - left_w - 12.0).max(240.0);

        ui.allocate_ui_with_layout(
            egui::vec2(left_w, 270.0),
            egui::Layout::top_down(egui::Align::Min),
            |ui| {
                theme::card_frame().show(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.label(
                            RichText::new("СЕТЕВОЙ ТРАФИК (КБ/с)")
                                .size(12.5)
                                .strong()
                                .color(TEXT_PRIMARY),
                        );
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            ui.label(
                                RichText::new("Данные системного мониторинга")
                                    .size(11.0)
                                    .color(TEXT_MUTED),
                            );
                        });
                    });
                    ui.add_space(6.0);

                    let rx_points: PlotPoints = state
                        .traffic_history
                        .iter()
                        .map(|p| [p.elapsed_secs, p.rx_kbps])
                        .collect();
                    let tx_points: PlotPoints = state
                        .traffic_history
                        .iter()
                        .map(|p| [p.elapsed_secs, p.tx_kbps])
                        .collect();

                    Plot::new("dashboard_net_plot")
                        .height(210.0)
                        .allow_drag(false)
                        .allow_zoom(false)
                        .allow_scroll(false)
                        .show_axes([true, true])
                        .show(ui, |plot_ui| {
                            plot_ui
                                .line(Line::new("Входящий", rx_points).color(NEON_CYAN).width(2.2));
                            plot_ui.line(
                                Line::new("Исходящий", tx_points)
                                    .color(NEON_BLUE)
                                    .width(2.0),
                            );
                        });
                });
            },
        );

        ui.add_space(4.0);

        ui.allocate_ui_with_layout(
            egui::vec2(right_w, 270.0),
            egui::Layout::top_down(egui::Align::Min),
            |ui| {
                theme::card_frame().show(ui, |ui| {
                    ui.set_min_height(242.0);
                    ui.label(
                        RichText::new("УРОВЕНЬ РИСКА")
                            .size(12.5)
                            .strong()
                            .color(TEXT_PRIMARY),
                    );
                    ui.add_space(10.0);

                    let total_bar = (crit_count + high_count + med_count + low_count).max(1) as f32;
                    severity_bar(ui, "Критический", crit_count, total_bar, CRIT_RED);
                    severity_bar(ui, "Высокий", high_count, total_bar, HIGH_ORANGE);
                    severity_bar(ui, "Средний", med_count, total_bar, WARN_AMBER);
                    severity_bar(ui, "Низкий", low_count, total_bar, NEON_BLUE);

                    ui.add_space(14.0);
                    ui.separator();
                    ui.add_space(8.0);
                    ui.label(
                        RichText::new("Активная подсеть")
                            .size(11.0)
                            .color(TEXT_MUTED),
                    );
                    ui.label(
                        RichText::new(state.active_subnet_label())
                            .size(13.0)
                            .strong()
                            .color(NEON_CYAN),
                    );
                    if let Some(gw) = &state.router_audit.gateway_ip {
                        ui.label(
                            RichText::new(format!(
                                "Шлюз: {gw} ({})",
                                state.router_audit.gateway_vendor
                            ))
                            .size(11.5)
                            .color(TEXT_SECONDARY),
                        );
                    }
                });
            },
        );
    });

    ui.add_space(12.0);

    // Bottom row: Recent Security Events
    theme::card_frame().show(ui, |ui| {
        ui.horizontal(|ui| {
            ui.label(
                RichText::new("ПОСЛЕДНИЕ СОБЫТИЯ")
                    .size(12.5)
                    .strong()
                    .color(TEXT_PRIMARY),
            );
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.label(
                    RichText::new(format!("Событий: {}", state.events.len()))
                        .size(11.0)
                        .color(TEXT_MUTED),
                );
            });
        });
        ui.add_space(6.0);
        egui::ScrollArea::vertical()
            .max_height(185.0)
            .show(ui, |ui| {
                if state.events.is_empty() {
                    ui.label(
                        RichText::new("Событий пока нет. Запустите поиск устройств или аудит.")
                            .color(TEXT_SECONDARY),
                    );
                } else {
                    for ev in state.events.iter().rev().take(30) {
                        ui.horizontal(|ui| {
                            ui.label(
                                RichText::new(&ev.timestamp)
                                    .monospace()
                                    .size(11.0)
                                    .color(TEXT_MUTED),
                            );
                            cards::severity_badge(ui, ev.severity);
                            ui.label(
                                RichText::new(&ev.category)
                                    .size(11.5)
                                    .strong()
                                    .color(NEON_CYAN),
                            );
                            ui.label(RichText::new(&ev.message).size(12.0).color(TEXT_PRIMARY));
                        });
                        ui.add_space(3.0);
                    }
                }
            });
    });

    action
}

fn severity_bar(ui: &mut Ui, label: &str, count: usize, total: f32, color: egui::Color32) {
    ui.horizontal(|ui| {
        ui.allocate_ui(egui::vec2(64.0, 18.0), |ui| {
            ui.label(RichText::new(label).size(12.0).color(TEXT_SECONDARY));
        });
        let frac = if count == 0 {
            0.0
        } else {
            (count as f32 / total).clamp(0.06, 1.0)
        };
        let bar = egui::ProgressBar::new(frac)
            .desired_width(ui.available_width() - 42.0)
            .desired_height(8.0)
            .fill(color);
        ui.add(bar);
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            ui.label(
                RichText::new(count.to_string())
                    .strong()
                    .color(TEXT_PRIMARY),
            );
        });
    });
    ui.add_space(6.0);
}
