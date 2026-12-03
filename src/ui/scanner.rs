use crate::app::{AppAction, NetSentinelState, PortProfile};
use crate::core::port_scanner;
use crate::theme::{
    self, HIGH_ORANGE, NEON_CYAN, SAFE_GREEN, TEXT_MUTED, TEXT_PRIMARY, TEXT_SECONDARY,
};
use crate::ui::components::cards;
use egui::{RichText, Ui};

pub fn render(ui: &mut Ui, state: &mut NetSentinelState) -> Option<AppAction> {
    let mut action = None;
    let time = ui.input(|i| i.time);

    ui.horizontal(|ui| {
        ui.vertical(|ui| {
            ui.label(
                RichText::new("БЕЗОПАСНАЯ ПРОВЕРКА TCP-ПОРТОВ")
                    .size(11.5)
                    .color(NEON_CYAN),
            );
            ui.label(
                RichText::new("Проверка портов")
                    .size(20.0)
                    .strong()
                    .color(TEXT_PRIMARY),
            );
        });
    });

    ui.add_space(10.0);

    theme::card_frame().show(ui, |ui| {
        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new("Адрес устройства:").color(TEXT_SECONDARY));
            ui.add(
                egui::TextEdit::singleline(&mut state.scanner_target_ip)
                    .desired_width(160.0)
                    .hint_text("192.168.0.1"),
            );

            if ui.button("Этот компьютер").clicked() {
                state.scanner_target_ip = "127.0.0.1".to_string();
            }
            if let Some(gw) = state
                .interfaces
                .get(state.selected_iface_idx)
                .and_then(|i| i.gateway.clone())
                .or_else(|| state.router_audit.gateway_ip.clone())
            {
                if ui.button(format!("Шлюз ({gw})")).clicked() {
                    state.scanner_target_ip = gw;
                }
            }

            ui.separator();
            ui.selectable_value(
                &mut state.scanner_profile,
                PortProfile::Quick,
                "Быстрая проверка",
            );
            ui.selectable_value(
                &mut state.scanner_profile,
                PortProfile::Top100,
                "100 портов",
            );
            ui.selectable_value(
                &mut state.scanner_profile,
                PortProfile::Custom,
                "Свои порты",
            );
        });

        if state.scanner_profile == PortProfile::Custom {
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                ui.label(RichText::new("Порты и диапазоны:").color(TEXT_SECONDARY));
                ui.add(
                    egui::TextEdit::singleline(&mut state.scanner_custom_ports)
                        .desired_width(360.0)
                        .hint_text("21-25,80,443,3389,8000-8085"),
                );
            });
        }

        ui.add_space(8.0);
        ui.horizontal(|ui| {
            let btn = egui::Button::new(
                RichText::new(if state.scan_status.active {
                    "Проверка…"
                } else {
                    "⌕  Проверить порты"
                })
                .strong()
                .color(egui::Color32::BLACK),
            )
            .fill(if state.scan_status.active {
                TEXT_MUTED
            } else {
                NEON_CYAN
            })
            .min_size(egui::vec2(165.0, 32.0));

            if ui.add_enabled(!state.scan_status.active, btn).clicked() {
                let ports = match state.scanner_profile {
                    PortProfile::Quick => {
                        port_scanner::parse_port_spec(&state.settings.custom_port_list)
                    }
                    PortProfile::Top100 => port_scanner::top_100_ports(),
                    PortProfile::Custom => {
                        port_scanner::parse_port_spec(&state.scanner_custom_ports)
                    }
                };
                action = Some(AppAction::ScanHostPorts {
                    ip: state.scanner_target_ip.trim().to_string(),
                    ports,
                });
            }

            ui.label(
                RichText::new(format!(
                    "Нагрузка: до {} задач · тайм-аут {} мс · пауза {} мс",
                    state.settings.max_concurrent_probes,
                    state.settings.connect_timeout_ms,
                    state.settings.inter_probe_delay_ms
                ))
                .size(11.5)
                .color(TEXT_MUTED),
            );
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

    // Discovered ports table for selected target
    theme::card_frame().show(ui, |ui| {
        let target = state.scanner_target_ip.trim();
        let ports = state
            .hosts
            .iter()
            .find(|h| h.ip == target)
            .map(|h| h.open_ports.clone())
            .unwrap_or_else(|| state.last_scanned_ports.clone());

        ui.horizontal(|ui| {
            ui.label(
                RichText::new(format!(
                    "ОТКРЫТЫЕ ПОРТЫ УСТРОЙСТВА {target} ({})",
                    ports.len()
                ))
                .size(12.5)
                .strong()
                .color(TEXT_PRIMARY),
            );
        });
        ui.add_space(8.0);

        if ports.is_empty() {
            ui.label(
                RichText::new("Открытые порты для этого устройства пока не найдены.")
                    .color(TEXT_SECONDARY),
            );
        } else {
            egui::Grid::new("port_scanner_grid")
                .striped(true)
                .spacing([18.0, 7.0])
                .show(ui, |ui| {
                    ui.label(RichText::new("ПОРТ").strong().color(TEXT_MUTED));
                    ui.label(RichText::new("СЛУЖБА").strong().color(TEXT_MUTED));
                    ui.label(RichText::new("ВЕРСИЯ").strong().color(TEXT_MUTED));
                    ui.label(RichText::new("ОТКЛИК").strong().color(TEXT_MUTED));
                    ui.label(RichText::new("РИСК").strong().color(TEXT_MUTED));
                    ui.label(
                        RichText::new("ОТВЕТ СЛУЖБЫ / ЗАМЕТКА")
                            .strong()
                            .color(TEXT_MUTED),
                    );
                    ui.end_row();

                    for p in &ports {
                        ui.label(
                            RichText::new(format!("{}/{}", p.port, p.protocol))
                                .monospace()
                                .strong()
                                .color(NEON_CYAN),
                        );
                        ui.label(RichText::new(&p.service).color(TEXT_PRIMARY));
                        ui.label(
                            RichText::new(p.detected_version.as_deref().unwrap_or("-"))
                                .monospace()
                                .color(TEXT_SECONDARY),
                        );
                        ui.label(RichText::new(format!("{} ms", p.latency_ms)).color(TEXT_MUTED));
                        if p.risky {
                            cards::status_pill(ui, "РИСК", HIGH_ORANGE);
                        } else {
                            cards::status_pill(ui, "НОРМА", SAFE_GREEN);
                        }
                        let note = p
                            .risk_reason
                            .as_deref()
                            .or(p.banner.as_deref())
                            .unwrap_or("-");
                        ui.label(RichText::new(note).size(11.5).color(TEXT_SECONDARY));
                        ui.end_row();
                    }
                });
        }
    });

    action
}
