use crate::app::{AppAction, DeviceSortCol, NetSentinelState};
use crate::core::NavTab;
use crate::core::port_scanner;
use crate::theme::{
    self, CRIT_RED, HIGH_ORANGE, NEON_BLUE, NEON_CYAN, SAFE_GREEN, TEXT_MUTED, TEXT_PRIMARY,
    TEXT_SECONDARY,
};
use crate::ui::components::cards;
use egui::{RichText, Ui};
use std::net::Ipv4Addr;

pub fn render(ui: &mut Ui, state: &mut NetSentinelState) -> Option<AppAction> {
    let mut action = None;

    ui.horizontal(|ui| {
        ui.vertical(|ui| {
            ui.label(
                RichText::new("СПИСОК УСТРОЙСТВ СЕТИ")
                    .size(11.5)
                    .color(NEON_CYAN),
            );
            ui.label(
                RichText::new("Найденные устройства")
                    .size(20.0)
                    .strong()
                    .color(TEXT_PRIMARY),
            );
        });
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            ui.add(
                egui::TextEdit::singleline(&mut state.device_filter)
                    .hint_text("Поиск по IP, MAC или производителю…")
                    .desired_width(210.0),
            );
            sort_button(ui, &mut state.device_sort, DeviceSortCol::Rtt, "Отклик");
            sort_button(ui, &mut state.device_sort, DeviceSortCol::Ports, "Порты");
            sort_button(
                ui,
                &mut state.device_sort,
                DeviceSortCol::Vendor,
                "Производитель",
            );
            sort_button(ui, &mut state.device_sort, DeviceSortCol::Ip, "IP");
            ui.label(
                RichText::new(format!("Устройств: {}", state.hosts.len())).color(TEXT_SECONDARY),
            );
        });
    });

    ui.add_space(10.0);

    if state.hosts.is_empty() {
        theme::card_frame().show(ui, |ui| {
            ui.label(RichText::new("Устройства ещё не найдены. Перейдите в раздел «Поиск устройств» или запустите полный аудит на главной странице.").color(TEXT_SECONDARY));
        });
        return None;
    }

    let filter = state.device_filter.trim().to_ascii_lowercase();
    let mut filtered: Vec<_> = state
        .hosts
        .iter()
        .filter(|h| {
            if filter.is_empty() {
                return true;
            }
            h.ip.to_ascii_lowercase().contains(&filter)
                || h.hostname
                    .as_deref()
                    .unwrap_or("")
                    .to_ascii_lowercase()
                    .contains(&filter)
                || h.vendor.to_ascii_lowercase().contains(&filter)
                || h.mac
                    .as_deref()
                    .unwrap_or("")
                    .to_ascii_lowercase()
                    .contains(&filter)
                || h.device_type.label().to_ascii_lowercase().contains(&filter)
        })
        .cloned()
        .collect();

    let (sort_col, asc) = state.device_sort;
    filtered.sort_by(|a, b| {
        let ord = match sort_col {
            DeviceSortCol::Ip => {
                let ia = a.ip.parse::<Ipv4Addr>().map(u32::from).unwrap_or(u32::MAX);
                let ib = b.ip.parse::<Ipv4Addr>().map(u32::from).unwrap_or(u32::MAX);
                ia.cmp(&ib)
            }
            DeviceSortCol::Vendor => a.vendor.cmp(&b.vendor),
            DeviceSortCol::Ports => a.open_ports.len().cmp(&b.open_ports.len()),
            DeviceSortCol::Rtt => a.rtt_ms.unwrap_or(9999).cmp(&b.rtt_ms.unwrap_or(9999)),
        };
        if asc { ord } else { ord.reverse() }
    });

    let avail = ui.available_width();
    let left_w = (avail * 0.62).max(420.0);
    let right_w = (avail - left_w - 12.0).max(260.0);

    ui.horizontal_top(|ui| {
        ui.allocate_ui_with_layout(
            egui::vec2(left_w, 540.0),
            egui::Layout::top_down(egui::Align::Min),
            |ui| {
                for host in &filtered {
                    let selected = state.selected_host_ip.as_deref() == Some(host.ip.as_str());
                    let risky_ports = host.open_ports.iter().filter(|p| p.risky).count();
                    let accent = if host.is_gateway {
                        NEON_CYAN
                    } else if host.is_local {
                        SAFE_GREEN
                    } else if risky_ports > 0 {
                        HIGH_ORANGE
                    } else {
                        NEON_BLUE
                    };

                    let frame = if selected {
                        theme::card_frame().stroke(egui::Stroke::new(1.5, NEON_CYAN))
                    } else {
                        theme::card_frame()
                    };

                    let resp = frame
                        .show(ui, |ui| {
                            ui.horizontal(|ui| {
                                ui.vertical(|ui| {
                                    ui.horizontal(|ui| {
                                        ui.label(
                                            RichText::new(&host.ip)
                                                .monospace()
                                                .size(15.0)
                                                .strong()
                                                .color(TEXT_PRIMARY),
                                        );
                                        if let Some(name) = host
                                            .hostname
                                            .as_deref()
                                            .filter(|name| !name.trim().is_empty())
                                            .filter(|name| *name != "Не определено")
                                        {
                                            ui.label(RichText::new(name).strong().color(TEXT_PRIMARY));
                                        }
                                        cards::status_pill(ui, host.device_type.label(), accent);
                                        if host.is_local {
                                            cards::status_pill(ui, "ЭТОТ ПК", SAFE_GREEN);
                                        }
                                        if risky_ports > 0 {
                                            cards::status_pill(
                                                ui,
                                                &format!("Рисков: {risky_ports}"),
                                                CRIT_RED,
                                            );
                                        }
                                    });
                                    ui.add_space(3.0);
                                    ui.horizontal(|ui| {
                                        ui.label(
                                            RichText::new(format!(
                                                "MAC: {}  ·  Vendor: {}",
                                                host.mac.as_deref().unwrap_or("не определён"),
                                                host.vendor
                                            ))
                                            .size(12.0)
                                            .color(TEXT_SECONDARY),
                                        );
                                    });
                                });

                                ui.with_layout(
                                    egui::Layout::right_to_left(egui::Align::Center),
                                    |ui| {
                                        if ui.button("Проверить порты").clicked() {
                                            state.scanner_target_ip = host.ip.clone();
                                            let ports = port_scanner::parse_port_spec(
                                                &state.settings.custom_port_list,
                                            );
                                            action = Some(AppAction::ScanHostPorts {
                                                ip: host.ip.clone(),
                                                ports,
                                            });
                                            state.active_tab = NavTab::PortScanner;
                                        }
                                        ui.label(
                                            RichText::new(format!(
                                                "Портов: {} | Отклик: {} мс",
                                                host.open_ports.len(),
                                                host.rtt_ms
                                                    .map(|r| r.to_string())
                                                    .unwrap_or_else(|| "-".to_string())
                                            ))
                                            .size(11.5)
                                            .color(TEXT_MUTED),
                                        );
                                    },
                                );
                            });
                        })
                        .response
                        .interact(egui::Sense::click());

                    if resp.clicked() {
                        state.selected_host_ip = Some(host.ip.clone());
                    }
                    ui.add_space(6.0);
                }
            },
        );

        ui.add_space(6.0);

        // Host Detail Inspector
        ui.allocate_ui_with_layout(
            egui::vec2(right_w, 540.0),
            egui::Layout::top_down(egui::Align::Min),
            |ui| {
                theme::card_frame().show(ui, |ui| {
                    ui.label(RichText::new("СВЕДЕНИЯ ОБ УСТРОЙСТВЕ").size(12.0).strong().color(NEON_CYAN));
                    ui.add_space(8.0);
                    let selected = state
                        .selected_host_ip
                        .as_deref()
                        .and_then(|ip| state.hosts.iter().find(|h| h.ip == ip));

                    if let Some(host) = selected {
                        ui.label(RichText::new(&host.ip).monospace().size(18.0).strong().color(TEXT_PRIMARY));
                        ui.label(RichText::new(host.device_type.label()).color(NEON_CYAN));
                        ui.add_space(6.0);
                        ui.label(RichText::new(format!("MAC: {}", host.mac.as_deref().unwrap_or("не определён"))).size(12.0).color(TEXT_SECONDARY));
                        ui.label(RichText::new(format!("Производитель: {}", host.vendor)).size(12.0).color(TEXT_SECONDARY));
                        ui.label(RichText::new(format!("Имя в сети: {}", host.hostname.as_deref().unwrap_or("не определено"))).size(12.0).color(TEXT_SECONDARY));
                        ui.label(RichText::new(format!("Последняя активность: {}", host.last_seen)).size(11.5).color(TEXT_MUTED));
                        ui.add_space(10.0);
                        ui.separator();
                        ui.add_space(6.0);
                        ui.label(RichText::new(format!("Открытые порты ({})", host.open_ports.len())).strong().color(TEXT_PRIMARY));
                        ui.add_space(4.0);
                        if host.open_ports.is_empty() {
                            ui.label(RichText::new("Порты ещё не проверялись. Нажмите «Проверить порты». ").size(12.0).color(TEXT_MUTED));
                        } else {
                            for p in &host.open_ports {
                                ui.horizontal(|ui| {
                                    ui.label(
                                        RichText::new(format!("{}/tcp", p.port))
                                            .monospace()
                                            .strong()
                                            .color(if p.risky { HIGH_ORANGE } else { NEON_CYAN }),
                                    );
                                    ui.label(RichText::new(&p.service).color(TEXT_PRIMARY));
                                    if let Some(ver) = &p.detected_version {
                                        ui.label(RichText::new(ver).size(11.0).color(TEXT_MUTED));
                                    }
                                });
                            }
                        }
                    } else {
                        ui.label(RichText::new("Выберите устройство слева, чтобы увидеть его сведения и открытые порты.").color(TEXT_SECONDARY));
                    }
                });
            },
        );
    });

    action
}

fn sort_button(ui: &mut Ui, current: &mut (DeviceSortCol, bool), col: DeviceSortCol, label: &str) {
    let active = current.0 == col;
    let text = if active {
        format!("{label} {}", if current.1 { "▲" } else { "▼" })
    } else {
        label.to_string()
    };
    if ui.selectable_label(active, text).clicked() {
        if active {
            current.1 = !current.1;
        } else {
            *current = (col, true);
        }
    }
}
