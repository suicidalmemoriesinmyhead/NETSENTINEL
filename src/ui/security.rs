use crate::app::{AppAction, NetSentinelState, SocketSortCol};
use crate::theme::{
    self, CRIT_RED, HIGH_ORANGE, NEON_CYAN, SAFE_GREEN, TEXT_MUTED, TEXT_PRIMARY, TEXT_SECONDARY,
    WARN_AMBER,
};
use crate::ui::components::cards;
use egui::{RichText, Ui};

pub fn render(ui: &mut Ui, state: &mut NetSentinelState) -> Option<AppAction> {
    let mut action = None;

    ui.horizontal(|ui| {
        ui.vertical(|ui| {
            ui.label(
                RichText::new("ПОРТЫ, ПРОЦЕССЫ И БРАНДМАУЭР")
                    .size(11.5)
                    .color(NEON_CYAN),
            );
            ui.label(
                RichText::new("Аудит безопасности компьютера")
                    .size(20.0)
                    .strong()
                    .color(TEXT_PRIMARY),
            );
        });
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            let btn = egui::Button::new(
                RichText::new("▣  Проверить компьютер")
                    .strong()
                    .color(egui::Color32::BLACK),
            )
            .fill(NEON_CYAN)
            .min_size(egui::vec2(185.0, 34.0));
            if ui.add(btn).clicked() {
                action = Some(AppAction::RunLocalAudit);
            }
        });
    });

    ui.add_space(10.0);

    let la = &state.local_audit;
    if la.audited_at.is_none() {
        theme::card_frame().show(ui, |ui| {
            ui.label(RichText::new("Нажмите «Проверить компьютер», чтобы проверить брандмауэр Windows, открытые порты, связанные процессы и доступность RDP/SMB.").color(TEXT_SECONDARY));
        });
        return action;
    }

    // Privilege notice
    theme::surface_frame().show(ui, |ui| {
        ui.horizontal(|ui| {
            ui.label(
                RichText::new(format!(
                    "Компьютер: {}  |  Система: {}",
                    la.hostname, la.os_version
                ))
                .strong()
                .color(TEXT_PRIMARY),
            );
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if la.elevated {
                    cards::status_pill(ui, "ПРАВА АДМИНИСТРАТОРА", SAFE_GREEN);
                } else {
                    cards::status_pill(ui, "ОБЫЧНЫЕ ПРАВА — часть сведений скрыта", WARN_AMBER);
                }
            });
        });
    });

    ui.add_space(10.0);

    // Windows Firewall Profiles
    ui.columns(3, |cols| {
        for (idx, prof) in la.firewall_profiles.iter().take(3).enumerate() {
            let (status_txt, color) = match prof.enabled {
                Some(true) => ("ВКЛЮЧЁН", SAFE_GREEN),
                Some(false) => ("ВЫКЛЮЧЕН", CRIT_RED),
                None => ("НЕИЗВЕСТНО", WARN_AMBER),
            };
            cards::kpi_card(
                &mut cols[idx],
                &format!("Брандмауэр: {}", firewall_profile_label(&prof.profile)),
                status_txt,
                &format!(
                    "Входящие: {} · Исходящие: {}",
                    policy_label(&prof.inbound_policy),
                    policy_label(&prof.outbound_policy)
                ),
                color,
            );
        }
    });

    ui.add_space(10.0);

    // Key Service Exposure Checks
    theme::card_frame().show(ui, |ui| {
        ui.label(
            RichText::new("СЕТЕВЫЕ СЛУЖБЫ WINDOWS")
                .size(12.0)
                .strong()
                .color(TEXT_PRIMARY),
        );
        ui.add_space(6.0);
        egui::Grid::new("local_exposure_grid")
            .striped(true)
            .spacing([16.0, 6.0])
            .show(ui, |ui| {
                ui.label(RichText::new("СЛУЖБА").strong().color(TEXT_MUTED));
                ui.label(RichText::new("ПОРТ").strong().color(TEXT_MUTED));
                ui.label(RichText::new("СОСТОЯНИЕ").strong().color(TEXT_MUTED));
                ui.label(RichText::new("РИСК").strong().color(TEXT_MUTED));
                ui.label(RichText::new("РЕКОМЕНДАЦИЯ").strong().color(TEXT_MUTED));
                ui.end_row();

                for chk in &la.exposure_checks {
                    ui.label(RichText::new(&chk.service_name).color(TEXT_PRIMARY));
                    ui.label(
                        RichText::new(chk.port.to_string())
                            .monospace()
                            .color(NEON_CYAN),
                    );
                    ui.label(RichText::new(&chk.scope).color(if chk.listening {
                        HIGH_ORANGE
                    } else {
                        SAFE_GREEN
                    }));
                    cards::severity_badge(ui, chk.severity);
                    ui.label(
                        RichText::new(&chk.recommendation)
                            .size(11.5)
                            .color(TEXT_SECONDARY),
                    );
                    ui.end_row();
                }
            });
    });

    ui.add_space(10.0);

    // Listening Sockets + PID + Process table
    theme::card_frame().show(ui, |ui| {
        ui.horizontal(|ui| {
            ui.label(
                RichText::new(format!("ОТКРЫТЫЕ ПОРТЫ И ПРОЦЕССЫ ({})", la.sockets.len()))
                    .size(12.0)
                    .strong()
                    .color(TEXT_PRIMARY),
            );
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                ui.add(
                    egui::TextEdit::singleline(&mut state.socket_filter)
                        .hint_text("Фильтр по процессу, порту или PID…")
                        .desired_width(210.0),
                );
            });
        });
        ui.add_space(6.0);

        let f = state.socket_filter.trim().to_ascii_lowercase();
        let mut sorted_sockets = la.sockets.clone();
        let (scol, sasc) = state.socket_sort;
        sorted_sockets.sort_by(|a, b| {
            let ord = match scol {
                SocketSortCol::Port => a.port.cmp(&b.port),
                SocketSortCol::Pid => a.pid.cmp(&b.pid),
                SocketSortCol::Process => a.process_name.cmp(&b.process_name),
                SocketSortCol::Bind => a.local_addr.cmp(&b.local_addr),
            };
            if sasc { ord } else { ord.reverse() }
        });

        egui::ScrollArea::vertical()
            .max_height(280.0)
            .show(ui, |ui| {
                egui::Grid::new("local_sockets_grid")
                    .striped(true)
                    .spacing([14.0, 5.0])
                    .show(ui, |ui| {
                        ui.label(RichText::new("ПРОТОКОЛ").strong().color(TEXT_MUTED));
                        sort_hdr(ui, &mut state.socket_sort, SocketSortCol::Bind, "АДРЕС");
                        sort_hdr(ui, &mut state.socket_sort, SocketSortCol::Port, "ПОРТ");
                        sort_hdr(ui, &mut state.socket_sort, SocketSortCol::Pid, "PID");
                        sort_hdr(
                            ui,
                            &mut state.socket_sort,
                            SocketSortCol::Process,
                            "ПРОЦЕСС",
                        );
                        ui.label(RichText::new("РИСК / ДОСТУП").strong().color(TEXT_MUTED));
                        ui.end_row();

                        for s in &sorted_sockets {
                            if !f.is_empty()
                                && !s.process_name.to_ascii_lowercase().contains(&f)
                                && !s.port.to_string().contains(&f)
                                && !s.pid.to_string().contains(&f)
                            {
                                continue;
                            }
                            ui.label(RichText::new(&s.protocol).monospace().color(TEXT_SECONDARY));
                            ui.label(RichText::new(&s.local_addr).monospace().color(
                                if s.exposed_all_interfaces {
                                    WARN_AMBER
                                } else {
                                    TEXT_PRIMARY
                                },
                            ));
                            ui.label(
                                RichText::new(s.port.to_string())
                                    .monospace()
                                    .strong()
                                    .color(NEON_CYAN),
                            );
                            ui.label(
                                RichText::new(s.pid.to_string())
                                    .monospace()
                                    .color(TEXT_MUTED),
                            );
                            ui.label(RichText::new(&s.process_name).color(TEXT_PRIMARY));
                            if let Some(note) = &s.risk_note {
                                ui.label(RichText::new(note).size(11.5).color(HIGH_ORANGE));
                            } else if s.exposed_all_interfaces {
                                ui.label(
                                    RichText::new("Все интерфейсы")
                                        .size(11.5)
                                        .color(TEXT_SECONDARY),
                                );
                            } else {
                                ui.label(
                                    RichText::new("Локальный адрес")
                                        .size(11.5)
                                        .color(SAFE_GREEN),
                                );
                            }
                            ui.end_row();
                        }
                    });
            });
    });

    action
}

fn firewall_profile_label(value: &str) -> &str {
    match value {
        "Domain" => "Доменный",
        "Private (Standard)" | "Private" => "Частный",
        "Public" => "Общедоступный",
        _ => value,
    }
}

fn policy_label(value: &str) -> &str {
    match value {
        "Allow" => "Разрешить",
        "Block" => "Блокировать",
        _ => value,
    }
}

fn sort_hdr(ui: &mut Ui, current: &mut (SocketSortCol, bool), col: SocketSortCol, label: &str) {
    let active = current.0 == col;
    let text = if active {
        format!("{label} {}", if current.1 { "▲" } else { "▼" })
    } else {
        label.to_string()
    };
    if ui
        .button(
            RichText::new(text)
                .strong()
                .color(if active { NEON_CYAN } else { TEXT_MUTED }),
        )
        .clicked()
    {
        if active {
            current.1 = !current.1;
        } else {
            *current = (col, true);
        }
    }
}
