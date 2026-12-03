use crate::app::{AppAction, NetSentinelState};
use crate::core::NavTab;
use crate::theme::{self, NEON_CYAN, SAFE_GREEN, TEXT_MUTED, TEXT_PRIMARY, TEXT_SECONDARY};
use crate::ui::components::{cards, topology};
use egui::{RichText, Ui};

pub fn render(ui: &mut Ui, state: &mut NetSentinelState) -> Option<AppAction> {
    let mut action = None;
    let time = ui.input(|i| i.time);

    ui.horizontal(|ui| {
        ui.vertical(|ui| {
            ui.label(
                RichText::new("ПОИСК УСТРОЙСТВ И КАРТА СЕТИ")
                    .size(11.5)
                    .color(NEON_CYAN),
            );
            ui.label(
                RichText::new("Устройства локальной сети")
                    .size(20.0)
                    .strong()
                    .color(TEXT_PRIMARY),
            );
        });
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            let chosen = state.interfaces.get(state.selected_iface_idx).cloned();
            let btn = egui::Button::new(
                RichText::new(if state.scan_status.active {
                    "Идёт поиск…"
                } else {
                    "◎  Найти устройства"
                })
                .strong()
                .color(egui::Color32::BLACK),
            )
            .fill(if state.scan_status.active {
                TEXT_MUTED
            } else {
                NEON_CYAN
            })
            .min_size(egui::vec2(175.0, 34.0));

            if ui.add_enabled(!state.scan_status.active, btn).clicked() {
                action = Some(AppAction::RunDiscovery(chosen));
            }
            if ui.button("↻ Обновить список сетей").clicked() {
                action = Some(AppAction::RefreshInterfaces);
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

    // Interface selector card
    theme::card_frame().show(ui, |ui| {
        ui.label(
            RichText::new("СЕТЕВЫЕ ПОДКЛЮЧЕНИЯ")
                .size(12.0)
                .strong()
                .color(TEXT_PRIMARY),
        );
        ui.add_space(6.0);
        if state.interfaces.is_empty() {
            ui.label(RichText::new("Активные подключения IPv4 не найдены.").color(TEXT_SECONDARY));
        } else {
            ui.horizontal_wrapped(|ui| {
                for (idx, iface) in state.interfaces.iter().enumerate() {
                    let selected = state.selected_iface_idx == idx;
                    let label = format!(
                        "{}  |  {}  ({}){}",
                        iface.ip,
                        iface.cidr,
                        iface.description.chars().take(28).collect::<String>(),
                        if iface.gateway.is_some() {
                            " ★ ШЛЮЗ"
                        } else {
                            ""
                        }
                    );
                    if ui.selectable_label(selected, label).clicked() {
                        state.selected_iface_idx = idx;
                    }
                }
            });
            if let Some(iface) = state.interfaces.get(state.selected_iface_idx) {
                ui.add_space(6.0);
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new(format!("MAC: {}", iface.mac))
                            .monospace()
                            .size(11.5)
                            .color(TEXT_SECONDARY),
                    );
                    ui.separator();
                    ui.label(
                        RichText::new(format!(
                            "Шлюз: {}",
                            iface.gateway.as_deref().unwrap_or("не определён")
                        ))
                        .monospace()
                        .size(11.5)
                        .color(NEON_CYAN),
                    );
                    ui.separator();
                    cards::status_pill(
                        ui,
                        if iface.is_up {
                            "ПОДКЛЮЧЕНО"
                        } else {
                            "ОТКЛЮЧЕНО"
                        },
                        if iface.is_up { SAFE_GREEN } else { TEXT_MUTED },
                    );
                });
            }
        }
    });

    ui.add_space(10.0);

    #[cfg(target_os = "linux")]
    render_demo_router_card(ui, state, &mut action);

    #[cfg(not(target_os = "linux"))]
    theme::card_frame().show(ui, |ui| {
        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                ui.label(
                    RichText::new("СПИСОК КЛИЕНТОВ TP-LINK")
                        .size(12.0)
                        .strong()
                        .color(TEXT_PRIMARY),
                );
                ui.label(
                    RichText::new("Загрузить онлайн-устройства и имена прямо из роутера")
                        .size(11.5)
                        .color(TEXT_SECONDARY),
                );
            });
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let ready = !state.scan_status.active;
                let button = egui::Button::new(
                    RichText::new("Загрузить клиентов")
                        .strong()
                        .color(egui::Color32::BLACK),
                )
                .fill(NEON_CYAN)
                .min_size(egui::vec2(165.0, 34.0));
                if ui.add_enabled(ready, button).clicked() {
                    #[cfg(not(target_os = "linux"))]
                    {
                        action = Some(AppAction::ImportRouterClients {
                            password: std::mem::take(&mut state.router_password),
                        });
                    }
                }
                ui.add(
                    egui::TextEdit::singleline(&mut state.router_password)
                        .password(true)
                        .hint_text("Пароль администратора")
                        .desired_width(210.0),
                );
            });
        });
        ui.add_space(4.0);
        ui.label(
            RichText::new(&state.router_client_status)
                .size(11.5)
                .color(TEXT_MUTED),
        );
        ui.label(
            RichText::new("Вход только в локальный роутер. Пароль не сохраняется.")
                .size(10.5)
                .color(TEXT_MUTED),
        );
    });

    ui.add_space(10.0);

    // Interactive Topology Map
    theme::card_frame().show(ui, |ui| {
        ui.horizontal(|ui| {
            ui.label(
                RichText::new("КАРТА ЛОКАЛЬНОЙ СЕТИ")
                    .size(12.5)
                    .strong()
                    .color(TEXT_PRIMARY),
            );
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.small_button("Сбросить карту").clicked() {
                    state.topology_view = topology::TopologyViewState::default();
                }
                if let Some(sel) = &state.selected_host_ip {
                    if ui.small_button(format!("Устройство {sel} →")).clicked() {
                        state.active_tab = NavTab::Devices;
                    }
                }
            });
        });
        ui.add_space(6.0);
        topology::render_topology_map(
            ui,
            &state.hosts,
            &mut state.selected_host_ip,
            &mut state.topology_view,
            state.scan_status.active,
            390.0,
        );
    });

    action
}

#[cfg(target_os = "linux")]
fn render_demo_router_card(ui: &mut Ui, state: &NetSentinelState, action: &mut Option<AppAction>) {
    theme::card_frame().show(ui, |ui| {
        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                ui.label(
                    RichText::new("?????? TP-LINK ? ????")
                        .size(12.0)
                        .strong()
                        .color(TEXT_PRIMARY),
                );
                ui.label(
                    RichText::new("?????????? ?????? ????????? ? ????")
                        .size(11.5)
                        .color(TEXT_SECONDARY),
                );
            });
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let button = egui::Button::new(
                    RichText::new("???????? ?????? ?????????")
                        .strong()
                        .color(egui::Color32::BLACK),
                )
                .fill(NEON_CYAN)
                .min_size(egui::vec2(210.0, 34.0));
                if ui.add_enabled(!state.scan_status.active, button).clicked() {
                    let iface = state.interfaces.get(state.selected_iface_idx).cloned();
                    *action = Some(AppAction::RunDiscovery(iface));
                }
            });
        });
        ui.add_space(4.0);
        ui.label(
            RichText::new(&state.router_client_status)
                .size(11.5)
                .color(TEXT_MUTED),
        );
        ui.label(
            RichText::new(
                "???? ?????????? ?????? ?????????? ??????. ???? ?????? ? ???????? ? ??????? ???.",
            )
            .size(10.5)
            .color(TEXT_MUTED),
        );
    });
}
