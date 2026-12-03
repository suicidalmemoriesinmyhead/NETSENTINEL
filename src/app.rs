use crate::core::discovery;
#[cfg(not(target_os = "linux"))]
use crate::core::discovery::DiscoveryProgress;
#[cfg(not(target_os = "linux"))]
use crate::core::monitoring::{self, MonitorUpdate};
#[cfg(not(target_os = "linux"))]
use crate::core::port_scanner::{self, PortScanProgress};
use crate::core::{
    AppSettings, HostInfo, LocalAuditReport, NavTab, NetworkInterfaceSummary, PortInfo,
    RouterAuditReport, ScanStatus, SecurityEvent, Severity, TrafficPoint, VulnerabilityFinding,
};
#[cfg(not(target_os = "linux"))]
use crate::core::{local_audit, router_audit, router_clients, vulnerability};
use crate::database::models::ScanRecord;
#[cfg(not(target_os = "linux"))]
use crate::database::storage::{AuditSnapshotPayload, Storage};
use crate::theme::{
    self, BG_SIDEBAR, BG_SURFACE, BG_VOID, BORDER_SUBTLE, NEON_CYAN, SAFE_GREEN, TEXT_MUTED,
    TEXT_PRIMARY, TEXT_SECONDARY,
};
use crate::ui;
use crate::ui::components::{cards, nav_icons, topology};
use chrono::Local;
use egui::{Color32, CornerRadius, Margin, RichText, Stroke};
use std::collections::VecDeque;
#[cfg(not(target_os = "linux"))]
use std::net::Ipv4Addr;
#[cfg(not(target_os = "linux"))]
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;
#[cfg(not(target_os = "linux"))]
use sysinfo::Networks;
use tokio::runtime::Runtime;
use tokio::sync::mpsc::{self, UnboundedReceiver, UnboundedSender};
#[cfg(not(target_os = "linux"))]
use zeroize::Zeroizing;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PortProfile {
    Quick,
    Top100,
    Custom,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReportFormat {
    Json,
    Markdown,
    Html,
}

pub enum AppAction {
    RefreshInterfaces,
    RunDiscovery(Option<NetworkInterfaceSummary>),
    #[cfg(not(target_os = "linux"))]
    ImportRouterClients {
        password: String,
    },
    ScanHostPorts {
        ip: String,
        ports: Vec<u16>,
    },
    RunLocalAudit,
    RunRouterAudit,
    RunVulnerabilityAssessment,
    RunFullAudit,
    ToggleMonitor,
    SaveSnapshotNow,
    LoadHistory,
    RestoreSnapshot(ScanRecord),
    ExportReport(ReportFormat),
}

pub enum BackendMessage {
    InterfacesUpdated(Vec<NetworkInterfaceSummary>),
    ScanStarted(String),
    ScanProgress(f32, String),
    ScanFinished,
    HostsUpdated(Vec<HostInfo>),
    RouterClientsImported(Result<Vec<HostInfo>, String>),
    HostPortDiscovered(String, PortInfo),
    HostPortsCompleted(String, Vec<PortInfo>),
    LocalAuditUpdated(LocalAuditReport, Vec<VulnerabilityFinding>),
    RouterAuditUpdated(RouterAuditReport),
    VulnsUpdated(Vec<VulnerabilityFinding>),
    MonitorTick {
        hosts: Vec<HostInfo>,
        events: Vec<SecurityEvent>,
        checked_at: String,
        new_devices: usize,
        offline_devices: usize,
        new_ports: usize,
    },
    HistoryLoaded(Vec<ScanRecord>),
    ReportExported(String),
    Event(SecurityEvent),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceSortCol {
    Ip,
    Vendor,
    Ports,
    Rtt,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SocketSortCol {
    Port,
    Pid,
    Process,
    Bind,
}

pub struct NetSentinelState {
    pub active_tab: NavTab,
    pub tab_switched_at: f64,
    pub interfaces: Vec<NetworkInterfaceSummary>,
    pub selected_iface_idx: usize,
    pub hosts: Vec<HostInfo>,
    pub router_hosts: Vec<HostInfo>,
    pub router_clients_loaded: bool,
    pub router_client_status: String,
    #[cfg(not(target_os = "linux"))]
    pub router_password: String,
    pub findings: Vec<VulnerabilityFinding>,
    pub local_audit: LocalAuditReport,
    pub router_audit: RouterAuditReport,
    pub events: Vec<SecurityEvent>,
    pub traffic_history: VecDeque<TrafficPoint>,
    pub settings: AppSettings,
    pub scan_status: ScanStatus,
    pub selected_host_ip: Option<String>,
    pub topology_view: topology::TopologyViewState,
    pub device_filter: String,
    pub device_sort: (DeviceSortCol, bool),
    pub socket_filter: String,
    pub socket_sort: (SocketSortCol, bool),
    pub vuln_filter: Option<Severity>,

    pub scanner_target_ip: String,
    pub scanner_profile: PortProfile,
    pub scanner_custom_ports: String,
    pub last_scanned_ports: Vec<PortInfo>,

    pub monitor_active: bool,
    pub monitor_new_devices: usize,
    pub monitor_offline_devices: usize,
    pub monitor_new_ports: usize,
    pub monitor_last_check: Option<String>,

    pub scan_history: Vec<ScanRecord>,
    pub last_exported_report: Option<String>,
}

impl Default for NetSentinelState {
    fn default() -> Self {
        let interfaces = discovery::list_interfaces();
        let default_target = interfaces
            .first()
            .and_then(|i| i.gateway.clone())
            .unwrap_or_else(|| "127.0.0.1".to_string());

        #[cfg(target_os = "linux")]
        let (
            hosts,
            findings,
            local_audit,
            router_audit,
            events,
            router_clients_loaded,
            router_client_status,
        ) = (
            crate::core::demo::demo_hosts(),
            crate::core::demo::demo_findings(),
            crate::core::demo::demo_local_audit(),
            crate::core::demo::demo_router_audit(),
            vec![crate::core::demo::startup_event()],
            true,
            "ДЕМО-РЕЖИМ: используются условные данные.".to_string(),
        );

        #[cfg(not(target_os = "linux"))]
        let (
            hosts,
            findings,
            local_audit,
            router_audit,
            events,
            router_clients_loaded,
            router_client_status,
        ) = (
            Vec::new(),
            Vec::new(),
            LocalAuditReport::default(),
            RouterAuditReport::default(),
            vec![SecurityEvent {
                timestamp: Local::now().format("%H:%M:%S").to_string(),
                severity: Severity::Info,
                category: "SYSTEM".to_string(),
                message: "NETSENTINEL запущен. Готов к проверке разрешённой локальной сети."
                    .to_string(),
            }],
            false,
            "Список роутера ещё не загружен.".to_string(),
        );

        Self {
            active_tab: NavTab::Dashboard,
            tab_switched_at: 0.0,
            interfaces,
            selected_iface_idx: 0,
            router_hosts: hosts.clone(),
            hosts,
            router_clients_loaded,
            router_client_status,
            #[cfg(not(target_os = "linux"))]
            router_password: String::new(),
            findings,
            local_audit,
            router_audit,
            events,
            traffic_history: VecDeque::with_capacity(90),
            settings: AppSettings::default(),
            scan_status: ScanStatus::default(),
            selected_host_ip: None,
            topology_view: topology::TopologyViewState::default(),
            device_filter: String::new(),
            device_sort: (DeviceSortCol::Ip, true),
            socket_filter: String::new(),
            socket_sort: (SocketSortCol::Port, true),
            vuln_filter: None,
            scanner_target_ip: default_target,
            scanner_profile: PortProfile::Quick,
            scanner_custom_ports: "21,22,23,53,80,135,139,443,445,3389,5900,8080,8443".to_string(),
            last_scanned_ports: Vec::new(),
            monitor_active: false,
            monitor_new_devices: 0,
            monitor_offline_devices: 0,
            monitor_new_ports: 0,
            monitor_last_check: None,
            scan_history: Vec::new(),
            last_exported_report: None,
        }
    }
}

impl NetSentinelState {
    pub fn compute_security_score(&self) -> u32 {
        let penalty: u32 = self.findings.iter().map(|f| f.severity.weight()).sum();
        100u32.saturating_sub(penalty)
    }

    pub fn firewall_summary(&self) -> (String, String, Color32) {
        if self.local_audit.firewall_profiles.is_empty() {
            return (
                "Не проверено".to_string(),
                "Запустите аудит компьютера".to_string(),
                TEXT_SECONDARY,
            );
        }
        let enabled_count = self
            .local_audit
            .firewall_profiles
            .iter()
            .filter(|p| p.enabled == Some(true))
            .count();
        let total = self.local_audit.firewall_profiles.len();
        if enabled_count == total {
            (
                "Защита включена".to_string(),
                format!("Профили включены: {enabled_count}/{total}"),
                SAFE_GREEN,
            )
        } else {
            (
                "Есть проблемы".to_string(),
                format!("Профили включены: {enabled_count}/{total}"),
                theme::CRIT_RED,
            )
        }
    }

    pub fn active_subnet_label(&self) -> String {
        self.interfaces
            .get(self.selected_iface_idx)
            .map(|i| format!("{} ({})", i.cidr, i.ip))
            .unwrap_or_else(|| "Нет активной подсети".to_string())
    }

    pub fn merge_findings(
        &mut self,
        prefix_to_replace: &str,
        new_items: Vec<VulnerabilityFinding>,
    ) {
        self.findings
            .retain(|f| !f.id.starts_with(prefix_to_replace));
        for item in new_items {
            if !self.findings.iter().any(|existing| existing.id == item.id) {
                self.findings.push(item);
            }
        }
        self.findings.sort_by(|a, b| b.severity.cmp(&a.severity));
    }
}

pub struct NetSentinelApp {
    pub state: NetSentinelState,
    runtime: Arc<Runtime>,
    tx: UnboundedSender<BackendMessage>,
    rx: UnboundedReceiver<BackendMessage>,
    monitor_stop_tx: Option<tokio::sync::watch::Sender<bool>>,
    settings_watch_tx: tokio::sync::watch::Sender<AppSettings>,
    #[cfg(not(target_os = "linux"))]
    networks: Networks,
    brand_icon: egui::TextureHandle,
    audit_play_icon: egui::TextureHandle,
    start_time: Instant,
    last_sample: Instant,
}

impl NetSentinelApp {
    pub fn new(cc: &eframe::CreationContext<'_>, runtime: Arc<Runtime>) -> Self {
        theme::apply_theme(&cc.egui_ctx);
        let brand_icon = ui::components::assets::texture_from_png(
            &cc.egui_ctx,
            "netsentinel-brand-icon",
            include_bytes!("../assets/netsentinel_icon.png"),
        );
        let audit_play_icon = ui::components::assets::texture_from_png(
            &cc.egui_ctx,
            "netsentinel-audit-play-icon",
            include_bytes!("../assets/audit_play.png"),
        );
        #[cfg(not(target_os = "linux"))]
        let networks =
            Networks::new_with_refreshed_list().expect("Failed to initialize sysinfo Networks");
        let now = Instant::now();
        let (tx, rx) = mpsc::unbounded_channel();
        let state = NetSentinelState::default();
        let (settings_watch_tx, _) = tokio::sync::watch::channel(state.settings.clone());

        let mut app = Self {
            state,
            runtime,
            tx,
            rx,
            monitor_stop_tx: None,
            settings_watch_tx,
            #[cfg(not(target_os = "linux"))]
            networks,
            brand_icon,
            audit_play_icon,
            start_time: now,
            last_sample: now,
        };

        // Load saved SQLite history at startup
        app.dispatch(AppAction::LoadHistory);
        app
    }

    fn sample_network_telemetry(&mut self) {
        let elapsed_since_sample = self.last_sample.elapsed().as_secs_f64();
        if elapsed_since_sample < 1.0 {
            return;
        }
        #[cfg(target_os = "linux")]
        let (rx_bytes, tx_bytes) = {
            let phase = self.start_time.elapsed().as_secs_f64() * 0.8;
            (
                (42_000.0 + phase.sin().abs() * 31_000.0) as u64,
                (9_000.0 + (phase * 0.7).cos().abs() * 12_000.0) as u64,
            )
        };

        #[cfg(not(target_os = "linux"))]
        let (rx_bytes, tx_bytes) = {
            self.networks.refresh(true);
            let mut rx_bytes = 0u64;
            let mut tx_bytes = 0u64;
            for (_name, data) in &self.networks {
                rx_bytes = rx_bytes.saturating_add(data.received());
                tx_bytes = tx_bytes.saturating_add(data.transmitted());
            }
            (rx_bytes, tx_bytes)
        };
        let rx_kbps = (rx_bytes as f64 / 1024.0) / elapsed_since_sample.max(0.1);
        let tx_kbps = (tx_bytes as f64 / 1024.0) / elapsed_since_sample.max(0.1);
        self.last_sample = Instant::now();

        self.state.traffic_history.push_back(TrafficPoint {
            elapsed_secs: self.start_time.elapsed().as_secs_f64(),
            rx_kbps,
            tx_kbps,
        });
        while self.state.traffic_history.len() > 90 {
            self.state.traffic_history.pop_front();
        }
    }

    fn drain_messages(&mut self) {
        while let Ok(msg) = self.rx.try_recv() {
            match msg {
                BackendMessage::InterfacesUpdated(ifaces) => {
                    self.state.interfaces = ifaces;
                    if self.state.selected_iface_idx >= self.state.interfaces.len() {
                        self.state.selected_iface_idx = 0;
                    }
                }
                BackendMessage::ScanStarted(name) => {
                    self.state.scan_status = ScanStatus {
                        active: true,
                        task_name: name,
                        progress: 0.05,
                        detail: "Подготовка проверок…".to_string(),
                    };
                }
                BackendMessage::ScanProgress(p, detail) => {
                    self.state.scan_status.active = true;
                    self.state.scan_status.progress = p;
                    self.state.scan_status.detail = detail;
                }
                BackendMessage::ScanFinished => {
                    self.state.scan_status.active = false;
                    self.state.scan_status.progress = 1.0;
                    self.state.scan_status.detail = "Ожидание запуска".to_string();
                }
                BackendMessage::HostsUpdated(new_hosts) => {
                    // Preserve existing scanned port details where IP matches
                    let old_hosts = std::mem::take(&mut self.state.hosts);
                    let mut merged = Vec::with_capacity(new_hosts.len());
                    for mut nh in new_hosts {
                        if let Some(old) = old_hosts.iter().find(|o| o.ip == nh.ip) {
                            if nh.open_ports.is_empty() && !old.open_ports.is_empty() {
                                nh.open_ports = old.open_ports.clone();
                            }
                            nh.first_seen = old.first_seen.clone();
                        }
                        merged.push(nh);
                    }
                    self.state.hosts = merged;
                }
                BackendMessage::RouterClientsImported(Ok(hosts)) => {
                    let count = hosts.len();
                    self.state.router_hosts = hosts.clone();
                    self.state.router_clients_loaded = true;
                    self.state.hosts = hosts;
                    self.state.router_client_status =
                        format!("Источник: подключённые клиенты TP-Link · устройств: {count}.");
                    self.state.events.push(SecurityEvent {
                        timestamp: Local::now().format("%H:%M:%S").to_string(),
                        severity: Severity::Info,
                        category: "ROUTER".to_string(),
                        message: format!(
                            "Из роутера загружен онлайн-список клиентов: {count} устройств."
                        ),
                    });
                }
                BackendMessage::RouterClientsImported(Err(error)) => {
                    self.state.router_client_status = error;
                }
                BackendMessage::HostPortDiscovered(ip, port) => {
                    if self.state.scanner_target_ip == ip {
                        if !self
                            .state
                            .last_scanned_ports
                            .iter()
                            .any(|p| p.port == port.port)
                        {
                            self.state.last_scanned_ports.push(port.clone());
                            self.state.last_scanned_ports.sort_by_key(|p| p.port);
                        }
                    }
                    if let Some(host) = self.state.hosts.iter_mut().find(|h| h.ip == ip) {
                        if !host.open_ports.iter().any(|p| p.port == port.port) {
                            host.open_ports.push(port);
                            host.open_ports.sort_by_key(|p| p.port);
                        }
                    }
                }
                BackendMessage::HostPortsCompleted(ip, ports) => {
                    if self.state.scanner_target_ip == ip {
                        self.state.last_scanned_ports = ports.clone();
                    }
                    if let Some(host) = self.state.hosts.iter_mut().find(|h| h.ip == ip) {
                        host.open_ports = ports;
                    }
                }
                BackendMessage::LocalAuditUpdated(report, local_findings) => {
                    self.state.local_audit = report;
                    self.state.merge_findings("LOCAL-", local_findings);
                }
                BackendMessage::RouterAuditUpdated(report) => {
                    let rf = report.findings.clone();
                    self.state.router_audit = report;
                    self.state.merge_findings("ROUTER-", rf);
                }
                BackendMessage::VulnsUpdated(vulns) => {
                    self.state.merge_findings("NET-", vulns.clone());
                    self.state.merge_findings("CVE-", vulns);
                }
                BackendMessage::MonitorTick {
                    hosts,
                    events,
                    checked_at,
                    new_devices,
                    offline_devices,
                    new_ports,
                } => {
                    self.state.hosts = hosts;
                    self.state.monitor_last_check = Some(checked_at);
                    self.state.monitor_new_devices += new_devices;
                    self.state.monitor_offline_devices += offline_devices;
                    self.state.monitor_new_ports += new_ports;
                    self.state.events.extend(events);
                }
                BackendMessage::HistoryLoaded(records) => {
                    self.state.scan_history = records;
                }
                BackendMessage::ReportExported(path) => {
                    self.state.last_exported_report = Some(path);
                }
                BackendMessage::Event(ev) => {
                    self.state.events.push(ev);
                    if self.state.events.len() > 300 {
                        let excess = self.state.events.len() - 300;
                        self.state.events.drain(0..excess);
                    }
                }
            }
        }
    }

    fn dispatch(&mut self, action: AppAction) {
        #[cfg(target_os = "linux")]
        self.dispatch_demo(action);

        #[cfg(not(target_os = "linux"))]
        self.dispatch_native(action);
    }

    #[cfg(target_os = "linux")]
    fn dispatch_demo(&mut self, action: AppAction) {
        let tx = self.tx.clone();
        match action {
            AppAction::RefreshInterfaces => {
                let _ = tx.send(BackendMessage::InterfacesUpdated(
                    crate::core::demo::demo_interfaces(),
                ));
            }
            AppAction::RunDiscovery(_) => self.dispatch_demo_discovery(),
            AppAction::ScanHostPorts { ip, .. } => {
                self.state.scanner_target_ip = ip.clone();
                self.runtime.spawn(async move {
                    run_demo_progress(
                        &tx,
                        "Демонстрационная проверка портов",
                        &[
                            "ДЕМО · подготавливаем условные ответы…",
                            "ДЕМО · сопоставляем примеры служб…",
                        ],
                    )
                    .await;
                    let ports = crate::core::demo::demo_hosts()
                        .into_iter()
                        .find(|host| host.ip == ip)
                        .map(|host| host.open_ports)
                        .unwrap_or_default();
                    let _ = tx.send(BackendMessage::HostPortsCompleted(ip, ports));
                    let _ = tx.send(BackendMessage::ScanFinished);
                });
            }
            AppAction::RunLocalAudit => {
                self.runtime.spawn(async move {
                    run_demo_progress(
                        &tx,
                        "Демонстрационная проверка Linux",
                        &[
                            "ДЕМО · показываем условные службы…",
                            "ДЕМО · показываем условный профиль firewall…",
                        ],
                    )
                    .await;
                    let local_finding = crate::core::demo::demo_findings()
                        .into_iter()
                        .filter(|finding| finding.id == "DEMO-FIREWALL-RULE")
                        .collect();
                    let _ = tx.send(BackendMessage::LocalAuditUpdated(
                        crate::core::demo::demo_local_audit(),
                        local_finding,
                    ));
                    let _ = tx.send(BackendMessage::ScanFinished);
                });
            }
            AppAction::RunRouterAudit => {
                self.runtime.spawn(async move {
                    run_demo_progress(
                        &tx,
                        "Демонстрационная проверка роутера",
                        &[
                            "ДЕМО · проверяем условный шлюз…",
                            "ДЕМО · формируем пример замечания…",
                        ],
                    )
                    .await;
                    let _ = tx.send(BackendMessage::RouterAuditUpdated(
                        crate::core::demo::demo_router_audit(),
                    ));
                    let _ = tx.send(BackendMessage::ScanFinished);
                });
            }
            AppAction::RunVulnerabilityAssessment => {
                self.runtime.spawn(async move {
                    run_demo_progress(
                        &tx,
                        "Демонстрационная оценка замечаний",
                        &[
                            "ДЕМО · сверяем условные версии…",
                            "ДЕМО · добавляем примеры замечаний…",
                        ],
                    )
                    .await;
                    let _ = tx.send(BackendMessage::VulnsUpdated(
                        crate::core::demo::demo_findings(),
                    ));
                    let _ = tx.send(BackendMessage::ScanFinished);
                });
            }
            AppAction::RunFullAudit => {
                self.runtime.spawn(async move {
                    run_demo_progress(
                        &tx,
                        "Полный аудит · ДЕМО",
                        &[
                            "ДЕМО 1/5 · загружаем условные устройства…",
                            "ДЕМО 2/5 · показываем пример портов…",
                            "ДЕМО 3/5 · показываем локальный отчёт Linux…",
                            "ДЕМО 4/5 · показываем отчёт роутера…",
                            "ДЕМО 5/5 · формируем условные замечания…",
                        ],
                    )
                    .await;
                    let hosts = crate::core::demo::demo_hosts();
                    let _ = tx.send(BackendMessage::HostsUpdated(hosts));
                    let local_finding = crate::core::demo::demo_findings()
                        .into_iter()
                        .filter(|finding| finding.id == "DEMO-FIREWALL-RULE")
                        .collect();
                    let _ = tx.send(BackendMessage::LocalAuditUpdated(
                        crate::core::demo::demo_local_audit(),
                        local_finding,
                    ));
                    let _ = tx.send(BackendMessage::RouterAuditUpdated(
                        crate::core::demo::demo_router_audit(),
                    ));
                    let _ = tx.send(BackendMessage::VulnsUpdated(
                        crate::core::demo::demo_findings(),
                    ));
                    let _ = tx.send(BackendMessage::Event(SecurityEvent {
                        timestamp: Local::now().format("%H:%M:%S").to_string(),
                        severity: Severity::Info,
                        category: "DEMO".to_string(),
                        message:
                            "Демо-аудит завершён; реальная сеть и настройки Linux не проверялись."
                                .to_string(),
                    }));
                    let _ = tx.send(BackendMessage::ScanFinished);
                });
            }
            AppAction::ToggleMonitor => {
                self.state.monitor_active = !self.state.monitor_active;
                self.state.events.push(SecurityEvent {
                    timestamp: Local::now().format("%H:%M:%S").to_string(),
                    severity: Severity::Info,
                    category: "DEMO".to_string(),
                    message: if self.state.monitor_active {
                        "Демонстрационный мониторинг включён; значения условные.".to_string()
                    } else {
                        "Демонстрационный мониторинг остановлен.".to_string()
                    },
                });
            }
            AppAction::SaveSnapshotNow => {
                self.state.events.push(SecurityEvent {
                    timestamp: Local::now().format("%H:%M:%S").to_string(),
                    severity: Severity::Info,
                    category: "DEMO".to_string(),
                    message: "Снимок пропущен: Linux demo не записывает данные на диск."
                        .to_string(),
                });
            }
            AppAction::LoadHistory => self.state.scan_history.clear(),
            AppAction::RestoreSnapshot(_) => {
                self.state.hosts = crate::core::demo::demo_hosts();
                self.state.findings = crate::core::demo::demo_findings();
            }
            AppAction::ExportReport(_) => {
                self.state.last_exported_report =
                    Some("ДЕМО: пример отчёта, файл не создавался.".to_string());
            }
        }
    }

    #[cfg(target_os = "linux")]
    fn dispatch_demo_discovery(&mut self) {
        self.state.router_clients_loaded = true;
        self.state.router_client_status =
            "ДЕМО-РЕЖИМ: показан условный список устройств.".to_string();
        let tx = self.tx.clone();
        self.runtime.spawn(async move {
            run_demo_progress(
                &tx,
                "Демонстрационный поиск устройств",
                &[
                    "ДЕМО 1/3 · проверяем условную подсеть…",
                    "ДЕМО 2/3 · сопоставляем примеры MAC и имён…",
                    "ДЕМО 3/3 · готовим условную карту сети…",
                ],
            )
            .await;
            let _ = tx.send(BackendMessage::HostsUpdated(crate::core::demo::demo_hosts()));
            let _ = tx.send(BackendMessage::ScanFinished);
        });
    }

    #[cfg(not(target_os = "linux"))]
    fn dispatch_native(&mut self, action: AppAction) {
        let _ = self.settings_watch_tx.send(self.state.settings.clone());
        let tx = self.tx.clone();
        let settings = self.state.settings.clone();

        match action {
            AppAction::RefreshInterfaces => {
                self.runtime.spawn_blocking(move || {
                    let ifaces = discovery::list_interfaces();
                    let _ = tx.send(BackendMessage::InterfacesUpdated(ifaces));
                });
            }
            AppAction::RunDiscovery(iface) => {
                self.state.router_clients_loaded = false;
                self.state.router_client_status =
                    "Показан результат обычного сетевого поиска устройств.".to_string();
                self.runtime.spawn(async move {
                    let (dtx, mut drx) = mpsc::unbounded_channel();
                    let fwd_tx = tx.clone();
                    let fwd = tokio::spawn(async move {
                        while let Some(item) = drx.recv().await {
                            match item {
                                DiscoveryProgress::Started(s) => {
                                    let _ = fwd_tx.send(BackendMessage::ScanStarted(s));
                                }
                                DiscoveryProgress::Progress(p, d) => {
                                    let _ = fwd_tx.send(BackendMessage::ScanProgress(p, d));
                                }
                                DiscoveryProgress::Event(e) => {
                                    let _ = fwd_tx.send(BackendMessage::Event(e));
                                }
                                DiscoveryProgress::Completed(hosts) => {
                                    let _ = fwd_tx.send(BackendMessage::HostsUpdated(hosts));
                                }
                            }
                        }
                    });
                    let _ = discovery::run_discovery(iface, settings, dtx).await;
                    let _ = fwd.await;
                    let _ = tx.send(BackendMessage::ScanFinished);
                });
            }
            AppAction::ImportRouterClients { password } => {
                let password = Zeroizing::new(password);
                let gateway = self
                    .state
                    .interfaces
                    .get(self.state.selected_iface_idx)
                    .and_then(|iface| iface.gateway.as_deref())
                    .and_then(|gateway| gateway.parse::<Ipv4Addr>().ok());
                let Some(gateway) = gateway else {
                    self.state.router_client_status =
                        "Не найден шлюз для выбранного сетевого подключения.".to_string();
                    return;
                };
                let tx = self.tx.clone();
                self.state.router_client_status = "Подключаемся к локальному роутеру…".to_string();
                self.runtime.spawn(async move {
                    let _ = tx.send(BackendMessage::ScanStarted(
                        "Загрузка списка устройств роутера".to_string(),
                    ));
                    let _ = tx.send(BackendMessage::ScanProgress(
                        0.3,
                        "Выполняем вход и читаем только список подключённых клиентов…".to_string(),
                    ));
                    let result =
                        router_clients::read_tp_link_clients(gateway, password.as_str()).await;
                    let _ = tx.send(BackendMessage::RouterClientsImported(result));
                    let _ = tx.send(BackendMessage::ScanFinished);
                });
            }
            AppAction::ScanHostPorts { ip, ports } => {
                self.state.last_scanned_ports.clear();
                self.runtime.spawn(async move {
                    let (ptx, mut prx) = mpsc::unbounded_channel();
                    let fwd_tx = tx.clone();
                    let fwd = tokio::spawn(async move {
                        while let Some(item) = prx.recv().await {
                            match item {
                                PortScanProgress::Started(s) => {
                                    let _ = fwd_tx.send(BackendMessage::ScanStarted(s));
                                }
                                PortScanProgress::Progress(p, d) => {
                                    let _ = fwd_tx.send(BackendMessage::ScanProgress(p, d));
                                }
                                PortScanProgress::PortFound(host_ip, port) => {
                                    let _ = fwd_tx
                                        .send(BackendMessage::HostPortDiscovered(host_ip, port));
                                }
                                PortScanProgress::Event(e) => {
                                    let _ = fwd_tx.send(BackendMessage::Event(e));
                                }
                                PortScanProgress::Completed(host_ip, list) => {
                                    let _ = fwd_tx
                                        .send(BackendMessage::HostPortsCompleted(host_ip, list));
                                }
                            }
                        }
                    });
                    let _ = port_scanner::scan_host_ports(ip, ports, settings, ptx).await;
                    let _ = fwd.await;
                    let _ = tx.send(BackendMessage::ScanFinished);
                });
            }
            AppAction::RunLocalAudit => {
                self.runtime.spawn_blocking(move || {
                    let _ = tx.send(BackendMessage::ScanStarted(
                        "Проверка компьютера".to_string(),
                    ));
                    let _ = tx.send(BackendMessage::ScanProgress(
                        0.35,
                        "Проверяем порты, процессы и брандмауэр…".to_string(),
                    ));
                    let (report, findings, events) = local_audit::run_local_audit();
                    for ev in events {
                        let _ = tx.send(BackendMessage::Event(ev));
                    }
                    let _ = tx.send(BackendMessage::LocalAuditUpdated(report, findings));
                    let _ = tx.send(BackendMessage::ScanFinished);
                });
            }
            AppAction::RunRouterAudit => {
                self.runtime.spawn(async move {
                    let _ = tx.send(BackendMessage::ScanStarted("Проверка роутера".to_string()));
                    let _ = tx.send(BackendMessage::ScanProgress(
                        0.3,
                        "Проверяем доступность панели управления…".to_string(),
                    ));
                    let (report, events) = router_audit::run_router_audit(settings).await;
                    for ev in events {
                        let _ = tx.send(BackendMessage::Event(ev));
                    }
                    let _ = tx.send(BackendMessage::RouterAuditUpdated(report));
                    let _ = tx.send(BackendMessage::ScanFinished);
                });
            }
            AppAction::RunVulnerabilityAssessment => {
                let hosts = self.state.hosts.clone();
                let online_cve = settings.enable_online_cve_lookup;
                self.runtime.spawn(async move {
                    let _ = tx.send(BackendMessage::ScanStarted(
                        "Проверка потенциальных уязвимостей".to_string(),
                    ));
                    let _ = tx.send(BackendMessage::ScanProgress(
                        0.4,
                        "Сверяем сведения о службах и настройках…".to_string(),
                    ));
                    let (vulns, events) =
                        vulnerability::assess_vulnerabilities(&hosts, online_cve).await;
                    for ev in events {
                        let _ = tx.send(BackendMessage::Event(ev));
                    }
                    let _ = tx.send(BackendMessage::VulnsUpdated(vulns));
                    let _ = tx.send(BackendMessage::ScanFinished);
                });
            }
            AppAction::RunFullAudit => {
                let chosen_iface = self
                    .state
                    .interfaces
                    .get(self.state.selected_iface_idx)
                    .cloned();
                let subnet_label = self.state.active_subnet_label();
                let router_hosts = self.state.router_hosts.clone();
                let router_clients_loaded = self.state.router_clients_loaded;
                self.runtime.spawn(async move {
                    let _ = tx.send(BackendMessage::ScanStarted("Полный аудит".to_string()));

                    // 1. Network Discovery
                    let mut hosts = if router_clients_loaded {
                        let _ = tx.send(BackendMessage::ScanProgress(
                            0.1,
                            "Этап 1/5: используем подтверждённый список клиентов TP-Link…"
                                .to_string(),
                        ));
                        router_hosts
                    } else {
                        let _ = tx.send(BackendMessage::ScanProgress(
                            0.1,
                            "Этап 1/5: поиск устройств в локальной сети…".to_string(),
                        ));
                        let (dtx, _) = mpsc::unbounded_channel();
                        discovery::run_discovery(chosen_iface, settings.clone(), dtx).await
                    };
                    let _ = tx.send(BackendMessage::HostsUpdated(hosts.clone()));

                    // 2. Port Scan across discovered hosts (using configured quick profile)
                    let ports_to_scan = port_scanner::parse_port_spec(&settings.custom_port_list);
                    let total_h = hosts.len().max(1);
                    for (idx, host) in hosts.iter_mut().enumerate() {
                        let pct = 0.25 + 0.35 * (idx as f32 / total_h as f32);
                        let _ = tx.send(BackendMessage::ScanProgress(
                            pct,
                            format!(
                                "Этап 2/5: проверяем порты {} ({}/{})…",
                                host.ip,
                                idx + 1,
                                total_h
                            ),
                        ));
                        let (ptx, _) = mpsc::unbounded_channel();
                        let open = port_scanner::scan_host_ports(
                            host.ip.clone(),
                            ports_to_scan.clone(),
                            settings.clone(),
                            ptx,
                        )
                        .await;
                        host.open_ports = open.clone();
                        let _ = tx.send(BackendMessage::HostPortsCompleted(host.ip.clone(), open));
                    }

                    // 3. Local PC Security Audit
                    let _ = tx.send(BackendMessage::ScanProgress(
                        0.68,
                        "Этап 3/5: проверка компьютера и брандмауэра…".to_string(),
                    ));
                    let (local_report, local_findings, local_events) =
                        tokio::task::spawn_blocking(local_audit::run_local_audit)
                            .await
                            .unwrap_or_default();
                    for ev in local_events {
                        let _ = tx.send(BackendMessage::Event(ev));
                    }
                    let _ = tx.send(BackendMessage::LocalAuditUpdated(
                        local_report.clone(),
                        local_findings.clone(),
                    ));

                    // 4. Router Security Audit
                    let _ = tx.send(BackendMessage::ScanProgress(
                        0.80,
                        "Этап 4/5: проверка основного шлюза…".to_string(),
                    ));
                    let (router_report, router_events) =
                        router_audit::run_router_audit(settings.clone()).await;
                    for ev in router_events {
                        let _ = tx.send(BackendMessage::Event(ev));
                    }
                    let _ = tx.send(BackendMessage::RouterAuditUpdated(router_report.clone()));

                    // 5. Vulnerability Assessment
                    let _ = tx.send(BackendMessage::ScanProgress(
                        0.90,
                        "Этап 5/5: сверка версий и оценка рисков…".to_string(),
                    ));
                    let (net_vulns, vuln_events) = vulnerability::assess_vulnerabilities(
                        &hosts,
                        settings.enable_online_cve_lookup,
                    )
                    .await;
                    for ev in vuln_events {
                        let _ = tx.send(BackendMessage::Event(ev));
                    }
                    let _ = tx.send(BackendMessage::VulnsUpdated(net_vulns.clone()));

                    // Combine findings and save snapshot in SQLite
                    let mut all_findings = Vec::new();
                    all_findings.extend(local_findings);
                    all_findings.extend(router_report.findings.clone());
                    all_findings.extend(net_vulns);
                    let penalty: u32 = all_findings.iter().map(|f| f.severity.weight()).sum();
                    let score = 100u32.saturating_sub(penalty);

                    let payload = AuditSnapshotPayload {
                        hosts,
                        local_audit: local_report,
                        router_audit: router_report,
                        findings: all_findings,
                    };
                    if let Ok(db) = Storage::open_default() {
                        let _ = db.save_scan("Полный аудит", &subnet_label, score, &payload);
                        if let Ok(recs) = db.list_scans(50) {
                            let _ = tx.send(BackendMessage::HistoryLoaded(recs));
                        }
                    }

                    let _ = tx.send(BackendMessage::Event(SecurityEvent {
                        timestamp: Local::now().format("%H:%M:%S").to_string(),
                        severity: Severity::Info,
                        category: "AUDIT".to_string(),
                        message: format!(
                            "Полный аудит завершён. Общая оценка безопасности: {score}/100."
                        ),
                    }));
                    let _ = tx.send(BackendMessage::ScanFinished);
                });
            }
            AppAction::ToggleMonitor => {
                if self.state.monitor_active {
                    if let Some(stop_tx) = self.monitor_stop_tx.take() {
                        let _ = stop_tx.send(true);
                    }
                    self.state.monitor_active = false;
                    self.state.events.push(SecurityEvent {
                        timestamp: Local::now().format("%H:%M:%S").to_string(),
                        severity: Severity::Info,
                        category: "MONITOR".to_string(),
                        message: "Мониторинг безопасности остановлен.".to_string(),
                    });
                } else {
                    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
                    self.monitor_stop_tx = Some(stop_tx);
                    self.state.monitor_active = true;
                    let baseline = monitoring::snapshot_from_hosts(&self.state.hosts);
                    let settings_rx = self.settings_watch_tx.subscribe();

                    self.runtime.spawn(async move {
                        let (mtx, mut mrx) = mpsc::unbounded_channel();
                        let fwd_tx = tx.clone();
                        let fwd = tokio::spawn(async move {
                            while let Some(MonitorUpdate::TickCompleted {
                                hosts,
                                events,
                                checked_at,
                                new_devices,
                                offline_devices,
                                new_ports,
                            }) = mrx.recv().await
                            {
                                let _ = fwd_tx.send(BackendMessage::MonitorTick {
                                    hosts,
                                    events,
                                    checked_at,
                                    new_devices,
                                    offline_devices,
                                    new_ports,
                                });
                            }
                        });
                        monitoring::run_monitor_loop(baseline, settings_rx, stop_rx, mtx).await;
                        let _ = fwd.await;
                    });
                }
            }
            AppAction::SaveSnapshotNow => {
                let subnet = self.state.active_subnet_label();
                let score = self.state.compute_security_score();
                let payload = AuditSnapshotPayload {
                    hosts: self.state.hosts.clone(),
                    local_audit: self.state.local_audit.clone(),
                    router_audit: self.state.router_audit.clone(),
                    findings: self.state.findings.clone(),
                };
                self.runtime.spawn_blocking(move || {
                    if let Ok(db) = Storage::open_default() {
                        let _ = db.save_scan("Снимок состояния", &subnet, score, &payload);
                        if let Ok(recs) = db.list_scans(50) {
                            let _ = tx.send(BackendMessage::HistoryLoaded(recs));
                        }
                    }
                });
            }
            AppAction::LoadHistory => {
                self.runtime.spawn_blocking(move || {
                    if let Ok(db) = Storage::open_default() {
                        if let Ok(recs) = db.list_scans(50) {
                            let _ = tx.send(BackendMessage::HistoryLoaded(recs));
                        }
                    }
                });
            }
            AppAction::RestoreSnapshot(rec) => {
                if let Ok(payload) = serde_json::from_str::<AuditSnapshotPayload>(&rec.payload_json)
                {
                    self.state.hosts = payload.hosts;
                    self.state.local_audit = payload.local_audit;
                    self.state.router_audit = payload.router_audit;
                    self.state.findings = payload.findings;
                    self.state.events.push(SecurityEvent {
                        timestamp: Local::now().format("%H:%M:%S").to_string(),
                        severity: Severity::Info,
                        category: "REPORTS".to_string(),
                        message: format!("Восстановлен снимок №{} от {}.", rec.id, rec.timestamp),
                    });
                }
            }
            AppAction::ExportReport(fmt) => {
                let score = self.state.compute_security_score();
                let subnet = self.state.active_subnet_label();
                let payload = AuditSnapshotPayload {
                    hosts: self.state.hosts.clone(),
                    local_audit: self.state.local_audit.clone(),
                    router_audit: self.state.router_audit.clone(),
                    findings: self.state.findings.clone(),
                };
                self.runtime.spawn_blocking(move || {
                    if let Ok(path) = write_report_file(fmt, &subnet, score, &payload) {
                        let _ = tx.send(BackendMessage::ReportExported(path));
                    }
                });
            }
        }
    }
}

#[cfg(target_os = "linux")]
async fn run_demo_progress(tx: &UnboundedSender<BackendMessage>, task: &str, stages: &[&str]) {
    let _ = tx.send(BackendMessage::ScanStarted(task.to_string()));
    for (index, stage) in stages.iter().enumerate() {
        let progress = 0.1 + 0.78 * (index + 1) as f32 / stages.len().max(1) as f32;
        let _ = tx.send(BackendMessage::ScanProgress(
            progress.min(0.92),
            (*stage).to_string(),
        ));
        tokio::time::sleep(std::time::Duration::from_millis(520)).await;
    }
}

#[cfg(not(target_os = "linux"))]
fn write_report_file(
    fmt: ReportFormat,
    subnet: &str,
    score: u32,
    payload: &AuditSnapshotPayload,
) -> std::io::Result<String> {
    let dir = std::env::current_dir()
        .unwrap_or_else(|_| PathBuf::from("."))
        .join("reports");
    std::fs::create_dir_all(&dir)?;
    let ts = Local::now().format("%Y%m%d_%H%M%S");

    let (ext, content) = match fmt {
        ReportFormat::Json => (
            "json",
            serde_json::to_string_pretty(payload).unwrap_or_else(|_| "{}".to_string()),
        ),
        ReportFormat::Markdown => ("md", render_markdown_report(subnet, score, payload)),
        ReportFormat::Html => ("html", render_html_report(subnet, score, payload)),
    };

    let path = dir.join(format!("netsentinel_report_{ts}.{ext}"));
    std::fs::write(&path, content)?;
    Ok(path.to_string_lossy().to_string())
}

#[cfg(not(target_os = "linux"))]
fn render_markdown_report(subnet: &str, score: u32, p: &AuditSnapshotPayload) -> String {
    let mut out = format!(
        "# Отчёт проверки безопасности NETSENTINEL\n\n- **Дата:** {}\n- **Подсеть:** `{}`\n- **Общая оценка:** **{}/100**\n- **Найдено устройств:** {}\n- **Замечаний:** {}\n\n## Замечания\n\n",
        Local::now().format("%Y-%m-%d %H:%M:%S"),
        subnet,
        score,
        p.hosts.len(),
        p.findings.len()
    );

    for f in &p.findings {
        out.push_str(&format!(
            "### [{}] {} (`{}`)\n- **Служба:** {}\n- **Основание оценки:** {}\n- **Описание:** {}\n- **Рекомендация:** {}\n\n",
            f.severity.label(),
            f.title,
            f.target,
            f.service,
            f.confidence_note,
            f.explanation,
            f.remediation
        ));
    }

    out.push_str("## Устройства в сети\n\n| IP-адрес | MAC-адрес | Производитель | Тип | Открытые порты |\n|---|---|---|---|---|\n");
    for h in &p.hosts {
        let ports: Vec<String> = h
            .open_ports
            .iter()
            .map(|pt| format!("{}/{}", pt.port, pt.service))
            .collect();
        out.push_str(&format!(
            "| {} | {} | {} | {} | {} |\n",
            h.ip,
            h.mac.as_deref().unwrap_or("-"),
            h.vendor,
            h.device_type.label(),
            if ports.is_empty() {
                "-".to_string()
            } else {
                ports.join(", ")
            }
        ));
    }
    out
}

#[cfg(not(target_os = "linux"))]
fn render_html_report(subnet: &str, score: u32, p: &AuditSnapshotPayload) -> String {
    let mut rows = String::new();
    for f in &p.findings {
        rows.push_str(&format!(
            "<tr><td><strong>{}</strong></td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>",
            f.severity.label(),
            html_escape(&f.target),
            html_escape(&f.title),
            html_escape(&f.confidence_note),
            html_escape(&f.remediation)
        ));
    }
    format!(
        r#"<!DOCTYPE html>
<html lang="ru"><head><meta charset="utf-8"><title>Отчёт NETSENTINEL</title>
<style>
body{{background:#090909;color:#f2f2f2;font-family:Segoe UI,Arial,sans-serif;padding:28px;}}
h1{{color:#f5f5f5;}} table{{width:100%;border-collapse:collapse;margin-top:16px;}}
th,td{{border:1px solid #363739;padding:10px;text-align:left;font-size:13px;}}
th{{background:#171718;color:#f5f5f5;}} tr:nth-child(even){{background:#101011;}}
</style></head><body>
<h1>NETSENTINEL — отчёт проверки безопасности</h1>
<p><strong>Дата:</strong> {} | <strong>Подсеть:</strong> {} | <strong>Общая оценка:</strong> {}/100 | <strong>Устройств:</strong> {} | <strong>Замечаний:</strong> {}</p>
<table><thead><tr><th>Уровень риска</th><th>Цель</th><th>Замечание</th><th>Основание оценки</th><th>Рекомендация</th></tr></thead><tbody>{}</tbody></table>
</body></html>"#,
        Local::now().format("%Y-%m-%d %H:%M:%S"),
        html_escape(subnet),
        score,
        p.hosts.len(),
        p.findings.len(),
        rows
    )
}

#[cfg(not(target_os = "linux"))]
fn html_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
}

impl eframe::App for NetSentinelApp {
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        let ctx = ui.ctx().clone();
        self.drain_messages();
        self.sample_network_telemetry();
        ctx.request_repaint_after(std::time::Duration::from_millis(
            if self.state.scan_status.active || self.state.monitor_active {
                60
            } else {
                450
            },
        ));

        // Top Navigation Header
        egui::Panel::top("top_header")
            .frame(
                egui::Frame::NONE
                    .fill(BG_SURFACE)
                    .stroke(Stroke::new(1.0, BORDER_SUBTLE))
                    .inner_margin(Margin::symmetric(16, 10)),
            )
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.add(
                        egui::Image::new((self.brand_icon.id(), egui::vec2(23.0, 23.0)))
                            .fit_to_exact_size(egui::vec2(23.0, 23.0)),
                    );
                    ui.add_space(2.0);
                    ui.label(
                        RichText::new("NETSENTINEL")
                            .size(16.0)
                            .strong()
                            .color(NEON_CYAN),
                    );
                    ui.label(
                        RichText::new("v0.1  |  Анализ безопасности сети")
                            .size(11.5)
                            .color(TEXT_MUTED),
                    );

                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        if cfg!(target_os = "linux") {
                            cards::status_pill(ui, "???? ? ?????? ????????", TEXT_PRIMARY);
                        } else {
                            cards::status_pill(
                                ui,
                                if self.state.settings.authorized_local_only {
                                    "?????? ????????? ????"
                                } else {
                                    "????????? ???????"
                                },
                                if self.state.settings.authorized_local_only {
                                    SAFE_GREEN
                                } else {
                                    theme::WARN_AMBER
                                },
                            );
                        }
                        ui.add_space(8.0);
                        let score = self.state.compute_security_score();
                        let score_title = if cfg!(target_os = "linux") {
                            "????-??????"
                        } else {
                            "????? ??????"
                        };
                        cards::status_pill(
                            ui,
                            &format!("{score_title} {score}/100"),
                            theme::score_color(score),
                        );
                        if self.state.monitor_active {
                            ui.add_space(8.0);
                            cards::status_pill(
                                ui,
                                if cfg!(target_os = "linux") {
                                    "???? ??????????"
                                } else {
                                    "?????????? ???????"
                                },
                                SAFE_GREEN,
                            );
                        }
                    });
                });
            });

        // Left Sidebar Menu
        egui::Panel::left("sidebar_nav")
            .resizable(false)
            .exact_size(252.0)
            .frame(
                egui::Frame::NONE
                    .fill(BG_SIDEBAR)
                    .stroke(Stroke::new(1.0, BORDER_SUBTLE))
                    .inner_margin(Margin::symmetric(10, 14)),
            )
            .show(ui, |ui| {
                ui.label(
                    RichText::new("РАЗДЕЛЫ")
                        .size(11.5)
                        .strong()
                        .color(TEXT_MUTED),
                );
                ui.add_space(10.0);

                for tab in NavTab::ALL {
                    let selected = self.state.active_tab == tab;
                    let fill = if selected {
                        Color32::from_rgb(30, 30, 31)
                    } else {
                        Color32::TRANSPARENT
                    };
                    let stroke = if selected {
                        Stroke::new(1.0, Color32::from_rgb(152, 153, 155))
                    } else {
                        Stroke::NONE
                    };

                    let resp = egui::Frame::NONE
                        .fill(fill)
                        .stroke(stroke)
                        .corner_radius(CornerRadius::same(10))
                        .inner_margin(Margin::symmetric(10, 9))
                        .show(ui, |ui| {
                            ui.set_min_width(ui.available_width());
                            ui.horizontal(|ui| {
                                nav_icons::paint(
                                    ui,
                                    tab,
                                    if selected {
                                        TEXT_PRIMARY
                                    } else {
                                        TEXT_SECONDARY
                                    },
                                );
                                ui.add_space(7.0);
                                ui.label(RichText::new(tab.label()).size(14.0).color(
                                    if selected {
                                        TEXT_PRIMARY
                                    } else {
                                        TEXT_SECONDARY
                                    },
                                ));
                            });
                        })
                        .response
                        .interact(egui::Sense::click());

                    if resp.clicked() && self.state.active_tab != tab {
                        self.state.active_tab = tab;
                        self.state.tab_switched_at = ui.input(|i| i.time);
                    }
                    ui.add_space(3.0);
                }
            });

        // Bottom Status Bar
        egui::Panel::bottom("status_footer")
            .frame(
                egui::Frame::NONE
                    .fill(BG_SURFACE)
                    .stroke(Stroke::new(1.0, BORDER_SUBTLE))
                    .inner_margin(Margin::symmetric(14, 6)),
            )
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new(format!("Состояние: {}", self.state.scan_status.detail))
                            .size(11.0)
                            .color(TEXT_SECONDARY),
                    );
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.label(
                            RichText::new("Безопасный аудит · без эксплуатации и подбора паролей")
                                .size(11.0)
                                .color(TEXT_MUTED),
                        );
                    });
                });
            });

        // Main Content Area with smooth fade-in transition on tab switch
        let mut pending_action: Option<AppAction> = None;
        let now_t = ui.input(|i| i.time);
        let tab_fade = ((now_t - self.state.tab_switched_at) / 0.18).clamp(0.0, 1.0) as f32;
        if tab_fade < 1.0 {
            ctx.request_repaint();
        }
        egui::CentralPanel::default()
            .frame(
                egui::Frame::NONE
                    .fill(BG_VOID)
                    .inner_margin(Margin::same(16)),
            )
            .show(ui, |ui| {
                ui.multiply_opacity(0.35 + 0.65 * tab_fade);
                egui::ScrollArea::vertical().show(ui, |ui| {
                    pending_action = match self.state.active_tab {
                        NavTab::Dashboard => {
                            ui::dashboard::render(ui, &mut self.state, &self.audit_play_icon)
                        }
                        NavTab::NetworkDiscovery => ui::network::render(ui, &mut self.state),
                        NavTab::Devices => ui::devices::render(ui, &mut self.state),
                        NavTab::PortScanner => ui::scanner::render(ui, &mut self.state),
                        NavTab::RouterAudit => ui::router::render(ui, &mut self.state),
                        NavTab::PcSecurity => ui::security::render(ui, &mut self.state),
                        NavTab::Vulnerabilities => ui::vulnerabilities::render(ui, &mut self.state),
                        NavTab::SecurityMonitor => ui::monitor::render(ui, &mut self.state),
                        NavTab::Reports => ui::reports::render(ui, &mut self.state),
                        NavTab::Settings => {
                            ui::settings::render(ui, &mut self.state);
                            None
                        }
                    };
                });
            });

        if let Some(action) = pending_action {
            self.dispatch(action);
        }
    }
}
