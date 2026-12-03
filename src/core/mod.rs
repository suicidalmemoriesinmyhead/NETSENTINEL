#[cfg(target_os = "linux")]
pub mod demo;
#[cfg(not(target_os = "linux"))]
pub mod discovery;
#[cfg(target_os = "linux")]
#[path = "demo_discovery.rs"]
pub mod discovery;
#[cfg(not(target_os = "linux"))]
pub mod local_audit;
#[cfg(not(target_os = "linux"))]
pub mod monitoring;
#[cfg(not(target_os = "linux"))]
pub mod port_scanner;
#[cfg(target_os = "linux")]
#[path = "demo_port_profiles.rs"]
pub mod port_scanner;
#[cfg(not(target_os = "linux"))]
pub mod router_audit;
#[cfg(not(target_os = "linux"))]
pub mod router_clients;
#[cfg(not(target_os = "linux"))]
pub mod vulnerability;

use serde::{Deserialize, Serialize};
#[cfg(not(target_os = "linux"))]
use std::net::IpAddr;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NavTab {
    Dashboard,
    NetworkDiscovery,
    Devices,
    PortScanner,
    RouterAudit,
    PcSecurity,
    Vulnerabilities,
    SecurityMonitor,
    Reports,
    Settings,
}

impl NavTab {
    pub const ALL: [NavTab; 10] = [
        NavTab::Dashboard,
        NavTab::NetworkDiscovery,
        NavTab::Devices,
        NavTab::PortScanner,
        NavTab::RouterAudit,
        NavTab::PcSecurity,
        NavTab::Vulnerabilities,
        NavTab::SecurityMonitor,
        NavTab::Reports,
        NavTab::Settings,
    ];

    pub fn label(self) -> &'static str {
        match self {
            NavTab::Dashboard => "Обзор",
            NavTab::NetworkDiscovery => "Поиск устройств",
            NavTab::Devices => "Устройства",
            NavTab::PortScanner => "Проверка портов",
            NavTab::RouterAudit => "Аудит роутера",
            NavTab::PcSecurity => "Безопасность ПК",
            NavTab::Vulnerabilities => "Уязвимости",
            NavTab::SecurityMonitor => "Мониторинг",
            NavTab::Reports => "Отчёты",
            NavTab::Settings => "Настройки",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum Severity {
    Info,
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn label(self) -> &'static str {
        match self {
            Severity::Info => "ИНФО",
            Severity::Low => "НИЗКИЙ",
            Severity::Medium => "СРЕДНИЙ",
            Severity::High => "ВЫСОКИЙ",
            Severity::Critical => "КРИТИЧЕСКИЙ",
        }
    }

    pub fn weight(self) -> u32 {
        match self {
            Severity::Info => 0,
            Severity::Low => 3,
            Severity::Medium => 8,
            Severity::High => 16,
            Severity::Critical => 28,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DeviceType {
    Router,
    LocalPc,
    Workstation,
    Server,
    GameConsole,
    SmartTv,
    MobileOrIot,
    Printer,
    Unknown,
}

impl DeviceType {
    pub fn label(self) -> &'static str {
        match self {
            DeviceType::Router => "Шлюз / роутер",
            DeviceType::LocalPc => "Этот компьютер",
            DeviceType::Workstation => "Рабочая станция",
            DeviceType::Server => "Сервер / NAS",
            DeviceType::GameConsole => "Игровая приставка",
            DeviceType::SmartTv => "Телевизор",
            DeviceType::MobileOrIot => "Телефон / IoT",
            DeviceType::Printer => "Принтер",
            DeviceType::Unknown => "Неизвестное устройство",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PortInfo {
    pub port: u16,
    pub protocol: String,
    pub service: String,
    pub banner: Option<String>,
    pub detected_version: Option<String>,
    pub risky: bool,
    pub risk_reason: Option<String>,
    pub latency_ms: u32,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HostInfo {
    pub ip: String,
    pub mac: Option<String>,
    pub vendor: String,
    pub hostname: Option<String>,
    pub device_type: DeviceType,
    pub is_gateway: bool,
    pub is_local: bool,
    pub online: bool,
    pub rtt_ms: Option<u32>,
    pub open_ports: Vec<PortInfo>,
    pub first_seen: String,
    pub last_seen: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkInterfaceSummary {
    pub name: String,
    pub description: String,
    pub ip: String,
    pub cidr: String,
    pub mac: String,
    pub gateway: Option<String>,
    pub is_up: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LocalSocketInfo {
    pub protocol: String,
    pub local_addr: String,
    pub port: u16,
    pub state: String,
    pub pid: u32,
    pub process_name: String,
    pub exe_path: Option<String>,
    pub exposed_all_interfaces: bool,
    pub risk_note: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FirewallProfileStatus {
    pub profile: String,
    pub enabled: Option<bool>,
    pub inbound_policy: String,
    pub outbound_policy: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ServiceExposureCheck {
    pub service_name: String,
    pub port: u16,
    pub listening: bool,
    pub scope: String,
    pub severity: Severity,
    pub detail: String,
    pub recommendation: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct LocalAuditReport {
    pub hostname: String,
    pub os_version: String,
    pub elevated: bool,
    pub interfaces: Vec<NetworkInterfaceSummary>,
    pub sockets: Vec<LocalSocketInfo>,
    pub firewall_profiles: Vec<FirewallProfileStatus>,
    pub exposure_checks: Vec<ServiceExposureCheck>,
    pub audited_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RouterEndpointCheck {
    pub url: String,
    pub port: u16,
    pub reachable: bool,
    pub status_code: Option<u16>,
    pub server_header: Option<String>,
    pub title: Option<String>,
    pub auth_header: Option<String>,
    pub tls_used: bool,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RouterAuditReport {
    pub gateway_ip: Option<String>,
    pub gateway_mac: Option<String>,
    pub gateway_vendor: String,
    pub admin_endpoints: Vec<RouterEndpointCheck>,
    pub open_ports: Vec<PortInfo>,
    pub upnp_exposed: bool,
    pub telnet_exposed: bool,
    pub http_only_admin: bool,
    pub dns_exposed: bool,
    pub findings: Vec<VulnerabilityFinding>,
    pub audited_at: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VulnerabilityFinding {
    pub id: String,
    pub target: String,
    pub port: Option<u16>,
    pub service: String,
    pub detected_version: Option<String>,
    pub title: String,
    pub severity: Severity,
    pub source: String,
    pub confidence_note: String,
    pub explanation: String,
    pub remediation: String,
    pub cve_refs: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityEvent {
    pub timestamp: String,
    pub severity: Severity,
    pub category: String,
    pub message: String,
}

#[derive(Debug, Clone)]
pub struct TrafficPoint {
    pub elapsed_secs: f64,
    pub rx_kbps: f64,
    pub tx_kbps: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppSettings {
    pub authorized_local_only: bool,
    pub connect_timeout_ms: u64,
    pub max_concurrent_probes: usize,
    pub inter_probe_delay_ms: u64,
    pub max_subnet_hosts: usize,
    pub monitor_interval_secs: u64,
    pub enable_online_cve_lookup: bool,
    pub custom_port_list: String,
}

impl Default for AppSettings {
    fn default() -> Self {
        Self {
            authorized_local_only: true,
            connect_timeout_ms: 450,
            max_concurrent_probes: 64,
            inter_probe_delay_ms: 2,
            max_subnet_hosts: 256,
            monitor_interval_secs: 45,
            #[cfg(target_os = "linux")]
            enable_online_cve_lookup: false,
            #[cfg(not(target_os = "linux"))]
            enable_online_cve_lookup: true,
            custom_port_list: "21,22,23,25,53,80,110,135,139,143,443,445,548,631,1433,1883,3306,3389,5000,5432,5900,5985,6379,8000,8080,8443,8888,9000,9100".to_string(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct ScanStatus {
    pub active: bool,
    pub task_name: String,
    pub progress: f32,
    pub detail: String,
}

impl Default for ScanStatus {
    fn default() -> Self {
        Self {
            active: false,
            task_name: "Idle".to_string(),
            progress: 0.0,
            detail: "Ожидание запуска".to_string(),
        }
    }
}

#[cfg(not(target_os = "linux"))]
pub fn is_authorized_local_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_private() || v4.is_loopback() || v4.is_link_local(),
        IpAddr::V6(v6) => v6.is_loopback() || v6.is_unicast_link_local(),
    }
}
