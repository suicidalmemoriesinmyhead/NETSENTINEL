use crate::core::discovery;
use crate::core::port_scanner;
use crate::core::{AppSettings, HostInfo, SecurityEvent, Severity};
use chrono::Local;
use std::collections::{HashMap, HashSet};
use std::time::Duration;
use tokio::sync::mpsc::UnboundedSender;

#[derive(Debug, Clone)]
pub struct MonitorSnapshot {
    pub hosts: HashMap<String, HostSnapshot>,
    pub checked_at: String,
}

#[derive(Debug, Clone)]
pub struct HostSnapshot {
    pub mac: Option<String>,
    pub vendor: String,
    pub ports: HashSet<u16>,
}

#[derive(Debug, Clone)]
pub enum MonitorUpdate {
    TickCompleted {
        hosts: Vec<HostInfo>,
        events: Vec<SecurityEvent>,
        checked_at: String,
        new_devices: usize,
        offline_devices: usize,
        new_ports: usize,
    },
}

pub fn snapshot_from_hosts(hosts: &[HostInfo]) -> MonitorSnapshot {
    let mut map = HashMap::new();
    for h in hosts {
        let ports: HashSet<u16> = h.open_ports.iter().map(|p| p.port).collect();
        map.insert(
            h.ip.clone(),
            HostSnapshot {
                mac: h.mac.clone(),
                vendor: h.vendor.clone(),
                ports,
            },
        );
    }
    MonitorSnapshot {
        hosts: map,
        checked_at: Local::now().format("%H:%M:%S").to_string(),
    }
}

pub async fn run_monitor_loop(
    mut previous: MonitorSnapshot,
    settings_rx: tokio::sync::watch::Receiver<AppSettings>,
    stop_rx: tokio::sync::watch::Receiver<bool>,
    tx: UnboundedSender<MonitorUpdate>,
) {
    let monitor_ports = vec![21, 22, 23, 80, 139, 443, 445, 3389, 5900, 8080, 8443];

    loop {
        if *stop_rx.borrow() {
            break;
        }
        let settings = settings_rx.borrow().clone();
        let interval = Duration::from_secs(settings.monitor_interval_secs.max(15));

        let (disc_tx, _) = tokio::sync::mpsc::unbounded_channel();
        let mut hosts = discovery::run_discovery(None, settings.clone(), disc_tx).await;

        // Safe, low-frequency port check on discovered hosts
        for host in &mut hosts {
            let (ptx, _) = tokio::sync::mpsc::unbounded_channel();
            let ports = port_scanner::scan_host_ports(
                host.ip.clone(),
                monitor_ports.clone(),
                settings.clone(),
                ptx,
            )
            .await;
            host.open_ports = ports;
        }

        let current = snapshot_from_hosts(&hosts);
        let mut diff_events = Vec::new();
        let mut new_devices = 0usize;
        let mut offline_devices = 0usize;
        let mut new_ports = 0usize;

        for (ip, cur) in &current.hosts {
            match previous.hosts.get(ip) {
                None => {
                    new_devices += 1;
                    diff_events.push(SecurityEvent {
                        timestamp: Local::now().format("%H:%M:%S").to_string(),
                        severity: Severity::Medium,
                        category: "MONITOR".to_string(),
                        message: format!(
                            "В сети появилось устройство: {} ({}, MAC: {})",
                            ip,
                            cur.vendor,
                            cur.mac.as_deref().unwrap_or("не определён")
                        ),
                    });
                }
                Some(prev) => {
                    for &p in &cur.ports {
                        if !prev.ports.contains(&p) {
                            new_ports += 1;
                            let (risky, _) = port_scanner::evaluate_port_risk(p);
                            diff_events.push(SecurityEvent {
                                timestamp: Local::now().format("%H:%M:%S").to_string(),
                                severity: if risky {
                                    Severity::High
                                } else {
                                    Severity::Medium
                                },
                                category: "MONITOR".to_string(),
                                message: format!(
                                    "На устройстве {ip} появился открытый TCP-порт {p}"
                                ),
                            });
                        }
                    }
                }
            }
        }

        for ip in previous.hosts.keys() {
            if !current.hosts.contains_key(ip) {
                offline_devices += 1;
                diff_events.push(SecurityEvent {
                    timestamp: Local::now().format("%H:%M:%S").to_string(),
                    severity: Severity::Info,
                    category: "MONITOR".to_string(),
                    message: format!("Устройство {ip} перестало отвечать"),
                });
            }
        }

        if diff_events.is_empty() {
            diff_events.push(SecurityEvent {
                timestamp: Local::now().format("%H:%M:%S").to_string(),
                severity: Severity::Info,
                category: "MONITOR".to_string(),
                message: format!(
                    "Проверка завершена: устройств в сети — {}, изменений не обнаружено.",
                    hosts.len()
                ),
            });
        }

        let checked_at = current.checked_at.clone();
        previous = current;

        let _ = tx.send(MonitorUpdate::TickCompleted {
            hosts,
            events: diff_events,
            checked_at,
            new_devices,
            offline_devices,
            new_ports,
        });

        // Sleep in 1s chunks so stop signal cancels promptly
        let mut waited = Duration::ZERO;
        while waited < interval {
            if *stop_rx.borrow() {
                return;
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
            waited += Duration::from_secs(1);
        }
    }
}
