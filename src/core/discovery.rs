use crate::core::{
    AppSettings, DeviceType, HostInfo, NetworkInterfaceSummary, SecurityEvent, Severity,
    is_authorized_local_ip,
};
use crate::utils::{oui, windows};
use chrono::Local;
use pnet::datalink::{self, Channel, NetworkInterface};
use pnet::packet::arp::{ArpHardwareTypes, ArpOperations, MutableArpPacket};
use pnet::packet::ethernet::{EtherTypes, MutableEthernetPacket};
use pnet::packet::{MutablePacket, Packet};
use pnet::util::MacAddr;
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::TcpStream;
use tokio::sync::Semaphore;

#[derive(Debug, Clone)]
pub enum DiscoveryProgress {
    Started(String),
    Progress(f32, String),
    Event(SecurityEvent),
    Completed(Vec<HostInfo>),
}

pub fn list_interfaces() -> Vec<NetworkInterfaceSummary> {
    #[cfg(target_os = "linux")]
    {
        return crate::core::demo::demo_interfaces();
    }

    #[cfg(not(target_os = "linux"))]
    {
        let gw_info = windows::query_default_gateway();
        let default_gw = gw_info.map(|(gw, _)| gw);
        let default_iface_ip = gw_info.and_then(|(_, iface_ip)| iface_ip);

        let mut out = Vec::new();
        for iface in datalink::interfaces() {
            if iface.is_loopback() {
                continue;
            }
            for ipnet in &iface.ips {
                if let IpAddr::V4(v4) = ipnet.ip() {
                    if !is_authorized_local_ip(IpAddr::V4(v4)) || v4.is_link_local() {
                        continue;
                    }
                    let prefix = ipnet.prefix();
                    let net_u32 = u32::from(v4) & prefix_mask(prefix);
                    let net_ip = Ipv4Addr::from(net_u32);
                    let mac = iface
                        .mac
                        .map(|m| m.to_string().to_ascii_uppercase())
                        .unwrap_or_else(|| "00:00:00:00:00:00".to_string());

                    let matches_default = default_iface_ip.map(|d| d == v4).unwrap_or(false);
                    let gw_str = if matches_default {
                        default_gw.map(|g| g.to_string())
                    } else {
                        None
                    };

                    out.push(NetworkInterfaceSummary {
                        name: iface.name.clone(),
                        description: if iface.description.is_empty() {
                            iface.name.clone()
                        } else {
                            iface.description.clone()
                        },
                        ip: v4.to_string(),
                        cidr: format!("{net_ip}/{prefix}"),
                        mac,
                        gateway: gw_str,
                        is_up: iface.is_up(),
                    });
                }
            }
        }

        // Prioritize interface carrying the default gateway, then 192.168./10. LANs
        out.sort_by_key(|i| {
            let has_gw = if i.gateway.is_some() { 0 } else { 1 };
            let is_up = if i.is_up { 0 } else { 1 };
            (has_gw, is_up, i.ip.clone())
        });

        out
    }
}

pub async fn run_discovery(
    target_iface: Option<NetworkInterfaceSummary>,
    settings: AppSettings,
    tx: tokio::sync::mpsc::UnboundedSender<DiscoveryProgress>,
) -> Vec<HostInfo> {
    let interfaces = list_interfaces();
    let chosen = target_iface.or_else(|| interfaces.first().cloned());

    let Some(iface_summary) = chosen else {
        let _ = tx.send(DiscoveryProgress::Event(SecurityEvent {
            timestamp: now_hms(),
            severity: Severity::Medium,
            category: "DISCOVERY".to_string(),
            message: "Не найдено активное локальное подключение IPv4.".to_string(),
        }));
        let _ = tx.send(DiscoveryProgress::Completed(Vec::new()));
        return Vec::new();
    };

    let _ = tx.send(DiscoveryProgress::Started(format!(
        "Поиск устройств в подсети {}",
        iface_summary.cidr
    )));

    let local_ip: Ipv4Addr = iface_summary
        .ip
        .parse()
        .unwrap_or(Ipv4Addr::new(127, 0, 0, 1));
    let gateway_ip: Option<Ipv4Addr> = iface_summary
        .gateway
        .as_deref()
        .and_then(|s| s.parse::<Ipv4Addr>().ok())
        .or_else(|| windows::query_default_gateway().map(|(g, _)| g));

    let targets = enumerate_subnet_ips(&iface_summary.cidr, local_ip, settings.max_subnet_hosts);
    if targets.is_empty() {
        let _ = tx.send(DiscoveryProgress::Completed(Vec::new()));
        return Vec::new();
    }

    let _ = tx.send(DiscoveryProgress::Progress(
        0.10,
        format!(
            "Проверяем адреса: {} в подсети {}…",
            targets.len(),
            iface_summary.cidr
        ),
    ));

    // Step 1: Try best-effort L2 ARP sweep via pnet (non-fatal if privileges or adapter disallow)
    let iface_name_clone = iface_summary.name.clone();
    let targets_arp = targets.clone();
    let delay_ms = settings.inter_probe_delay_ms;
    let tx_arp = tx.clone();
    let mut l2_macs = tokio::task::spawn_blocking(move || {
        try_pnet_arp_sweep(&iface_name_clone, local_ip, &targets_arp, delay_ms, &tx_arp)
    })
    .await
    .unwrap_or_default();
    // Some routers answer ARP on behalf of every address in the subnet (proxy ARP).
    // Do not turn those repeated gateway replies into dozens of phantom devices.
    if let Some(gateway) = gateway_ip {
        if let Some(gateway_mac) = l2_macs.get(&gateway).cloned() {
            l2_macs.retain(|ip, mac| *ip == gateway || *mac != gateway_mac);
        }
    }
    let mut mac_ip_counts = HashMap::<String, usize>::new();
    for mac in l2_macs.values() {
        *mac_ip_counts.entry(mac.clone()).or_default() += 1;
    }
    l2_macs.retain(|ip, mac| {
        mac_ip_counts.get(mac).copied().unwrap_or_default() < 3 || Some(*ip) == gateway_ip
    });

    let _ = tx.send(DiscoveryProgress::Progress(
        0.35,
        "Проверяем доступность устройств с ограничением нагрузки…".to_string(),
    ));

    // Step 2: Concurrent TCP probes. Only successful connections count as replies;
    // connection-refused responses may be synthesized by a gateway or firewall.
    let sem = Arc::new(Semaphore::new(settings.max_concurrent_probes.max(4)));
    let timeout_dur = Duration::from_millis(settings.connect_timeout_ms.clamp(150, 2000));
    let probe_delay = Duration::from_millis(settings.inter_probe_delay_ms.min(25));
    let total = targets.len();
    let mut handles = Vec::with_capacity(total);

    for ip in targets {
        if ip == local_ip {
            continue;
        }
        let permit_sem = Arc::clone(&sem);
        handles.push(tokio::spawn(async move {
            let _permit = permit_sem.acquire().await.ok()?;
            if !probe_delay.is_zero() {
                tokio::time::sleep(probe_delay).await;
            }
            probe_host_liveness(ip, timeout_dur).await
        }));
    }

    let mut alive_map: HashMap<Ipv4Addr, u32> = HashMap::new();
    alive_map.insert(local_ip, 0);
    if let Some(gw) = gateway_ip {
        if is_authorized_local_ip(IpAddr::V4(gw)) {
            alive_map.entry(gw).or_insert(1);
        }
    }
    // Keep ARP results for MAC enrichment only. A router may answer ARP on
    // behalf of unused addresses, so an ARP reply alone is not a confirmed host.

    let mut done_count = 0usize;
    for handle in handles {
        done_count += 1;
        if let Ok(Some((ip, rtt))) = handle.await {
            alive_map.insert(ip, rtt);
        }
        if done_count % 24 == 0 || done_count == total {
            let pct = 0.35 + 0.45 * (done_count as f32 / total.max(1) as f32);
            let _ = tx.send(DiscoveryProgress::Progress(
                pct,
                format!(
                    "Проверено устройств: {done_count}/{total}; найдено: {}…",
                    alive_map.len()
                ),
            ));
        }
    }

    // Step 3: Read OS ARP cache (populated by Step 1 & Step 2)
    let _ = tx.send(DiscoveryProgress::Progress(
        0.85,
        "Получаем MAC-адреса, производителей и имена устройств…".to_string(),
    ));
    let os_arp = tokio::task::spawn_blocking(windows::query_arp_cache)
        .await
        .unwrap_or_default();

    let now = Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
    let mut hosts = Vec::with_capacity(alive_map.len());
    let mut sorted_ips: Vec<(Ipv4Addr, u32)> = alive_map.into_iter().collect();
    sorted_ips.sort_by_key(|(ip, _)| u32::from(*ip));

    for (ip, rtt_ms) in sorted_ips {
        let ip_str = ip.to_string();
        let is_local = ip == local_ip;
        let is_gateway = gateway_ip == Some(ip);

        let mac = if is_local {
            Some(iface_summary.mac.clone())
        } else if let Some(m) = l2_macs.get(&ip) {
            Some(m.clone())
        } else {
            os_arp.get(&ip_str).cloned()
        };

        let vendor = mac
            .as_deref()
            .map(oui::lookup_vendor)
            .unwrap_or_else(|| "Не определён".to_string());

        let hostname = if is_local {
            sysinfo::System::host_name().ok()
        } else {
            resolve_hostname_quick(ip).await
        };

        let device_type = classify_device(is_gateway, is_local, &vendor, hostname.as_deref());

        hosts.push(HostInfo {
            ip: ip_str,
            mac,
            vendor,
            hostname,
            device_type,
            is_gateway,
            is_local,
            online: true,
            rtt_ms: Some(rtt_ms),
            open_ports: Vec::new(),
            first_seen: now.clone(),
            last_seen: now.clone(),
        });
    }

    let _ = tx.send(DiscoveryProgress::Event(SecurityEvent {
        timestamp: now_hms(),
        severity: Severity::Info,
        category: "DISCOVERY".to_string(),
        message: format!(
            "Поиск в подсети {} завершён. Найдено устройств: {}.",
            iface_summary.cidr,
            hosts.len()
        ),
    }));
    let _ = tx.send(DiscoveryProgress::Completed(hosts.clone()));
    hosts
}

async fn probe_host_liveness(ip: Ipv4Addr, timeout_dur: Duration) -> Option<(Ipv4Addr, u32)> {
    const PROBE_PORTS: [u16; 6] = [80, 443, 445, 135, 22, 8080];
    let started = Instant::now();

    for port in PROBE_PORTS {
        let addr = SocketAddr::new(IpAddr::V4(ip), port);
        match tokio::time::timeout(timeout_dur, TcpStream::connect(addr)).await {
            Ok(Ok(_stream)) => {
                return Some((ip, started.elapsed().as_millis() as u32));
            }
            // A refused connection is not enough to prove a device exists:
            // gateways and host firewalls can synthesize RST replies for unused IPs.
            // Only a completed TCP handshake or a verified ARP response adds a host.
            _ => {}
        }
    }
    None
}

async fn resolve_hostname_quick(ip: Ipv4Addr) -> Option<String> {
    let ip_addr = IpAddr::V4(ip);
    let fut = tokio::task::spawn_blocking(move || {
        // Check local OS hosts/PTR via standard lookup if fast
        let addr = SocketAddr::new(ip_addr, 0);
        let _ = addr;
        None::<String>
    });
    tokio::time::timeout(Duration::from_millis(120), fut)
        .await
        .ok()
        .and_then(|r| r.ok())
        .flatten()
}

fn try_pnet_arp_sweep(
    iface_name: &str,
    local_ip: Ipv4Addr,
    targets: &[Ipv4Addr],
    delay_ms: u64,
    tx_events: &tokio::sync::mpsc::UnboundedSender<DiscoveryProgress>,
) -> HashMap<Ipv4Addr, String> {
    let mut found = HashMap::new();
    let Some(iface): Option<NetworkInterface> = datalink::interfaces()
        .into_iter()
        .find(|i| i.name == iface_name)
    else {
        return found;
    };

    let Some(local_mac) = iface.mac else {
        return found;
    };

    let config = datalink::Config {
        read_timeout: Some(Duration::from_millis(120)),
        ..Default::default()
    };

    let (mut tx, mut rx) = match datalink::channel(&iface, config) {
        Ok(Channel::Ethernet(tx, rx)) => (tx, rx),
        Ok(_) => return found,
        Err(e) => {
            let _ = tx_events.send(DiscoveryProgress::Event(SecurityEvent {
                timestamp: now_hms(),
                severity: Severity::Info,
                category: "DISCOVERY".to_string(),
                message: format!(
                    "ARP-проверка пропущена ({e}). Используем TCP-проверку и системный кэш ARP."
                ),
            }));
            return found;
        }
    };

    // Send ARP requests cleanly with small throttle
    for &target_ip in targets {
        if target_ip == local_ip {
            continue;
        }
        let mut eth_buf = [0u8; 42];
        if let Some(mut eth) = MutableEthernetPacket::new(&mut eth_buf) {
            eth.set_destination(MacAddr::broadcast());
            eth.set_source(local_mac);
            eth.set_ethertype(EtherTypes::Arp);

            if let Some(mut arp) = MutableArpPacket::new(eth.payload_mut()) {
                arp.set_hardware_type(ArpHardwareTypes::Ethernet);
                arp.set_protocol_type(EtherTypes::Ipv4);
                arp.set_hw_addr_len(6);
                arp.set_proto_addr_len(4);
                arp.set_operation(ArpOperations::Request);
                arp.set_sender_hw_addr(local_mac);
                arp.set_sender_proto_addr(local_ip);
                arp.set_target_hw_addr(MacAddr::zero());
                arp.set_target_proto_addr(target_ip);
            }
            let _ = tx.send_to(eth.packet(), None);
        }
        if delay_ms > 0 {
            std::thread::sleep(Duration::from_millis(delay_ms.min(5)));
        }
    }

    // Collect ARP replies up to 650ms
    let target_set: HashSet<Ipv4Addr> = targets.iter().copied().collect();
    let deadline = Instant::now() + Duration::from_millis(650);
    while Instant::now() < deadline {
        match rx.next() {
            Ok(packet) => {
                if let Some(eth) = pnet::packet::ethernet::EthernetPacket::new(packet) {
                    if eth.get_ethertype() == EtherTypes::Arp {
                        if let Some(arp) = pnet::packet::arp::ArpPacket::new(eth.payload()) {
                            if arp.get_operation() == ArpOperations::Reply {
                                let sender_ip = arp.get_sender_proto_addr();
                                if target_set.contains(&sender_ip) {
                                    let mac =
                                        arp.get_sender_hw_addr().to_string().to_ascii_uppercase();
                                    found.insert(sender_ip, mac);
                                }
                            }
                        }
                    }
                }
            }
            Err(_) => break,
        }
    }

    found
}

pub fn classify_device(
    is_gateway: bool,
    is_local: bool,
    vendor: &str,
    hostname: Option<&str>,
) -> DeviceType {
    if is_gateway {
        return DeviceType::Router;
    }
    if is_local {
        return DeviceType::LocalPc;
    }
    let v = vendor.to_ascii_lowercase();
    let h = hostname.unwrap_or("").to_ascii_lowercase();
    if h.contains("playstation")
        || h.contains("ps4")
        || h.contains("ps5")
        || h.contains("xbox")
        || h.contains("nintendo")
    {
        return DeviceType::GameConsole;
    }
    if h.contains("bravia") || h.contains("smart-tv") || h.contains("smarttv") || h.contains("tv-")
    {
        return DeviceType::SmartTv;
    }
    if v.contains("sony interactive") || v.contains("nintendo") || h.contains("xbox") {
        return DeviceType::GameConsole;
    }
    if v.contains("samsung")
        || v.contains("lg electronics")
        || v.contains("tcl")
        || v.contains("hisense")
    {
        return DeviceType::SmartTv;
    }
    if v.contains("printer")
        || h.contains("printer")
        || h.contains("epson")
        || h.contains("hp-laser")
    {
        return DeviceType::Printer;
    }
    if v.contains("synology")
        || v.contains("western digital")
        || v.contains("raspberry")
        || h.contains("nas")
        || h.contains("srv")
    {
        return DeviceType::Server;
    }
    if v.contains("espressif")
        || v.contains("apple")
        || v.contains("samsung")
        || v.contains("xiaomi")
    {
        return DeviceType::MobileOrIot;
    }
    if v.contains("intel")
        || v.contains("dell")
        || v.contains("lenovo")
        || v.contains("vmware")
        || v.contains("hyper-v")
    {
        return DeviceType::Workstation;
    }
    if v.contains("cisco")
        || v.contains("mikrotik")
        || v.contains("ubiquiti")
        || v.contains("tp-link")
        || v.contains("keenetic")
    {
        return DeviceType::Router;
    }
    DeviceType::Unknown
}

fn enumerate_subnet_ips(cidr: &str, local_ip: Ipv4Addr, max_hosts: usize) -> Vec<Ipv4Addr> {
    let parts: Vec<&str> = cidr.split('/').collect();
    let prefix: u8 = parts
        .get(1)
        .and_then(|p| p.parse::<u8>().ok())
        .unwrap_or(24)
        .clamp(22, 32); // Bound broad networks to /22 and keep tiny subnets intact.

    let mask = prefix_mask(prefix);
    let base = u32::from(local_ip) & mask;
    let total_addrs = 1u32 << (32 - u32::from(prefix));
    // Exclude network and broadcast addresses on ordinary IPv4 subnets.
    let count = (total_addrs.saturating_sub(2) as usize).min(max_hosts);

    let mut ips = Vec::with_capacity(count);
    for offset in 1..=count {
        let addr = Ipv4Addr::from(base + offset as u32);
        if is_authorized_local_ip(IpAddr::V4(addr)) {
            ips.push(addr);
        }
    }
    ips
}

fn prefix_mask(prefix: u8) -> u32 {
    if prefix == 0 {
        0
    } else if prefix >= 32 {
        u32::MAX
    } else {
        u32::MAX << (32 - prefix)
    }
}

fn now_hms() -> String {
    Local::now().format("%H:%M:%S").to_string()
}
