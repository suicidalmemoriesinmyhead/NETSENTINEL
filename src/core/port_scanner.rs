use crate::core::{AppSettings, PortInfo, SecurityEvent, Severity, is_authorized_local_ip};
use chrono::Local;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::Semaphore;

#[derive(Debug, Clone)]
pub enum PortScanProgress {
    Started(String),
    Progress(f32, String),
    PortFound(String, PortInfo),
    Event(SecurityEvent),
    Completed(String, Vec<PortInfo>),
}

pub fn top_100_ports() -> Vec<u16> {
    vec![
        20, 21, 22, 23, 25, 53, 67, 68, 69, 80, 81, 88, 110, 111, 119, 123, 135, 137, 138, 139,
        143, 161, 179, 389, 443, 445, 465, 500, 514, 515, 548, 554, 587, 631, 636, 873, 902, 993,
        995, 1080, 1194, 1433, 1434, 1521, 1723, 1883, 1900, 2049, 2082, 2083, 2181, 2375, 2376,
        3000, 3128, 3306, 3389, 3690, 4443, 4500, 4848, 5000, 5001, 5060, 5353, 5432, 5601, 5672,
        5900, 5901, 5985, 5986, 6379, 6443, 7001, 7070, 8000, 8008, 8080, 8081, 8088, 8181, 8291,
        8443, 8888, 9000, 9090, 9092, 9100, 9200, 9443, 10000, 11211, 27017, 32400, 49152,
    ]
}

pub fn parse_port_spec(spec: &str) -> Vec<u16> {
    let mut ports = Vec::new();
    for token in spec.split([',', ';', ' ']) {
        let t = token.trim();
        if t.is_empty() {
            continue;
        }
        if let Some((start_s, end_s)) = t.split_once('-') {
            if let (Ok(a), Ok(b)) = (start_s.trim().parse::<u16>(), end_s.trim().parse::<u16>()) {
                let lo = a.min(b).max(1);
                let hi = a.max(b).min(65535);
                for p in lo..=hi {
                    ports.push(p);
                    if ports.len() >= 2048 {
                        break;
                    }
                }
            }
        } else if let Ok(p) = t.parse::<u16>() {
            if p > 0 {
                ports.push(p);
            }
        }
        if ports.len() >= 2048 {
            break;
        }
    }
    ports.sort_unstable();
    ports.dedup();
    ports
}

pub async fn scan_host_ports(
    target_ip_str: String,
    ports: Vec<u16>,
    settings: AppSettings,
    tx: tokio::sync::mpsc::UnboundedSender<PortScanProgress>,
) -> Vec<PortInfo> {
    let Ok(target_ip) = target_ip_str.parse::<IpAddr>() else {
        let _ = tx.send(PortScanProgress::Event(SecurityEvent {
            timestamp: now_hms(),
            severity: Severity::Medium,
            category: "SCANNER".to_string(),
            message: format!("Неверно указан IP-адрес устройства: {target_ip_str}"),
        }));
        let _ = tx.send(PortScanProgress::Completed(target_ip_str, Vec::new()));
        return Vec::new();
    };

    if settings.authorized_local_only && !is_authorized_local_ip(target_ip) {
        let _ = tx.send(PortScanProgress::Event(SecurityEvent {
            timestamp: now_hms(),
            severity: Severity::High,
            category: "COMPLIANCE".to_string(),
            message: format!(
                "Проверка адреса {target_ip_str} заблокирована: включено ограничение локальной сетью."
            ),
        }));
        let _ = tx.send(PortScanProgress::Completed(target_ip_str, Vec::new()));
        return Vec::new();
    }

    let total = ports.len();
    let _ = tx.send(PortScanProgress::Started(format!(
        "Проверяем TCP-порты ({total}) на устройстве {target_ip_str}"
    )));

    let sem = Arc::new(Semaphore::new(settings.max_concurrent_probes.clamp(4, 128)));
    let timeout_dur = Duration::from_millis(settings.connect_timeout_ms.clamp(150, 3000));
    let delay = Duration::from_millis(settings.inter_probe_delay_ms.min(25));

    let mut handles = Vec::with_capacity(total);
    for port in ports {
        let sem_ref = Arc::clone(&sem);
        let ip_clone = target_ip_str.clone();
        handles.push(tokio::spawn(async move {
            let _permit = sem_ref.acquire().await.ok()?;
            if !delay.is_zero() {
                tokio::time::sleep(delay).await;
            }
            probe_tcp_port(target_ip, &ip_clone, port, timeout_dur).await
        }));
    }

    let mut open_ports = Vec::new();
    let mut done = 0usize;
    for handle in handles {
        done += 1;
        if let Ok(Some(info)) = handle.await {
            let _ = tx.send(PortScanProgress::PortFound(
                target_ip_str.clone(),
                info.clone(),
            ));
            open_ports.push(info);
        }
        if done % 15 == 0 || done == total {
            let _ = tx.send(PortScanProgress::Progress(
                done as f32 / total.max(1) as f32,
                format!(
                    "{target_ip_str}: проверено портов {done}/{total}, открыто {}",
                    open_ports.len()
                ),
            ));
        }
    }

    open_ports.sort_by_key(|p| p.port);

    let risky_count = open_ports.iter().filter(|p| p.risky).count();
    let _ = tx.send(PortScanProgress::Event(SecurityEvent {
        timestamp: now_hms(),
        severity: if risky_count > 0 {
            Severity::Medium
        } else {
            Severity::Info
        },
        category: "SCANNER".to_string(),
        message: format!(
            "Проверка портов {target_ip_str} завершена: открыто {}, требуют внимания {}.",
            open_ports.len(),
            risky_count
        ),
    }));
    let _ = tx.send(PortScanProgress::Completed(
        target_ip_str,
        open_ports.clone(),
    ));
    open_ports
}

async fn probe_tcp_port(
    ip: IpAddr,
    ip_str: &str,
    port: u16,
    timeout_dur: Duration,
) -> Option<PortInfo> {
    let addr = SocketAddr::new(ip, port);
    let started = Instant::now();
    let mut stream = tokio::time::timeout(timeout_dur, TcpStream::connect(addr))
        .await
        .ok()?
        .ok()?;
    let latency_ms = started.elapsed().as_millis() as u32;

    let banner = grab_banner(&mut stream, ip_str, port).await;
    let service = identify_service(port, banner.as_deref());
    let detected_version = banner.as_deref().and_then(extract_version_hint);
    let (risky, risk_reason) = evaluate_port_risk(port);

    Some(PortInfo {
        port,
        protocol: "TCP".to_string(),
        service,
        banner,
        detected_version,
        risky,
        risk_reason,
        latency_ms,
    })
}

async fn grab_banner(stream: &mut TcpStream, host: &str, port: u16) -> Option<String> {
    let read_timeout = Duration::from_millis(380);
    let mut buf = [0u8; 512];

    if matches!(
        port,
        80 | 81 | 8000 | 8008 | 8080 | 8081 | 8088 | 8888 | 9000
    ) {
        let req = format!(
            "HEAD / HTTP/1.0\r\nHost: {host}\r\nUser-Agent: NETSENTINEL/0.1\r\nConnection: close\r\n\r\n"
        );
        let _ = tokio::time::timeout(Duration::from_millis(250), stream.write_all(req.as_bytes()))
            .await;
    }

    let n = tokio::time::timeout(read_timeout, stream.read(&mut buf))
        .await
        .ok()
        .and_then(|r| r.ok())?;
    if n == 0 {
        return None;
    }

    let raw = String::from_utf8_lossy(&buf[..n]);
    if let Some(server_line) = raw
        .lines()
        .find(|l| l.to_ascii_lowercase().starts_with("server:"))
    {
        return Some(server_line.trim().to_string());
    }

    let first_line = raw
        .lines()
        .map(str::trim)
        .find(|l| !l.is_empty())?
        .chars()
        .filter(|c| c.is_ascii_graphic() || *c == ' ')
        .take(120)
        .collect::<String>();

    if first_line.is_empty() {
        None
    } else {
        Some(first_line)
    }
}

pub fn identify_service(port: u16, banner: Option<&str>) -> String {
    if let Some(b) = banner {
        let lower = b.to_ascii_lowercase();
        if lower.contains("openssh") {
            return "OpenSSH".to_string();
        }
        if lower.contains("nginx") {
            return "nginx HTTP".to_string();
        }
        if lower.contains("apache") {
            return "Apache HTTP".to_string();
        }
        if lower.contains("microsoft-iis") {
            return "Microsoft IIS".to_string();
        }
        if lower.contains("mikrotik") || lower.contains("routeros") {
            return "MikroTik RouterOS".to_string();
        }
    }

    match port {
        21 => "FTP (передача файлов)",
        22 => "SSH",
        23 => "Telnet (удалённое управление)",
        25 => "SMTP",
        53 => "DNS",
        80 | 81 | 8000 | 8080 | 8081 | 8888 => "HTTP (веб-служба)",
        88 => "Kerberos",
        110 => "POP3",
        111 => "RPCbind",
        135 => "MSRPC",
        139 => "NetBIOS-SSN",
        143 => "IMAP",
        389 => "LDAP",
        443 | 4443 | 8443 | 9443 => "HTTPS",
        445 => "SMB (общий доступ к файлам)",
        548 => "AFP",
        554 => "RTSP",
        631 => "IPP Printing",
        1433 => "MSSQL",
        1883 => "MQTT",
        1900 => "UPnP (обнаружение устройств)",
        2049 => "NFS",
        2375 | 2376 => "Docker API",
        3306 => "MySQL",
        3389 => "RDP (удалённый рабочий стол)",
        5000 => "UPnP / App HTTP",
        5432 => "PostgreSQL",
        5900 | 5901 => "VNC",
        5985 | 5986 => "WinRM",
        6379 => "Redis",
        8291 => "MikroTik Winbox",
        9100 => "JetDirect Print",
        9200 => "Elasticsearch",
        11211 => "Memcached",
        27017 => "MongoDB",
        _ => "Служба TCP",
    }
    .to_string()
}

fn extract_version_hint(banner: &str) -> Option<String> {
    let cleaned = banner
        .strip_prefix("Server:")
        .or_else(|| banner.strip_prefix("server:"))
        .unwrap_or(banner)
        .trim();

    if cleaned.starts_with("HTTP/") {
        return None;
    }

    // Return meaningful software/version tokens (e.g., "OpenSSH_8.9p1", "nginx/1.24.0")
    for token in cleaned.split_whitespace() {
        if token.chars().any(|c| c.is_ascii_digit())
            && (token.contains('/') || token.contains('_') || token.contains('.'))
        {
            return Some(token.trim_matches(|c| c == ',' || c == ';').to_string());
        }
    }

    if cleaned.len() <= 48 && cleaned.chars().any(|c| c.is_ascii_digit()) {
        Some(cleaned.to_string())
    } else {
        None
    }
}

pub fn evaluate_port_risk(port: u16) -> (bool, Option<String>) {
    match port {
        21 => (
            true,
            Some("FTP передаёт учётные данные без шифрования.".to_string()),
        ),
        23 => (
            true,
            Some("Telnet передаёт команды и данные без шифрования.".to_string()),
        ),
        135 => (
            true,
            Some("Служба удалённого вызова процедур RPC доступна по сети.".to_string()),
        ),
        139 | 445 => (
            true,
            Some("Общий доступ SMB/NetBIOS доступен по сети.".to_string()),
        ),
        1433 | 3306 | 5432 => (
            true,
            Some("Порт базы данных доступен из локальной сети.".to_string()),
        ),
        1883 => (
            true,
            Some("Брокер MQTT доступен без защищённого соединения.".to_string()),
        ),
        1900 => (
            true,
            Some("Служба управления UPnP доступна по сети.".to_string()),
        ),
        2375 => (
            true,
            Some(
                "API Docker доступен без шифрования; это может дать широкий доступ к системе."
                    .to_string(),
            ),
        ),
        3389 => (
            true,
            Some(
                "Удалённый рабочий стол доступен по сети; ограничьте доступ брандмауэром или VPN."
                    .to_string(),
            ),
        ),
        5900 | 5901 => (
            true,
            Some("Удалённый рабочий стол VNC доступен по сети.".to_string()),
        ),
        5985 => (
            true,
            Some("Точка управления WinRM доступна по HTTP.".to_string()),
        ),
        6379 => (true, Some("Хранилище Redis доступно без TLS.".to_string())),
        8291 => (
            true,
            Some("Порт управления роутером Winbox доступен по сети.".to_string()),
        ),
        27017 => (
            true,
            Some("Порт MongoDB доступен из локальной сети.".to_string()),
        ),
        _ => (false, None),
    }
}

fn now_hms() -> String {
    Local::now().format("%H:%M:%S").to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_ranges_and_dedups() {
        let ports = parse_port_spec("80, 443, 21-23, 80");
        assert_eq!(ports, vec![21, 22, 23, 80, 443]);
    }

    #[test]
    fn extracts_banner_versions() {
        assert_eq!(
            extract_version_hint("SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6"),
            Some("SSH-2.0-OpenSSH_8.9p1".to_string())
        );
        assert_eq!(
            extract_version_hint("Server: nginx/1.24.0"),
            Some("nginx/1.24.0".to_string())
        );
    }
}
