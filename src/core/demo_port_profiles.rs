pub fn parse_port_spec(spec: &str) -> Vec<u16> {
    let mut ports = Vec::new();
    for item in spec
        .split(',')
        .map(str::trim)
        .filter(|item| !item.is_empty())
    {
        if let Some((start, end)) = item.split_once('-') {
            if let (Ok(start), Ok(end)) = (start.trim().parse::<u16>(), end.trim().parse::<u16>()) {
                if start <= end && end.saturating_sub(start) <= 4095 {
                    ports.extend(start..=end);
                }
            }
        } else if let Ok(port) = item.parse::<u16>() {
            ports.push(port);
        }
    }
    ports.sort_unstable();
    ports.dedup();
    ports
}

pub fn top_100_ports() -> Vec<u16> {
    (1..=100).collect()
}
