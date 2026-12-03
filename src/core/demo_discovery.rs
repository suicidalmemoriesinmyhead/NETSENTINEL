use crate::core::NetworkInterfaceSummary;

pub fn list_interfaces() -> Vec<NetworkInterfaceSummary> {
    crate::core::demo::demo_interfaces()
}
