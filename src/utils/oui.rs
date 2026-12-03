/// Compact built-in IEEE OUI database covering common routers, PCs, NICs, mobile, and IoT vendors.
pub fn lookup_vendor(mac: &str) -> String {
    let cleaned: String = mac
        .chars()
        .filter(|c| c.is_ascii_hexdigit())
        .map(|c| c.to_ascii_uppercase())
        .collect();
    if cleaned.len() < 6 {
        return "Unknown".to_string();
    }
    let prefix = &cleaned[..6];
    match prefix {
        // Virtualization / Hypervisors
        "000569" | "000C29" | "001C14" | "005056" => "VMware",
        "080027" | "0A0027" => "Oracle VirtualBox",
        "00155D" => "Microsoft Hyper-V",
        "525400" => "QEMU / KVM",

        // Routers / Networking
        "001122" | "0014BF" | "0018F8" | "002129" | "00259C" | "C8D719" => "Cisco / Linksys",
        "001B2F" | "0024B2" | "20E52A" | "28C68E" | "9CC9EB" | "B07FB9" | "E4F4C6" => "Netgear",
        "14CC20" | "18A6F7" | "50C7BF" | "60E327" | "98DED0" | "AC84C6" | "B0BE76" | "C025E9"
        | "D80D17" | "EC086B" | "F4F26D" => "TP-Link",
        "0418D6" | "18E829" | "24A43C" | "44D9E7" | "687251" | "7483C2" | "802AA8" | "B4FBE4"
        | "F09FC2" => "Ubiquiti",
        "000C42" | "48A98A" | "4C5E0C" | "64D154" | "744D28" | "B869F4" | "CC2DE0" | "D4CA6D"
        | "E48D8C" => "MikroTik",
        "04BF6D" | "2C3033" | "50642B" | "640980" | "7811DC" | "84D81B" => "Xiaomi",
        "00E04C" | "001349" | "0019CB" | "28C63F" | "40167E" | "A85E45" | "B06EBF" | "D43D7E"
        | "F832E4" => "ASUS / Realtek",
        "00179A" | "00265A" | "1C7EE5" | "340804" | "78542E" | "B8A386" | "C8BE19" => "D-Link",
        "002568" | "283CE4" | "5087B8" | "708BCD" | "E46F13" => "Keenetic / ZyXEL",
        "00E0FC" | "04BD70" | "20F3A3" | "4846FB" | "70723C" | "8828B3" | "AC853D" | "D46AA8" => {
            "Huawei"
        }
        "00226B" | "0024A5" | "08606E" | "1C61B4" | "74DA38" | "801F02" => "Edimax / Buffalo",

        // Intel / Dell / Lenovo / HP / Apple / Samsung / PlayStation
        "00041F" => "Sony Interactive Entertainment",
        "001B21" | "001E64" | "00215C" | "0024D7" | "185E0F" | "3C970E" | "4851B7" | "605718"
        | "7C7A91" | "8086F2" | "8C8D28" | "94659C" | "A4C494" | "B4B676" | "D8F2CA" | "E8B1FC"
        | "F8633F" => "Intel Corporate",
        "001422" | "001D09" | "14FEB5" | "180373" | "24B6FD" | "549F35" | "B083FE" | "D4BE53"
        | "F8B156" => "Dell",
        "0016D3" | "001E4C" | "28D244" | "54EE75" | "60D9C7" | "705A0F" | "98FA9B" | "C85B76"
        | "E86A64" => "Lenovo / HP",
        "000393" | "0017F2" | "0025BC" | "040CCE" | "14109F" | "28CFDA" | "3C0754" | "406C8F"
        | "60C547" | "705681" | "8863DF" | "A45E60" | "BC52B7" | "D023DB" | "F01898" | "F45C89" => {
            "Apple"
        }
        "001247" | "001632" | "002119" | "10D542" | "244B81" | "38AA3C" | "50B7C3" | "78471D"
        | "94350A" | "BC1485" | "E458B8" => "Samsung Electronics",
        "B827EB" | "DC4A3E" | "DCA632" | "E45F01" | "2CCF67" => "Raspberry Pi",
        "18FE34" | "240AC4" | "30AEA4" | "3C71BF" | "4C11AE" | "5CCF7F" | "84CCA8" | "A4CF12"
        | "C82B96" | "ECFA96" => "Espressif (IoT)",
        "001132" | "0011D8" | "001B9E" | "0090A9" => "Synology / Western Digital",
        "000048" | "0017C8" | "002673" | "3C2AF4" | "9CEBE8" => "Printer (Epson/Brother/Ricoh)",
        _ => "Не определён",
    }
    .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_known_ouis() {
        assert_eq!(lookup_vendor("D8:0D:17:11:22:33"), "TP-Link");
        assert_eq!(lookup_vendor("00-50-56-aa-bb-cc"), "VMware");
        assert_eq!(lookup_vendor("FF:FF:FF:11:22:33"), "Не определён");
    }
}
