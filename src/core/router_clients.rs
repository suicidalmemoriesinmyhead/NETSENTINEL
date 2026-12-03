use crate::core::{HostInfo, is_authorized_local_ip};
use crate::utils::oui;
use aes::Aes128;
use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use cbc::{Decryptor, Encryptor};
use cipher::{BlockDecryptMut, BlockEncryptMut, KeyIvInit, block_padding::Pkcs7};
use hmac::{Hmac, Mac};
use md5::Md5;
use rand::{Rng, rngs::OsRng};
use rsa::{BigUint, Oaep, Pkcs1v15Encrypt, RsaPublicKey};
use serde_json::Value;
use sha1::Sha1;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

type HmacSha256 = Hmac<Sha256>;

/// Reads the router's online client list using its local, read-only web API.
/// The password is only used to complete the local login handshake and is never persisted.
pub async fn read_tp_link_clients(
    gateway: Ipv4Addr,
    password: &str,
) -> Result<Vec<HostInfo>, String> {
    if !is_authorized_local_ip(IpAddr::V4(gateway)) {
        return Err("Адрес шлюза не относится к локальной сети.".to_string());
    }
    if password.is_empty() {
        return Err("Введите пароль администратора роутера.".to_string());
    }

    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(8))
        .danger_accept_invalid_certs(true)
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|_| "Не удалось подготовить локальное подключение к роутеру.".to_string())?;

    // Older and newer TP-Link builds may expose the local panel over either protocol.
    // Only the two read-only key-exchange requests are attempted before choosing a base URL.
    let mut handshake = None;
    let mut last_error = "Веб-панель роутера не отвечает.".to_string();
    for scheme in ["http", "https"] {
        let base = format!("{scheme}://{gateway}/cgi-bin/luci/;stok=12345");
        let keys = match post_form(
            &client,
            &format!("{base}/login?form=keys"),
            &[("operation", "read")],
        )
        .await
        {
            Ok(value) => value,
            Err(error) => {
                last_error = error;
                continue;
            }
        };
        let auth = match post_form(
            &client,
            &format!("{base}/login?form=auth"),
            &[("operation", "read")],
        )
        .await
        {
            Ok(value) => value,
            Err(error) => {
                last_error = error;
                continue;
            }
        };
        let config = post_form(
            &client,
            &format!("{base}/device_config?form=config"),
            &[("operation", "read")],
        )
        .await
        .ok();
        handshake = Some((base, keys, auth, config));
        break;
    }
    let Some((base, keys_reply, auth_reply, config_reply)) = handshake else {
        return Err(last_error);
    };

    let keys_reply = response_value(keys_reply, None)?;
    ensure_success(&keys_reply)?;
    let auth_reply = response_value(auth_reply, None)?;
    ensure_success(&auth_reply)?;
    let keys_data = data_value(&keys_reply);
    let auth_data = data_value(&auth_reply);
    let login_key = public_key_from_pair(
        keys_data
            .get("password")
            .ok_or_else(|| "Роутер вернул неизвестный формат ключей входа.".to_string())?,
    )?;
    let api_key = public_key_from_pair(
        auth_data
            .get("key")
            .ok_or_else(|| "Роутер вернул неизвестный формат ключей API.".to_string())?,
    )?;
    let sequence = auth_data
        .get("seq")
        .and_then(number_value)
        .ok_or_else(|| "Роутер не вернул номер сессии API.".to_string())?;

    let capabilities = config_reply
        .as_ref()
        .and_then(|reply| response_value(reply.clone(), None).ok())
        .map(|reply| RouterCapabilities::from_config(data_value(&reply)))
        .unwrap_or_default();
    let hash_input = zeroize::Zeroizing::new(format!("admin{password}"));
    let hash = if capabilities.sha256_password_hash {
        hex::encode(Sha256::digest(hash_input.as_bytes()))
    } else {
        hex::encode(Md5::digest(hash_input.as_bytes()))
    };
    let mut crypto = TpEncryptor::new(hash, sequence, api_key, capabilities.clone());
    let encrypted_password = rsa_encrypt_with_mode(&login_key, password, capabilities.rsa_oaep)?;
    let login_plain = format!("password={encrypted_password}&operation=login&confirm=true");
    let login_form = crypto.seal(&login_plain, true)?;
    let login_response =
        post_encrypted(&client, &format!("{base}/login?form=login"), &login_form).await?;
    let login_reply = response_value(login_response, Some(&crypto))?;
    ensure_success(&login_reply).map_err(|_| {
        "Роутер отклонил вход. Проверьте пароль администратора и повторите попытку.".to_string()
    })?;
    let token = data_value(&login_reply)
        .get("stok")
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| "Роутер не подтвердил вход в панель.".to_string())?;

    let client_url = format!(
        "{}{}{}",
        base.split("/cgi-bin/luci/").next().unwrap_or(""),
        format!("/cgi-bin/luci/;stok={token}"),
        "/admin/smart_network?form=game_accelerator"
    );
    let load_clients = crypto.seal("operation=loadDevice", false)?;
    let clients_response = post_encrypted(&client, &client_url, &load_clients).await?;
    let clients_reply = response_value(clients_response, Some(&crypto))?;
    ensure_success(&clients_reply)?;
    let clients_data = data_value(&clients_reply);
    let records = find_client_array(clients_data).ok_or_else(|| {
        "Роутер вошёл, но вернул список клиентов в неизвестном формате.".to_string()
    })?;

    // The online-client endpoint is the source of truth. DHCP data only supplies a
    // fallback name for a client with the same MAC; it never adds another device.
    let dhcp_names = read_dhcp_names(&client, &base, token, &mut crypto).await;
    let dhcp_by_mac: HashMap<String, String> = dhcp_names;
    let now = chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string();
    let mut by_mac = HashMap::<String, HostInfo>::new();
    let record_count = records.len();

    for record in records {
        let Some(ip) = value_string(record, &["ip", "ipaddr", "ip_address"])
            .and_then(|value| value.parse::<Ipv4Addr>().ok())
        else {
            continue;
        };
        if !is_authorized_local_ip(IpAddr::V4(ip)) {
            continue;
        }
        let Some(mac) =
            value_string(record, &["mac", "macaddr", "mac_address"]).and_then(normalize_mac)
        else {
            continue;
        };
        let tag = value_string(record, &["deviceTag", "device_tag", "status"])
            .unwrap_or_default()
            .to_ascii_lowercase();
        if tag == "offline" || tag == "disconnected" {
            continue;
        }

        let router_name = value_string(
            record,
            &["deviceName", "device_name", "name", "hostname", "alias"],
        )
        .filter(|name| !is_placeholder_name(name));
        let name = router_name
            .or_else(|| dhcp_by_mac.get(&mac).cloned())
            .filter(|name| !is_placeholder_name(name));
        let vendor = oui::lookup_vendor(&mac);
        let device_type =
            crate::core::discovery::classify_device(ip == gateway, false, &vendor, name.as_deref());
        by_mac.insert(
            mac.clone(),
            HostInfo {
                ip: ip.to_string(),
                mac: Some(mac),
                vendor,
                hostname: name,
                device_type,
                is_gateway: ip == gateway,
                is_local: false,
                online: true,
                rtt_ms: None,
                open_ports: Vec::new(),
                first_seen: now.clone(),
                last_seen: now.clone(),
            },
        );
    }

    if record_count > 0 && by_mac.is_empty() {
        return Err(
            "Список роутера получен, но адреса устройств не удалось распознать.".to_string(),
        );
    }

    let mut hosts: Vec<HostInfo> = by_mac.into_values().collect();
    hosts.sort_by_key(|host| {
        host.ip
            .parse::<Ipv4Addr>()
            .map(u32::from)
            .unwrap_or(u32::MAX)
    });
    // Defend against malformed firmware lists that repeat an IP with different MACs.
    let mut seen_ips = HashMap::new();
    hosts.retain(|host| {
        host.ip
            .parse::<Ipv4Addr>()
            .map(|ip| seen_ips.insert(ip, ()).is_none())
            .unwrap_or(false)
    });
    Ok(hosts)
}

async fn read_dhcp_names(
    client: &reqwest::Client,
    base: &str,
    token: &str,
    crypto: &mut TpEncryptor,
) -> HashMap<String, String> {
    let origin = base.split("/cgi-bin/luci/").next().unwrap_or("");
    let url = format!("{origin}/cgi-bin/luci/;stok={token}/admin/dhcps?form=client");
    let Ok(form) = crypto.seal("operation=load", false) else {
        return HashMap::new();
    };
    let Ok(response) = post_encrypted(client, &url, &form).await else {
        return HashMap::new();
    };
    let Ok(reply) = response_value(response, Some(crypto)) else {
        return HashMap::new();
    };
    if ensure_success(&reply).is_err() {
        return HashMap::new();
    }
    let mut names = HashMap::new();
    collect_dhcp_names(data_value(&reply), &mut names);
    names
}

fn collect_dhcp_names(value: &Value, out: &mut HashMap<String, String>) {
    match value {
        Value::Array(items) => {
            for item in items {
                if let (Some(mac), Some(name)) = (
                    value_string(item, &["mac", "macaddr", "mac_address"]).and_then(normalize_mac),
                    value_string(item, &["name", "hostname", "deviceName"]),
                ) {
                    if !is_placeholder_name(&name) {
                        out.insert(mac, name);
                    }
                }
                collect_dhcp_names(item, out);
            }
        }
        Value::Object(object) => {
            for nested in object.values() {
                collect_dhcp_names(nested, out);
            }
        }
        _ => {}
    }
}

async fn post_form(
    client: &reqwest::Client,
    url: &str,
    fields: &[(&str, &str)],
) -> Result<Value, String> {
    let response = client
        .post(url)
        .header(
            reqwest::header::CONTENT_TYPE,
            "application/x-www-form-urlencoded",
        )
        .form(fields)
        .send()
        .await
        .map_err(|_| "Не удалось подключиться к локальной панели роутера.".to_string())?;
    let response = response
        .error_for_status()
        .map_err(|_| "Роутер вернул ошибку при открытии панели.".to_string())?;
    response
        .json::<Value>()
        .await
        .map_err(|_| "Роутер вернул неожиданный ответ панели.".to_string())
}

async fn post_encrypted(
    client: &reqwest::Client,
    url: &str,
    form: &EncryptedForm,
) -> Result<Value, String> {
    let fields = [("sign", form.sign.as_str()), ("data", form.data.as_str())];
    let response = client
        .post(url)
        .header(
            reqwest::header::CONTENT_TYPE,
            "application/x-www-form-urlencoded",
        )
        .form(&fields)
        .send()
        .await
        .map_err(|_| "Связь с роутером прервалась во время чтения списка.".to_string())?;
    let response = response
        .error_for_status()
        .map_err(|_| "Роутер отклонил запрос списка клиентов.".to_string())?;
    response
        .json::<Value>()
        .await
        .map_err(|_| "Роутер вернул неожиданный ответ списка клиентов.".to_string())
}

fn response_value(mut value: Value, crypto: Option<&TpEncryptor>) -> Result<Value, String> {
    if let (Some(crypto), Some(ciphertext)) = (crypto, value.get("data").and_then(Value::as_str)) {
        if let Ok(plain) = crypto.open(ciphertext) {
            if let Ok(decrypted) = serde_json::from_str::<Value>(&plain) {
                value = decrypted;
            } else if let Some(root) = value.as_object_mut() {
                root.insert("data".to_string(), Value::String(plain));
            }
        } else if let Ok(parsed) = serde_json::from_str::<Value>(ciphertext) {
            if let Some(root) = value.as_object_mut() {
                root.insert("data".to_string(), parsed);
            }
        }
    }
    Ok(value)
}

fn ensure_success(value: &Value) -> Result<(), String> {
    if value.get("success").and_then(Value::as_bool) == Some(false) {
        return Err("Роутер отклонил локальный запрос.".to_string());
    }
    if value
        .get("errorcode")
        .is_some_and(|code| code.as_i64().is_some_and(|n| n != 0))
    {
        return Err("Роутер отклонил локальный запрос.".to_string());
    }
    Ok(())
}

fn data_value(value: &Value) -> &Value {
    value.get("data").unwrap_or(value)
}

fn number_value(value: &Value) -> Option<u64> {
    value
        .as_u64()
        .or_else(|| value.as_str().and_then(|text| text.parse().ok()))
}

fn public_key_from_pair(value: &Value) -> Result<RsaPublicKey, String> {
    let pair = value
        .as_array()
        .filter(|pair| pair.len() >= 2)
        .ok_or_else(|| "Роутер вернул неизвестный формат ключа.".to_string())?;
    let modulus = pair[0]
        .as_str()
        .and_then(|text| hex::decode(text).ok())
        .ok_or_else(|| "Не удалось прочитать открытый ключ роутера.".to_string())?;
    let exponent = pair[1]
        .as_str()
        .and_then(|text| hex::decode(text).ok())
        .ok_or_else(|| "Не удалось прочитать открытый ключ роутера.".to_string())?;
    RsaPublicKey::new(
        BigUint::from_bytes_be(&modulus),
        BigUint::from_bytes_be(&exponent),
    )
    .map_err(|_| "Открытый ключ роутера имеет неверный формат.".to_string())
}

fn rsa_encrypt_with_mode(key: &RsaPublicKey, plain: &str, oaep: bool) -> Result<String, String> {
    let encrypted = if oaep {
        key.encrypt(&mut OsRng, Oaep::new::<Sha1>(), plain.as_bytes())
    } else {
        key.encrypt(&mut OsRng, Pkcs1v15Encrypt, plain.as_bytes())
    }
    .map_err(|_| "Не удалось зашифровать запрос для роутера.".to_string())?;
    Ok(hex::encode(encrypted))
}

struct TpEncryptor {
    key: String,
    iv: String,
    hash: String,
    sequence: u64,
    rsa: RsaPublicKey,
    capabilities: RouterCapabilities,
}

#[derive(Clone, Default)]
struct RouterCapabilities {
    sha256_password_hash: bool,
    rsa_oaep: bool,
    replace_hash: bool,
}

impl RouterCapabilities {
    fn from_config(config: &Value) -> Self {
        let certifications = config
            .get("certification")
            .map(|value| match value {
                Value::String(text) => text.clone(),
                Value::Array(values) => values
                    .iter()
                    .filter_map(Value::as_str)
                    .collect::<Vec<_>>()
                    .join(" "),
                _ => String::new(),
            })
            .unwrap_or_default()
            .to_ascii_uppercase();
        let stage2 = certifications.contains("SG CLS L1 STAGE2");
        let sha256_password_hash = ["RG", "SG CLS L1 STAGE2", "CE RED", "ANATEL"]
            .iter()
            .any(|supported| certifications.contains(supported));
        Self {
            sha256_password_hash,
            rsa_oaep: stage2,
            replace_hash: stage2,
        }
    }
}

struct EncryptedForm {
    sign: String,
    data: String,
}

impl TpEncryptor {
    fn new(
        hash: String,
        sequence: u64,
        rsa: RsaPublicKey,
        capabilities: RouterCapabilities,
    ) -> Self {
        let mut rng = OsRng;
        let key = random_digits(&mut rng, 16);
        let iv = random_digits(&mut rng, 16);
        Self {
            key,
            iv,
            hash,
            sequence,
            rsa,
            capabilities,
        }
    }

    fn seal(&mut self, plain: &str, wrap_key_with_rsa: bool) -> Result<EncryptedForm, String> {
        let cipher = Encryptor::<Aes128>::new_from_slices(self.key.as_bytes(), self.iv.as_bytes())
            .map_err(|_| "Не удалось подготовить шифрование запроса.".to_string())?
            .encrypt_padded_vec_mut::<Pkcs7>(plain.as_bytes());
        let data = BASE64.encode(cipher);
        if self.capabilities.replace_hash && !wrap_key_with_rsa {
            self.hash = hex::encode(Sha256::digest(data.as_bytes()));
        }
        let mut signed = if wrap_key_with_rsa {
            format!(
                "k={}&i={}&h={}&s={}",
                self.key,
                self.iv,
                self.hash,
                self.sequence + data.len() as u64
            )
        } else {
            format!("h={}&s={}", self.hash, self.sequence + data.len() as u64)
        };
        let mut sign = String::new();
        while !signed.is_empty() {
            let take = signed.len().min(53);
            let part = signed.drain(..take).collect::<String>();
            if wrap_key_with_rsa {
                sign.push_str(&rsa_encrypt_with_mode(
                    &self.rsa,
                    &part,
                    self.capabilities.rsa_oaep,
                )?);
            } else {
                let mut mac = HmacSha256::new_from_slice(self.formatted_key().as_bytes())
                    .map_err(|_| "Не удалось подписать локальный запрос.".to_string())?;
                mac.update(part.as_bytes());
                sign.push_str(&hex::encode(mac.finalize().into_bytes()));
            }
        }
        Ok(EncryptedForm { sign, data })
    }

    fn open(&self, ciphertext: &str) -> Result<String, String> {
        let mut encrypted = BASE64
            .decode(ciphertext)
            .map_err(|_| "Зашифрованный ответ роутера повреждён.".to_string())?;
        let decrypted =
            Decryptor::<Aes128>::new_from_slices(self.key.as_bytes(), self.iv.as_bytes())
                .map_err(|_| "Не удалось открыть ответ роутера.".to_string())?
                .decrypt_padded_vec_mut::<Pkcs7>(&mut encrypted)
                .map_err(|_| "Не удалось открыть ответ роутера.".to_string())?;
        String::from_utf8(decrypted)
            .map_err(|_| "Ответ роутера содержит неверный текст.".to_string())
    }

    fn formatted_key(&self) -> String {
        format!("k={}&i={}", self.key, self.iv)
    }
}

fn random_digits(rng: &mut impl Rng, len: usize) -> String {
    (0..len)
        .map(|_| char::from(b'0' + rng.gen_range(0..10)))
        .collect()
}

fn find_client_array(value: &Value) -> Option<&Vec<Value>> {
    fn walk<'a>(value: &'a Value, hinted: bool) -> Option<&'a Vec<Value>> {
        match value {
            Value::Array(items) => {
                if items.iter().any(is_client_record) || (hinted && items.is_empty()) {
                    return Some(items);
                }
                items.iter().find_map(|item| walk(item, false))
            }
            Value::Object(object) => {
                for (key, nested) in object {
                    let key = key.to_ascii_lowercase();
                    if key.contains("client")
                        || key.contains("device")
                        || key == "data"
                        || key == "list"
                    {
                        if let Some(items) = walk(nested, true) {
                            return Some(items);
                        }
                    }
                }
                object.values().find_map(|nested| walk(nested, false))
            }
            _ => None,
        }
    }
    walk(value, true)
}

fn is_client_record(value: &Value) -> bool {
    value.is_object()
        && value_string(value, &["mac", "macaddr", "mac_address"]).is_some()
        && value_string(value, &["ip", "ipaddr", "ip_address"]).is_some()
}

fn value_string(value: &Value, keys: &[&str]) -> Option<String> {
    let object = value.as_object()?;
    keys.iter().find_map(|key| {
        object.iter().find_map(|(candidate, value)| {
            (candidate.eq_ignore_ascii_case(key))
                .then(|| {
                    value
                        .as_str()
                        .map(str::trim)
                        .filter(|text| !text.is_empty())
                        .map(str::to_string)
                })
                .flatten()
        })
    })
}

fn normalize_mac(value: String) -> Option<String> {
    let compact: String = value
        .chars()
        .filter(|ch| ch.is_ascii_hexdigit())
        .map(|ch| ch.to_ascii_uppercase())
        .collect();
    if compact.len() != 12 {
        return None;
    }
    Some(
        compact
            .as_bytes()
            .chunks(2)
            .map(|pair| std::str::from_utf8(pair).unwrap_or("00"))
            .collect::<Vec<_>>()
            .join(":"),
    )
}

fn is_placeholder_name(value: &str) -> bool {
    let normalized = value.trim().to_ascii_lowercase();
    normalized.is_empty() || normalized == "--" || normalized == "---" || normalized == "unknown"
}
