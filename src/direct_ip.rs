//! ScanRDP 0.1.0 — direct-IP (LAN point-to-point) mode helpers.
//!
//! No distributed discovery, no rendezvous server. Peers are addressed by
//! plain IPv4 only; the port is fixed and never exposed to the UI.

use hbb_common::{
    anyhow::{anyhow, bail},
    config::Config,
    log,
    sha2::{Digest, Sha256},
    ResultType,
};

/// Fixed TCP port for direct-IP access (IANA `Unassigned`, 916-952 free block).
/// Deliberately decoupled from `RENDEZVOUS_PORT`/`RELAY_PORT + 1`.
pub const DIRECT_IP_PORT: u16 = 929;


/// Static address book: comma separated plain IPv4 addresses.
pub const OPTION_IP_BOOK: &str = "direct-ip-book";
/// Default whitelist: allow all (a usable starting point; the access switch
/// stays off by default and TOFU/password still gate every session).
pub const DEFAULT_WHITELIST: &str = "0.0.0.0/0";
const TOFU_PREFIX: &str = "direct-ip-tofu-";
/// ScanRDP: per-controller trust records created by an explicit accept.
const TRUST_PREFIX: &str = "direct-ip-trust-";
/// Comma separated index of trusted controller IPs (for listing / revoking).
pub const OPTION_TRUST_INDEX: &str = "direct-ip-trusted";
pub const FIREWALL_RULE_NAME: &str = "ScanRDP-Direct-IP";

/// Local IPv4 addresses, physical NICs first (stable sort), virtual/loopback
/// link-local and APIPA addresses filtered out.
pub fn local_ipv4_sorted() -> Vec<String> {
    let mut v: Vec<(String, bool)> = Vec::new();
    for it in default_net::get_interfaces() {
        let physical = it.mac_addr.is_some() && !is_virtual_iface(&it.name);
        for ip in &it.ipv4 {
            let a = ip.addr;
            let o = a.octets();
            if a.is_loopback() || a.is_unspecified() || (o[0] == 169 && o[1] == 254) {
                continue;
            }
            v.push((a.to_string(), physical));
        }
    }
    // Stable: keeps interface order within the physical / virtual groups.
    v.sort_by_key(|x| !x.1);
    let mut out = Vec::new();
    for (ip, _) in v {
        if !out.contains(&ip) {
            out.push(ip);
        }
    }
    out
}

fn is_virtual_iface(name: &str) -> bool {
    const PREFIXES: &[&str] = &[
        "lo", "docker", "veth", "virbr", "vmnet", "vboxnet", "tun", "tap",
        "tailscale", "zt", "utun", "ppp", "br-", "cni", "wg", "dummy",
    ];
    let n = name.to_lowercase();
    PREFIXES.iter().any(|p| n.starts_with(p))
}

/// Build the self-signed identity message the direct-IP listener sends before
/// the standard handshake. `IdPk` is signed with our own long-term key, so the
/// controller can verify it using the TOFU-pinned public key (no hbbs).
pub fn direct_identity_message() -> ResultType<base::message_proto::Message> {
    use hbb_common::{protobuf::Message as _, rendezvous_proto::IdPk, sodiumoxide::crypto::sign};

    let (sk, pk) = Config::get_key_pair();
    if sk.len() != sign::SECRETKEYBYTES || pk.len() != sign::PUBLICKEYBYTES {
        bail!("ScanRDP: local key pair is not available");
    }
    let mut sk_ = [0u8; sign::SECRETKEYBYTES];
    sk_[..].copy_from_slice(&sk);
    let sk = sign::SecretKey(sk_);
    let id = Config::get_id();
    let signed = sign::sign(
        &IdPk {
            id: id.clone(),
            pk: pk.clone().into(),
            ..Default::default()
        }
        .write_to_bytes()?,
        &sk,
    );
    let mut m = base::message_proto::Message::new();
    m.set_direct_identity(base::message_proto::DirectIdentity {
        id,
        sign_pk: pk.into(),
        signed_id_pk: signed.into(),
        ..Default::default()
    });
    Ok(m)
}

/// Short, human-comparable fingerprint of a long-term signing public key.
pub fn fingerprint(pk: &[u8]) -> String {
    let h = Sha256::digest(pk);
    let hex: String = h[..8].iter().map(|b| format!("{b:02x}")).collect();
    hex.as_bytes()
        .chunks(4)
        .map(|c| std::str::from_utf8(c).unwrap_or("????"))
        .collect::<Vec<_>>()
        .join("-")
}

fn tofu_option(ip: &str) -> String {
    format!("{TOFU_PREFIX}{ip}")
}

/// TOFU check. Returns `true` on first contact (fingerprint not yet pinned).
/// A changed key is rejected outright.
pub fn tofu_check(ip: &str, pk: &[u8]) -> ResultType<bool> {
    if pk.len() != 32 {
        bail!("TOFU: invalid peer public key length from {ip}");
    }
    let hex: String = pk.iter().map(|b| format!("{b:02x}")).collect();
    let cur = Config::get_option(&tofu_option(ip));
    if cur.is_empty() {
        log::info!("TOFU: first contact with {ip}, fingerprint {}", fingerprint(pk));
        return Ok(true);
    }
    if cur != hex {
        bail!("TOFU: peer identity changed for {ip}, connection refused");
    }
    Ok(false)
}

pub fn tofu_accept(ip: &str, pk: &[u8]) {
    let hex: String = pk.iter().map(|b| format!("{b:02x}")).collect();
    Config::set_option(tofu_option(ip), hex);
}

/// Config key the UI writes to answer a first-contact confirmation.
/// `Y` = trust, `N` = refuse. Empty means "still waiting".
pub fn tofu_pending_key(ip: &str) -> String {
    format!("{TOFU_PREFIX}pending-{ip}")
}

/// ScanRDP: ask the main window to show the peer's real fingerprint and wait
/// for an explicit user decision before pinning it. Returns `true` only on
/// explicit trust. Never silently accepts, never blocks forever.
///
/// The Rust side and Dart side share `Config` through the already-generated
/// `main_set_option` FFI, so no new bridge function is needed here.
#[cfg(feature = "flutter")]
pub async fn wait_tofu_confirmation(ip: &str, pk: &[u8]) -> ResultType<bool> {
    let key = tofu_pending_key(ip);
    Config::set_option(key.clone(), String::new());
    let event = serde_json::json!({
        "name": "direct_ip_tofu_confirm",
        "ip": ip,
        "fingerprint": fingerprint(pk),
        "key": key,
    })
    .to_string();
    // `None` means no main window is listening; `Some(false)` means the sink
    // rejected the event. Neither is a state in which we may auto-trust.
    if !matches!(
        crate::flutter::push_global_event(crate::flutter::APP_TYPE_MAIN, event),
        Some(true)
    ) {
        bail!("TOFU: no UI available to confirm first contact with {ip}");
    }
    // 300 * 0.2s = 60s budget for the user to compare fingerprints.
    for _ in 0..300 {
        match Config::get_option(&key).as_str() {
            "Y" => {
                Config::set_option(key, String::new());
                return Ok(true);
            }
            "N" => {
                Config::set_option(key, String::new());
                return Ok(false);
            }
            _ => hbb_common::sleep(0.2).await,
        }
    }
    Config::set_option(key, String::new());
    bail!("TOFU: first-contact confirmation timed out for {ip}");
}

/// Fingerprint already pinned for `ip`, if any (for UI display).
pub fn tofu_pinned_fingerprint(ip: &str) -> String {
    let cur = Config::get_option(&tofu_option(ip));
    if cur.is_empty() {
        return String::new();
    }
    let bytes: Vec<u8> = (0..cur.len())
        .step_by(2)
        .filter_map(|i| u8::from_str_radix(&cur[i..i + 2], 16).ok())
        .collect();
    if bytes.is_empty() {
        String::new()
    } else {
        fingerprint(&bytes)
    }
}

fn to_hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn trust_option(ip: &str) -> String {
    format!("{TRUST_PREFIX}{ip}")
}

/// ScanRDP: record a controller the local user explicitly accepted once.
/// Only ever called from the connection manager's `Authorize` (a human clicked
/// accept) on a secured direct-IP session. Keyed by the socket peer IP; the
/// record also binds the self-reported controller id and, when the controller
/// sends one, its hardware id, so another machine that later takes the same
/// address is not trusted silently.
pub fn trust_peer(ip: &str, peer_id: &str, hwid: &[u8]) {
    if ip.is_empty() || peer_id.is_empty() {
        return;
    }
    let record = serde_json::json!({
        "id": peer_id,
        "hwid": to_hex(hwid),
    })
    .to_string();
    Config::set_option(trust_option(ip), record);
    let mut index = trusted_peers();
    if !index.iter().any(|x| x == ip) {
        index.push(ip.to_owned());
        Config::set_option(OPTION_TRUST_INDEX, index.join(","));
    }
    log::info!("ScanRDP: trusted direct-IP controller {} ({})", ip, peer_id);
}

/// ScanRDP: hit test for [`trust_peer`]. Requires the same socket peer IP, the
/// same controller id and, when the record stored one, the same hardware id.
/// An empty `hwid` never matches a record that has one.
pub fn is_trusted_peer(ip: &str, peer_id: &str, hwid: &[u8]) -> bool {
    if ip.is_empty() || peer_id.is_empty() {
        return false;
    }
    let raw = Config::get_option(&trust_option(ip));
    if raw.is_empty() {
        return false;
    }
    let v: serde_json::Value = match serde_json::from_str(&raw) {
        Ok(v) => v,
        Err(_) => return false,
    };
    if v.get("id").and_then(|x| x.as_str()) != Some(peer_id) {
        return false;
    }
    let stored = v.get("hwid").and_then(|x| x.as_str()).unwrap_or("");
    stored.is_empty() || stored == to_hex(hwid)
}

/// ScanRDP: drop the trust recorded for `ip` (revocation entry point).
pub fn revoke_trust(ip: &str) {
    Config::set_option(trust_option(ip), String::new());
    let index: Vec<String> = trusted_peers().into_iter().filter(|x| x != ip).collect();
    Config::set_option(OPTION_TRUST_INDEX, index.join(","));
    log::info!("ScanRDP: revoked direct-IP trust for {}", ip);
}

/// ScanRDP: every controller IP currently trusted (index for listing/revoking).
pub fn trusted_peers() -> Vec<String> {
    Config::get_option(OPTION_TRUST_INDEX)
        .split(',')
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .collect()
}

pub fn ip_book() -> Vec<String> {
    Config::get_option(OPTION_IP_BOOK)
        .split(',')
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty() && hbb_common::is_ip_str(s))
        .collect()
}

pub fn whitelist() -> String {
    let v = Config::get_option("whitelist");
    if v.trim().is_empty() {
        DEFAULT_WHITELIST.to_owned()
    } else {
        v
    }
}

/// Validate a comma separated CIDR / plain-IP whitelist value.
pub fn validate_whitelist(v: &str) -> ResultType<()> {
    for part in v.split(',').map(|s| s.trim()).filter(|s| !s.is_empty()) {
        let (addr, bits) = match part.split_once('/') {
            Some((a, b)) => (a, Some(b.parse::<u8>().map_err(|_| anyhow!("invalid CIDR: {part}"))?)),
            None => (part, None),
        };
        addr.parse::<std::net::Ipv4Addr>()
            .map_err(|_| anyhow!("invalid IPv4 in whitelist: {part}"))?;
        if let Some(b) = bits {
            if b > 32 {
                bail!("invalid CIDR prefix in whitelist: {part}");
            }
        }
    }
    Ok(())
}

/// Open the local firewall for the fixed port, restricted to `cidr`.
/// Failures must surface to the UI: a silent failure looks like a network error.
#[cfg(windows)]
pub fn ensure_firewall_rule(cidr: &str) -> ResultType<()> {
    validate_whitelist(cidr)?;
    // Rebuild rather than accumulate: always drop the old rule first.
    let _ = remove_firewall_rule();
    // The installer ships a broad "{app_name} Service" program rule (any source);
    // disable it so the source restriction below actually means something.
    // Both the current name and the legacy upstream one are covered, in case an
    // older build was installed on this machine before.
    for legacy in ["ScanRDP Service", "RustDesk Service"] {
        let _ = std::process::Command::new("powershell")
            .args([
                "-NoProfile", "-NonInteractive", "-Command",
                &format!(
                    "Disable-NetFirewallRule -DisplayName '{legacy}' -ErrorAction SilentlyContinue"
                ),
            ])
            .output();
    }
    let remote = whitelist_to_ps(cidr);
    let ps = format!(
        "New-NetFirewallRule -DisplayName '{name}' -Direction Inbound -Action Allow -Protocol TCP -LocalPort {port} -RemoteAddress {remote} -Profile Any -ErrorAction Stop",
        name = FIREWALL_RULE_NAME,
        port = DIRECT_IP_PORT,
        remote = remote,
    );
    let out = std::process::Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", &ps])
        .output()
        .map_err(|e| anyhow!("failed to run powershell: {e}"))?;
    if !out.status.success() {
        bail!("firewall rule failed: {}", String::from_utf8_lossy(&out.stderr));
    }
    Ok(())
}

#[cfg(windows)]
fn whitelist_to_ps(cidr: &str) -> String {
    let parts: Vec<String> = cidr
        .split(',')
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .collect();
    if parts.is_empty() || parts.iter().any(|p| p == "0.0.0.0/0") {
        "Any".to_owned()
    } else if parts.len() == 1 {
        parts[0].clone()
    } else {
        format!("@({})", parts.join(","))
    }
}

#[cfg(windows)]
pub fn remove_firewall_rule() -> ResultType<()> {
    let ps = format!("Remove-NetFirewallRule -DisplayName '{FIREWALL_RULE_NAME}' -ErrorAction SilentlyContinue");
    let out = std::process::Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", &ps])
        .output()
        .map_err(|e| anyhow!("failed to run powershell: {e}"))?;
    if !out.status.success() {
        bail!("failed to remove firewall rule: {}", String::from_utf8_lossy(&out.stderr));
    }
    Ok(())
}

#[cfg(target_os = "linux")]
pub fn ensure_firewall_rule(cidr: &str) -> ResultType<()> {
    validate_whitelist(cidr)?;
    // ufw is present on most desktop distros; firewalld handled separately by
    // deployment. No rule is created when neither exists (macOS-like behaviour).
    if std::path::Path::new("/usr/sbin/ufw").exists() {
        let out = std::process::Command::new("ufw")
            .args([
                "allow", "from", cidr.split(',').next().unwrap_or(cidr).trim(),
                "to", "any", "port", &DIRECT_IP_PORT.to_string(), "proto", "tcp",
            ])
            .output()
            .map_err(|e| anyhow!("failed to run ufw: {e}"))?;
        if !out.status.success() {
            bail!("ufw rule failed: {}", String::from_utf8_lossy(&out.stderr));
        }
    }
    Ok(())
}

#[cfg(target_os = "linux")]
pub fn remove_firewall_rule() -> ResultType<()> {
    Ok(())
}

#[cfg(not(any(windows, target_os = "linux")))]
pub fn ensure_firewall_rule(_cidr: &str) -> ResultType<()> {
    Ok(())
}

#[cfg(not(any(windows, target_os = "linux")))]
pub fn remove_firewall_rule() -> ResultType<()> {
    Ok(())
}
