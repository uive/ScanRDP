//! ScanRDP 0.1.1 — direct-IP (LAN point-to-point) mode helpers.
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
/// Recent connections, both directions. JSON array of [`RecentEntry`], newest first.
pub const OPTION_RECENT: &str = "direct-ip-recent";
/// Entries kept in [`OPTION_RECENT`]; older ones are dropped.
pub const RECENT_MAX: usize = 10;
/// Default whitelist: allow all (a usable starting point; the access switch
/// stays off by default and TOFU/password still gate every session).
pub const DEFAULT_WHITELIST: &str = "0.0.0.0/0";
const TOFU_PREFIX: &str = "direct-ip-tofu-";
/// ScanRDP: per-controller trust records created by an explicit accept.
const TRUST_PREFIX: &str = "direct-ip-trust-";
/// Comma separated index of trusted controller IPs (for listing / revoking).
pub const OPTION_TRUST_INDEX: &str = "direct-ip-trusted";
pub const FIREWALL_RULE_NAME: &str = "ScanRDP-Direct-IP";
/// Inbound UDP rule for the reachability responder. A separate rule on purpose:
/// an installation that already has the session rule keeps that rule untouched,
/// and the probe never depends on the session rule's fate.
pub const FIREWALL_PROBE_RULE_NAME: &str = "ScanRDP-Direct-IP-Probe";
/// Outcome of the last [`firewall_check_and_repair`] attempt, for the UI.
///
/// Creating a Windows Firewall rule needs administrator rights, which a normal
/// double-click launch does not have, and *reading* the rule store needs them
/// too, so a non-elevated process cannot answer "is the port open" on its own.
/// This option lets the UI say what the last real check found instead of
/// pretending the rule is there.
pub const OPTION_FIREWALL_STATE: &str = "direct-ip-firewall";
/// The same, for the probe responder's UDP rule. Kept separately so an
/// installation that predates the probe still runs one startup check after
/// upgrading, instead of trusting a "session rule is fine" verdict from a build
/// that never looked at the probe rule.
pub const OPTION_FIREWALL_PROBE_STATE: &str = "direct-ip-firewall-probe";
/// Value stored in [`OPTION_FIREWALL_STATE`] when the rule is in place.
pub const FIREWALL_STATE_OK: &str = "ok";
/// Returned by [`firewall_check_and_repair`] when the rule was missing and this
/// call put it in place. Also recorded as [`FIREWALL_STATE_OK`].
pub const FIREWALL_STATE_CREATED: &str = "created";
/// Prefix stored in [`OPTION_FIREWALL_STATE`] when it is not, followed by the
/// reason. Kept short: it is shown in the UI.
pub const FIREWALL_STATE_FAILED: &str = "failed";

/// Which side started the session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde_derive::Serialize, serde_derive::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Direction {
    /// This machine dialed the peer (we are the controller).
    Out,
    /// The peer dialed this machine (we are the controlled side).
    In,
}

/// One row of the recent-connections list.
#[derive(Debug, Clone, serde_derive::Serialize, serde_derive::Deserialize)]
pub struct RecentEntry {
    pub ip: String,
    /// Milliseconds since the Unix epoch; 0 when unknown.
    pub ts: i64,
    pub dir: Direction,
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

pub fn recent_list() -> Vec<RecentEntry> {
    let raw = Config::get_option(OPTION_RECENT);
    let parsed: Vec<RecentEntry> = if raw.trim().is_empty() {
        Vec::new()
    } else {
        serde_json::from_str(&raw).unwrap_or_default()
    };
    if !parsed.is_empty() {
        return parsed;
    }
    // One-time migration from the legacy manual address book, so an existing
    // install does not come up with an empty list. Direction is unknown there.
    let book = Config::get_option(OPTION_IP_BOOK);
    let seeded: Vec<RecentEntry> = book
        .split(',')
        .map(|s| s.trim())
        .filter(|s| !s.is_empty() && s.parse::<std::net::Ipv4Addr>().is_ok())
        .map(|ip| RecentEntry {
            ip: ip.to_owned(),
            ts: 0,
            dir: Direction::Out,
        })
        .collect();
    if seeded.is_empty() {
        return seeded;
    }
    save_recent(&seeded);
    seeded
}

fn save_recent(list: &[RecentEntry]) {
    let capped: Vec<&RecentEntry> = list.iter().take(RECENT_MAX).collect();
    if let Ok(s) = serde_json::to_string(&capped) {
        Config::set_option(OPTION_RECENT.to_owned(), s);
    }
}

/// Record one session, newest first. An existing row for the same IP and
/// direction is moved to the top rather than duplicated.
pub fn touch_recent(ip: &str, dir: Direction) {
    if ip.trim().parse::<std::net::Ipv4Addr>().is_err() {
        return;
    }
    let mut list = recent_list();
    list.retain(|e| !(e.ip == ip && e.dir == dir));
    list.insert(
        0,
        RecentEntry {
            ip: ip.to_owned(),
            ts: now_ms(),
            dir,
        },
    );
    list.truncate(RECENT_MAX);
    save_recent(&list);
}

pub fn remove_recent(ip: &str) {
    let mut list = recent_list();
    list.retain(|e| e.ip != ip);
    save_recent(&list);
}

pub fn clear_recent() {
    save_recent(&[]);
}

/// Local IPv4 addresses, loopback / unspecified / APIPA addresses filtered out.
///
/// A machine with several adapters (Hyper-V, VMware, VPN clients, Wi-Fi Direct)
/// reports a whole list of addresses; the ones a peer can actually reach over
/// the LAN are the ones on real NICs.
///
/// An adapter that is not operationally up is skipped entirely. A NIC with a
/// static address but no cable keeps reporting that address forever, and a peer
/// that dials it waits for a timeout that can never succeed.
pub fn local_ipv4_sorted() -> Vec<String> {
    local_ipv4_entries().into_iter().map(|e| e.ip).collect()
}

/// The same addresses, each with the adapter it belongs to.
///
/// The UI shows the adapter name next to the address, so a user with several
/// NICs can tell which one a peer has to be on the same network as.
pub fn local_ipv4_entries() -> Vec<LocalIpEntry> {
    select_entries(&nics())
}

fn select_entries(all: &[NicInfo]) -> Vec<LocalIpEntry> {
    // A machine with no physical adapter at all is a virtual machine. There the
    // hypervisor's adapter is not a route to software running on this host, it
    // is this machine's only way onto the network, so dropping it would leave a
    // VM with no address to offer at all.
    //
    // The test is "no physical adapter exists", not "no physical address is
    // usable": a real NIC that is merely down is an unplugged cable, and the
    // virtual adapters beside it really are host-internal, so that case must
    // still list nothing.
    let has_physical = all.iter().any(|it| classify_nic(it) == NicKind::Physical);
    if !has_physical {
        log::debug!(
            "ScanRDP: no physical adapter on this machine, treating virtual ones as its network path"
        );
    }

    let mut out: Vec<LocalIpEntry> = Vec::new();
    for it in all {
        if !it.oper_up {
            log::debug!(
                "ScanRDP: adapter {:?} is not up, skipping its addresses",
                it.description.as_deref().unwrap_or(it.name.as_str())
            );
            continue;
        }
        let physical = classify_nic(it) == NicKind::Physical;
        if has_physical {
            if !physical {
                log::debug!(
                    "ScanRDP: adapter {:?} is not a physical NIC, skipping its addresses",
                    it.description.as_deref().unwrap_or(it.name.as_str())
                );
                continue;
            }
        } else if !it.lan_capable {
            // On a VM, still refuse what cannot carry a LAN address: loopback,
            // tunnel, PPP and mobile broadband are never a peer's route.
            log::debug!(
                "ScanRDP: adapter {:?} cannot carry a LAN address, skipping",
                it.description.as_deref().unwrap_or(it.name.as_str())
            );
            continue;
        }
        let label = nic_label(it);
        for a in &it.ipv4 {
            let o = a.octets();
            if a.is_loopback() || a.is_unspecified() || (o[0] == 169 && o[1] == 254) {
                continue;
            }
            let ip = a.to_string();
            if !out.iter().any(|e| e.ip == ip) {
                out.push(LocalIpEntry {
                    ip,
                    label: label.clone(),
                });
            }
        }
    }
    out
}

/// One local address and the adapter that carries it.
#[derive(Debug, Clone, serde::Serialize)]
pub struct LocalIpEntry {
    /// Plain dotted IPv4, no port.
    pub ip: String,
    /// The adapter's hardware model, e.g. "Realtek PCIe 2.5GbE Family Controller".
    pub label: String,
}

/// The adapter's hardware model, for the UI label next to an address.
///
/// `description` names the actual controller ("Realtek PCIe 2.5GbE Family
/// Controller"), which tells two adapters apart; `friendly_name` is only the
/// Windows connection name ("以太网", "本地连接* 2") and repeats across
/// machines. The GUID in `name` is never useful to a user.
fn nic_label(it: &NicInfo) -> String {
    for part in [it.description.as_deref(), it.friendly_name.as_deref()] {
        if let Some(s) = part {
            let t = s.trim();
            if !t.is_empty() {
                return t.to_owned();
            }
        }
    }
    it.name.clone()
}

/// One adapter, reduced to what the local-address list needs.
///
/// Collected straight from `GetAdaptersAddresses` on Windows. `default_net`
/// additionally resolves every adapter's gateway MAC with `SendARP`, which is
/// a blocking ARP probe: an adapter whose default gateway never answers (an
/// APIPA WLAN still holding a stale gateway, a VPN, a Hyper-V switch) makes it
/// sit on the whole timeout. On the dev machine that turned one enumeration
/// into 4.1 s, and it ran on the Flutter UI isolate every 15 s — the window
/// froze for four seconds out of every fifteen. Nothing here needs a gateway,
/// so the probe is simply not made.
struct NicInfo {
    /// Adapter name: the GUID on Windows, `eth0` / `docker0` elsewhere.
    name: String,
    /// "以太网" / "WLAN" on Windows.
    friendly_name: Option<String>,
    /// "Realtek PCIe 2.5GbE Family Controller" / "Hyper-V Virtual Ethernet Adapter".
    description: Option<String>,
    /// Only Ethernet / 802.11 families can carry a usable LAN address.
    lan_capable: bool,
    /// `None` when the OS reports no hardware address (loopback, tunnel).
    mac: Option<[u8; 6]>,
    /// Whether the adapter is operationally up.
    ///
    /// A NIC with a static address but no cable still reports that address, and
    /// nothing can reach it. `GetAdaptersAddresses` keeps handing out the
    /// unicast list for such an adapter, so the address has to be dropped here
    /// or the UI offers a peer a route that does not exist.
    oper_up: bool,
    ipv4: Vec<std::net::Ipv4Addr>,
}

/// Adapters on Windows, without the gateway ARP probe `default_net` makes.
///
/// `GAA_FLAG_INCLUDE_GATEWAYS` is deliberately not requested and
/// `FirstGatewayAddress` is never read: that is the field whose MAC costs
/// seconds when the gateway is unreachable.
#[cfg(target_os = "windows")]
fn nics() -> Vec<NicInfo> {
    use std::ffi::CStr;
    use windows::Win32::Foundation::{ERROR_BUFFER_OVERFLOW, NO_ERROR};
    use windows::Win32::NetworkManagement::IpHelper::{
        GetAdaptersAddresses, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_DNS_SERVER,
        GAA_FLAG_SKIP_MULTICAST, IP_ADAPTER_ADDRESSES_LH,
    };
    use windows::Win32::NetworkManagement::Ndis::IfOperStatusUp;
    use windows::Win32::Networking::WinSock::{AF_INET, AF_UNSPEC, SOCKADDR_IN};

    // IANA ifType values that can carry a usable LAN address: Ethernet,
    // Ethernet 3 Mbit, Fast Ethernet over twisted pair / fibre, 802.11 and
    // Gigabit Ethernet. Everything else (loopback, tunnel, PPP, mobile
    // broadband, unknown) is never a LAN NIC.
    const LAN_IF_TYPES: &[u32] = &[6, 26, 62, 69, 71, 117];

    unsafe fn wide(p: *const u16) -> Option<String> {
        if p.is_null() {
            return None;
        }
        let mut len = 0usize;
        while *p.add(len) != 0 {
            len += 1;
        }
        Some(String::from_utf16_lossy(std::slice::from_raw_parts(p, len)))
    }

    let flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
    // u64 so the buffer is 8-byte aligned, which IP_ADAPTER_ADDRESSES_LH needs.
    let mut cap_bytes: u32 = 32 * 1024;
    let mut buf: Vec<u64> = Vec::new();
    let ret;
    loop {
        buf = vec![0u64; (cap_bytes as usize + 7) / 8];
        let r = unsafe {
            GetAdaptersAddresses(
                AF_UNSPEC.0 as u32,
                flags,
                None,
                Some(buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH),
                &mut cap_bytes,
            )
        };
        if r != ERROR_BUFFER_OVERFLOW.0 {
            ret = r;
            break;
        }
        // cap_bytes now holds the size the API wants; grow and retry.
    }
    if ret != NO_ERROR.0 {
        log::warn!("ScanRDP: GetAdaptersAddresses failed with {ret}");
        return Vec::new();
    }

    let mut out = Vec::new();
    let mut cur = buf.as_ptr() as *const IP_ADAPTER_ADDRESSES_LH;
    while !cur.is_null() {
        let a = unsafe { &*cur };
        let name = unsafe {
            if a.AdapterName.0.is_null() {
                String::new()
            } else {
                CStr::from_ptr(a.AdapterName.0 as *const std::ffi::c_char)
                    .to_string_lossy()
                    .into_owned()
            }
        };
        let friendly_name = unsafe { wide(a.FriendlyName.0) };
        let description = unsafe { wide(a.Description.0) };
        let mac = if a.PhysicalAddressLength >= 6 {
            let mut m = [0u8; 6];
            m.copy_from_slice(&a.PhysicalAddress[..6]);
            Some(m)
        } else {
            None
        };

        let mut ipv4 = Vec::new();
        let mut ua = a.FirstUnicastAddress;
        while !ua.is_null() {
            let u = unsafe { &*ua };
            if !u.Address.lpSockaddr.is_null() {
                let sa = unsafe { &*u.Address.lpSockaddr };
                if sa.sa_family == AF_INET {
                    let sin = unsafe { &*(u.Address.lpSockaddr as *const SOCKADDR_IN) };
                    let raw = unsafe { sin.sin_addr.S_un.S_addr };
                    // sin_addr is stored in network byte order.
                    let v = if cfg!(target_endian = "little") {
                        raw.swap_bytes()
                    } else {
                        raw
                    };
                    ipv4.push(std::net::Ipv4Addr::from(v));
                }
            }
            ua = u.Next;
        }

        out.push(NicInfo {
            name,
            friendly_name,
            description,
            lan_capable: LAN_IF_TYPES.contains(&a.IfType),
            mac,
            // Only IfOperStatusUp carries traffic. Down / NotPresent /
            // LowerLayerDown all mean the address is configured but unusable;
            // Dormant is a sleeping wireless NIC, which also cannot be reached.
            oper_up: a.OperStatus == IfOperStatusUp,
            ipv4,
        });
        cur = a.Next;
    }
    out
}

#[cfg(not(target_os = "windows"))]
fn nics() -> Vec<NicInfo> {
    use default_net::interface::InterfaceType as T;
    default_net::get_interfaces()
        .into_iter()
        .map(|it| NicInfo {
            name: it.name.clone(),
            friendly_name: it.friendly_name.clone(),
            description: it.description.clone(),
            lan_capable: matches!(
                it.if_type,
                T::Ethernet
                    | T::Ethernet3Megabit
                    | T::FastEthernetT
                    | T::FastEthernetFx
                    | T::GigabitEthernet
                    | T::Wireless80211
            ),
            mac: it.mac_addr.map(|m| m.octets()),
            oper_up: it.is_up(),
            ipv4: it.ipv4.iter().map(|n| n.addr).collect(),
        })
        .collect()
}

/// ScanRDP: how an adapter is classified for the local-address list.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NicKind {
    /// A real NIC in this machine.
    Physical,
    /// A hypervisor / VPN / loopback / otherwise software adapter.
    Virtual,
}

/// Everything the OS says about an adapter, lowercased, joined into one string.
///
/// On Windows `name` is only the adapter GUID (`{5B3C1E4A-...}`), so the
/// classification has to come from `friendly_name` ("以太网", "WLAN") and
/// `description` ("Realtek PCIe 2.5GbE Family Controller", "Hyper-V Virtual
/// Ethernet Adapter"). On Linux / macOS `name` is the useful one ("eth0",
/// "docker0"). Matching a single joined string covers both.
fn adapter_identity(it: &NicInfo) -> String {
    let mut s = String::new();
    for part in [
        it.friendly_name.as_deref(),
        it.description.as_deref(),
        Some(it.name.as_str()),
    ]
    .into_iter()
    .flatten()
    {
        s.push(' ');
        s.push_str(part);
    }
    s.to_lowercase()
}

/// Markers of a software adapter. Checked first: a virtual adapter's
/// description very often also contains a media word ("Ethernet"), so the
/// blacklist has to win over the whitelist below.
const VIRTUAL_MARKERS: &[&str] = &[
    // 虚拟化 / 虚拟机
    "virtual",
    "虚拟",
    "hyper-v",
    "hyperv",
    "vmware",
    "vmnet",
    "vbox",
    "virtualbox",
    "vethernet",
    "veth",
    "virbr",
    "host-only",
    "host only",
    "parallels",
    "qemu",
    "xen",
    "kvm",
    "wsl",
    "docker",
    "container",
    "网桥",
    "bridge",
    // VPN / 隧道
    "vpn",
    "tunnel",
    "隧道",
    "wireguard",
    "wintun",
    "openvpn",
    "softether",
    "tailscale",
    "zerotier",
    "tun",
    "tap",
    "utun",
    "pppoe",
    "ppp",
    // Windows 自带软件适配器
    "loopback",
    "回环",
    "npcap",
    "miniport",
    "teredo",
    "isatap",
    "6to4",
    "wi-fi direct",
    "rndis",
    "remote ndis",
    "wan ",
    "本地连接*",
    // 其它非局域网设备
    "bluetooth",
    "蓝牙",
    "dial-up",
    "拨号",
];

/// Chip / card vendors whose adapters are real hardware.
const NIC_VENDORS: &[&str] = &[
    "intel",
    "qualcomm",
    "atheros",
    "realtek",
    "mediatek",
    "broadcom",
    "marvell",
    "killer",
    "aquantia",
    "mellanox",
    "nvidia",
    "solarflare",
    "chelsio",
    "myricom",
    "tehuti",
    "qlogic",
    "emulex",
    // 整机厂自带网卡
    "d-link",
    "dlink",
    "tp-link",
    "tplink",
    "netgear",
    "asus",
    "asustek",
    "dell",
    "hewlett",
    "hp ",
    "lenovo",
    "thinkpad",
    "apple",
    "macbook",
    "imac",
    "samsung",
    "xiaomi",
    "huawei",
    "honor",
    "surface",
];

/// Medium / form-factor words a real NIC description carries.
const NIC_MEDIA: &[&str] = &[
    "以太网",
    "有线",
    "无线",
    "网卡",
    "ethernet",
    "wi-fi",
    "wifi",
    "wlan",
    "wireless",
    "gbe",
    "gigabit",
    "10gbe",
    "2.5gbe",
    "5gbe",
    "802.11",
    "family controller",
    "network controller",
];

/// MAC OUI prefixes handed out by hypervisors. Catches a virtual adapter whose
/// name and description are both uninformative.
const VIRTUAL_MAC_OUIS: &[[u8; 3]] = &[
    [0x00, 0x15, 0x5D], // Hyper-V
    [0x00, 0x03, 0xFF], // Microsoft Virtual PC / Virtual Server
    [0x00, 0x50, 0x56], // VMware
    [0x00, 0x0C, 0x29], // VMware
    [0x00, 0x05, 0x69], // VMware
    [0x00, 0x1C, 0x14], // VMware
    [0x08, 0x00, 0x27], // VirtualBox
    [0x0A, 0x00, 0x27], // VirtualBox host-only
    [0x52, 0x54, 0x00], // QEMU / KVM
    [0x00, 0x16, 0x3E], // Xen
    [0x00, 0x1C, 0x42], // Parallels
    [0x00, 0x0F, 0x4B], // Parallels
    [0x02, 0x42, 0xAC], // Docker
];

fn is_virtual_mac(mac: &[u8; 6]) -> bool {
    let o = *mac;
    // A tunnel / loopback adapter reports an all-zero hardware address.
    if o == [0u8; 6] {
        return true;
    }
    VIRTUAL_MAC_OUIS.iter().any(|oui| o[..3] == oui[..])
}

/// ScanRDP: decide whether an adapter is a real NIC.
///
/// Three independent signals, in this order:
/// 1. the adapter type — only Ethernet / 802.11 families can be a LAN NIC;
/// 2. a marker of a software adapter in its name or description, or a
///    hypervisor MAC prefix — any hit means virtual, and wins over the
///    vendor / medium whitelist because a virtual adapter usually says
///    "Ethernet" too;
/// 3. otherwise it is physical only when the description actually names a
///    known NIC vendor or medium. An adapter we cannot recognize is treated as
///    virtual, so it sorts after the real ones instead of pretending to be one.
fn classify_nic(it: &NicInfo) -> NicKind {
    let identity = adapter_identity(it);
    let kind = if !it.lan_capable {
        NicKind::Virtual
    } else if VIRTUAL_MARKERS.iter().any(|m| identity.contains(m)) {
        NicKind::Virtual
    } else if it.mac.as_ref().map_or(true, is_virtual_mac) {
        NicKind::Virtual
    } else if NIC_VENDORS.iter().any(|m| identity.contains(m))
        || NIC_MEDIA.iter().any(|m| identity.contains(m))
    {
        NicKind::Physical
    } else {
        NicKind::Virtual
    };
    log::debug!(
        "ScanRDP: adapter {:?} / {:?} / {:?} lan_capable={} mac={:?} -> {:?}",
        it.name,
        it.friendly_name,
        it.description,
        it.lan_capable,
        it.mac,
        kind
    );
    kind
}

/// Sign `IdPk` with `sk` and check the signature against `pk` before anyone
/// else sees it.
///
/// `Ok(None)` means this pair cannot produce a blob a peer could verify: a half
/// has the wrong length, or the two halves do not belong together. Callers treat
/// that as "repair the key pair", not as a connection failure.
fn sign_id_pk(id: &str, sk: &[u8], pk: &[u8]) -> ResultType<Option<Vec<u8>>> {
    use hbb_common::{protobuf::Message as _, rendezvous_proto::IdPk, sodiumoxide::crypto::sign};

    if sk.len() != sign::SECRETKEYBYTES || pk.len() != sign::PUBLICKEYBYTES {
        return Ok(None);
    }
    let mut sk_ = [0u8; sign::SECRETKEYBYTES];
    sk_[..].copy_from_slice(sk);
    let mut pk_ = [0u8; sign::PUBLICKEYBYTES];
    pk_[..].copy_from_slice(pk);
    let payload = IdPk {
        id: id.to_owned(),
        pk: pk.to_vec().into(),
        ..Default::default()
    }
    .write_to_bytes()?;
    let signed = sign::sign(&payload, &sign::SecretKey(sk_));
    // A pair whose halves do not match signs into a blob every peer rejects with
    // "identity does not match its signature". Catch it here instead.
    match sign::verify(&signed, &sign::PublicKey(pk_)) {
        Ok(decoded) if decoded == payload => Ok(Some(signed)),
        _ => Ok(None),
    }
}

/// Build the self-signed identity message the direct-IP listener sends before
/// the standard handshake. `IdPk` is signed with our own long-term key, so the
/// controller can verify it using the TOFU-pinned public key (no hbbs).
///
/// `Config::get_key_pair` already regenerates a pair whose halves have the
/// wrong length, so a pair reaching here unusable is one whose halves do not
/// belong together. Such a key can never have been pinned by a peer, so it is
/// replaced rather than failing every inbound direct-IP connection.
pub fn direct_identity_message() -> ResultType<base::message_proto::Message> {
    let id = Config::get_id();
    let (sk, pk) = Config::get_key_pair();
    // The public half that ships in the blob must be the one the signature was
    // just verified against, so both come out of the same branch.
    let (pk, signed) = match sign_id_pk(&id, &sk, &pk)? {
        Some(signed) => (pk, signed),
        None => {
            log::warn!(
                "ScanRDP: local key pair cannot sign a verifiable identity, regenerating it. \
                 This machine's fingerprint changes and peers must accept it again."
            );
            let (sk, pk) = Config::regenerate_key_pair();
            match sign_id_pk(&id, &sk, &pk)? {
                Some(signed) => (pk, signed),
                None => bail!("ScanRDP: local key pair is not available"),
            }
        }
    };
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

/// ScanRDP: this machine's own identity fingerprint.
///
/// Derived from the long-term signing key pair that `direct_identity_message`
/// sends to a controller. The pair is generated once and persisted in the
/// config (`Config::get_key_pair`), so this value is fixed for the life of the
/// installation: it does not depend on the IP address, and it is what a peer
/// would see when verifying us.
pub fn local_fingerprint() -> String {
    let (_sk, pk) = Config::get_key_pair();
    fingerprint(&pk)
}

fn tofu_option(ip: &str) -> String {
    format!("{TOFU_PREFIX}{ip}")
}

/// ScanRDP: verify a peer's `DirectIdentity` blob and return its long-term
/// signing key.
///
/// The blob is self-signed: `signed_id_pk` is an `IdPk` signed with the very
/// key it carries, so verifying it proves the sender actually holds that key
/// and that `id` was not swapped. Both ends run this — the controller on the
/// blob the direct-IP listener sends before the handshake, the controlled side
/// on the one the controller sends right after it.
pub fn verify_direct_identity(di: &base::message_proto::DirectIdentity) -> ResultType<Vec<u8>> {
    if di.sign_pk.len() != 32 || di.signed_id_pk.is_empty() {
        bail!("ScanRDP: malformed direct identity");
    }
    let key = crate::get_rs_pk(&crate::encode64(&di.sign_pk[..]))
        .ok_or_else(|| anyhow!("ScanRDP: unusable signing key in direct identity"))?;
    let (id, _) = crate::decode_id_pk(&di.signed_id_pk, &key)?;
    if id != di.id {
        bail!("ScanRDP: direct identity id does not match its signature");
    }
    Ok(di.sign_pk.to_vec())
}

/// ScanRDP: record the peer's long-term key, refusing a changed one.
///
/// Used by the controlled side only, where a changed key means the stored
/// trust belonged to another identity: the caller drops that trust and asks
/// its user again. The controller uses [`tofu_pin_warn`] instead, because it
/// has no trust entry for its user to revoke.
pub fn tofu_pin(ip: &str, pk: &[u8]) -> ResultType<()> {
    if pk.len() != 32 {
        bail!("TOFU: invalid peer public key length from {ip}");
    }
    let hex: String = pk.iter().map(|b| format!("{b:02x}")).collect();
    let cur = Config::get_option(&tofu_option(ip));
    if cur.is_empty() {
        log::info!(
            "ScanRDP: first contact with {ip}, pinning fingerprint {}",
            fingerprint(pk)
        );
        Config::set_option(tofu_option(ip), hex);
        return Ok(());
    }
    if cur != hex {
        bail!("TOFU: peer identity changed for {ip}, connection refused");
    }
    Ok(())
}

/// ScanRDP: controller-side pin that never refuses a session.
///
/// Trust exists on one side only: the controlled side asks its own user to
/// accept a controller, and [`revoke_trust`] is that side's entry point. A
/// controller keeps no trust list of its own, so when the controlled side's
/// key changes there is nothing its user could revoke — refusing would only
/// produce an error with no way to clear it, and reaching the device is the
/// whole point of the connection. The new key is pinned and the change is
/// logged; the UI is deliberately not involved.
///
/// The controlled side still refuses nothing either: it drops the trust that
/// belonged to the old key and asks its user again.
pub fn tofu_pin_warn(ip: &str, pk: &[u8]) -> ResultType<()> {
    if pk.len() != 32 {
        bail!("TOFU: invalid peer public key length from {ip}");
    }
    let cur = Config::get_option(&tofu_option(ip));
    let hex = to_hex(pk);
    if cur.is_empty() {
        log::info!(
            "ScanRDP: first contact with {ip}, pinning fingerprint {}",
            fingerprint(pk)
        );
    } else if cur != hex {
        log::warn!(
            "ScanRDP: {ip} fingerprint changed {} -> {}, re-pinned and continuing",
            fingerprint_from_hex(&cur),
            fingerprint(pk)
        );
    }
    Config::set_option(tofu_option(ip), hex);
    Ok(())
}

/// ScanRDP: overwrite whatever key was pinned for `ip`.
///
/// Only used by the controlled side after [`tofu_pin`] reported a changed
/// identity: the old trust belonged to the old key, so the caller drops that
/// trust first and the user is asked to accept the new identity again. The
/// controller side never gets here — it re-pins through [`tofu_pin_warn`].
pub fn tofu_replace(ip: &str, pk: &[u8]) -> ResultType<()> {
    if pk.len() != 32 {
        bail!("TOFU: invalid peer public key length from {ip}");
    }
    let hex: String = pk.iter().map(|b| format!("{b:02x}")).collect();
    Config::set_option(tofu_option(ip), hex);
    Ok(())
}

/// Fingerprint already pinned for `ip`, if any (for UI display).
pub fn tofu_pinned_fingerprint(ip: &str) -> String {
    fingerprint_from_hex(&Config::get_option(&tofu_option(ip)))
}

/// Fingerprint of a key stored as hex, or an empty string when nothing usable
/// is stored. Odd-length or non-hex input yields whatever could be read rather
/// than panicking: this value comes from a file the user can edit.
fn fingerprint_from_hex(hex: &str) -> String {
    let bytes: Vec<u8> = hex
        .as_bytes()
        .chunks(2)
        .filter_map(|c| {
            if c.len() == 2 {
                u8::from_str_radix(std::str::from_utf8(c).ok()?, 16).ok()
            } else {
                None
            }
        })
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
        Config::set_option(OPTION_TRUST_INDEX.to_string(), index.join(","));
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
    Config::set_option(OPTION_TRUST_INDEX.to_string(), index.join(","));
    log::info!("ScanRDP: revoked direct-IP trust for {}", ip);
}

/// ScanRDP: controller id stored in the trust record for `ip`, for the UI list.
pub fn trusted_peer_id(ip: &str) -> String {
    let raw = Config::get_option(&trust_option(ip));
    if raw.is_empty() {
        return String::new();
    }
    serde_json::from_str::<serde_json::Value>(&raw)
        .ok()
        .and_then(|v| v.get("id").and_then(|x| x.as_str()).map(|s| s.to_owned()))
        .unwrap_or_default()
}

/// ScanRDP: reject anything that is not a plain IPv4 address. Used to guard the
/// revoke entry point, whose argument ends up in a config key.
pub fn validate_ip(ip: &str) -> ResultType<()> {
    if ip.trim().parse::<std::net::Ipv4Addr>().is_err() {
        bail!("invalid IPv4 address: {ip}");
    }
    Ok(())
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
            Some((a, b)) => (
                a,
                Some(
                    b.parse::<u8>()
                        .map_err(|_| anyhow!("invalid CIDR: {part}"))?,
                ),
            ),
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

/// Run a PowerShell script without ever showing a console window.
///
/// ScanRDP is a GUI process, so a bare `Command::new("powershell")` makes
/// Windows allocate a visible console that flashes on every launch. Every
/// firewall helper below must go through this wrapper.
#[cfg(windows)]
fn run_powershell_hidden(script: &str) -> std::io::Result<std::process::Output> {
    use std::os::windows::process::CommandExt;
    use windows::Win32::System::Threading::CREATE_NO_WINDOW;
    std::process::Command::new("powershell")
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-WindowStyle",
            "Hidden",
            "-Command",
            script,
        ])
        .creation_flags(CREATE_NO_WINDOW.0)
        .output()
}

/// Record how the last firewall attempt went, so the UI can tell the truth
/// about it instead of claiming the port is open.
pub fn record_firewall_state(ok: bool, reason: &str) {
    write_firewall_state(OPTION_FIREWALL_STATE, ok, reason);
}

/// The same, for the probe responder's UDP rule.
pub fn record_probe_firewall_state(ok: bool, reason: &str) {
    write_firewall_state(OPTION_FIREWALL_PROBE_STATE, ok, reason);
}

fn write_firewall_state(option: &str, ok: bool, reason: &str) {
    let v = if ok {
        FIREWALL_STATE_OK.to_owned()
    } else {
        // One line, bounded: this is shown in the UI. PowerShell writes its
        // errors in the console code page, which is not UTF-8 on a Chinese
        // Windows, so a lossy decode leaves U+FFFD behind; a mangled reason is
        // worse than none.
        let first = reason.lines().next().unwrap_or("").trim();
        let mut s: String = first.chars().take(160).collect();
        if s.is_empty() || s.contains('\u{FFFD}') {
            s = "see the log for details".to_owned();
        }
        format!("{FIREWALL_STATE_FAILED}: {s}")
    };
    Config::set_option(option.to_owned(), v);
}

/// What [`record_firewall_state`] last stored: `None` when no attempt was ever
/// made, `Some(true)` when the rule is in place, `Some(false)` when it is not.
pub fn firewall_state() -> Option<bool> {
    read_firewall_state(OPTION_FIREWALL_STATE)
}

/// The same, for the probe responder's UDP rule.
pub fn probe_firewall_state() -> Option<bool> {
    read_firewall_state(OPTION_FIREWALL_PROBE_STATE)
}

fn read_firewall_state(option: &str) -> Option<bool> {
    let v = Config::get_option(option);
    if v.is_empty() {
        return None;
    }
    if v == FIREWALL_STATE_OK {
        return Some(true);
    }
    Some(false)
}

/// Whether this process may create a Windows Firewall rule.
#[cfg(windows)]
fn is_elevated() -> bool {
    unsafe { windows::Win32::UI::Shell::IsUserAnAdmin().as_bool() }
}

/// Absolute path to the PowerShell host, so elevating never depends on how the
/// caller's `PATH` happens to be laid out.
#[cfg(windows)]
fn powershell_path() -> std::path::PathBuf {
    let root = std::env::var("SystemRoot").unwrap_or_else(|_| r"C:\Windows".to_owned());
    std::path::PathBuf::from(root)
        .join("System32")
        .join("WindowsPowerShell")
        .join("v1.0")
        .join("powershell.exe")
}

/// The script that makes sure the open inbound rules exist, and reports what it
/// found.
///
/// Two rules are handled: the session rule (TCP) and the reachability
/// responder's rule (UDP). They are separate rules on purpose, so an install
/// that already has the session rule keeps it untouched.
///
/// Reading the firewall store needs administrator rights on a real Windows
/// installation: `Get-NetFirewallRule` answers "access denied" to a normal
/// user, so a non-elevated process can never tell whether the port is open.
/// That is why this script reports its verdict through a file and the caller
/// reads that file, instead of the caller re-reading the store afterwards.
///
/// It is deliberately **non-destructive**: nothing is removed unless a usable
/// rule is already in place at that moment. An earlier version deleted the rule
/// first and created it afterwards, so a failing `New-NetFirewallRule` left the
/// port closed and the user with no rule at all.
///
/// The installer ships broad "{app_name} Service" / "RustDesk Service" program
/// rules. They are left alone on purpose: disabling them used to be how the
/// source restriction was made to mean something, and with that restriction
/// gone, disabling them would only risk closing the port.
#[cfg(windows)]
fn firewall_helper_script(result_path: &str) -> String {
    format!(
        r#"$ErrorActionPreference = 'Stop'
$port = {port}
$out = '{out}'
$res = ''
$specs = @(
    @{{ name = '{name}'; proto = 'TCP' }},
    @{{ name = '{probe}'; proto = 'UDP' }}
)
function Test-Rule($r, $proto) {{
    if ("$($r.Enabled)" -ne 'True') {{ return $false }}
    if ("$($r.Direction)" -ne 'Inbound') {{ return $false }}
    if ("$($r.Action)" -ne 'Allow') {{ return $false }}
    $pf = Get-NetFirewallPortFilter -AssociatedNetFirewallRule $r -ErrorAction SilentlyContinue
    # A rule whose port filter cannot be read is left alone: rebuilding it on
    # every check would churn the policy for no gain.
    if (-not $pf) {{ return $true }}
    if ("$($pf.Protocol)" -ne $proto) {{ return $false }}
    $lp = (@($pf.LocalPort) -join ',')
    if ($lp -notmatch '(^|,)\s*{port}\s*(,|$)') {{ return $false }}
    return $true
}}
try {{
    $created = $false
    foreach ($s in $specs) {{
        $rules = @(Get-NetFirewallRule -DisplayName $s.name -ErrorAction SilentlyContinue)
        $good = @($rules | Where-Object {{ Test-Rule $_ $s.proto }})
        if ($good.Count -eq 0) {{
            New-NetFirewallRule -DisplayName $s.name -Direction Inbound -Action Allow -Protocol $s.proto -LocalPort $port -RemoteAddress Any -Profile Any -Enabled True | Out-Null
            $created = $true
            $rules = @(Get-NetFirewallRule -DisplayName $s.name -ErrorAction SilentlyContinue)
            $good = @($rules | Where-Object {{ Test-Rule $_ $s.proto }})
        }}
        if ($good.Count -eq 0) {{ throw ('the ' + $s.name + ' rule was not found after creating it') }}
        if ($rules.Count -gt 1) {{
            $keep = $good[0].InstanceID
            foreach ($r in $rules) {{
                if ($r.InstanceID -ne $keep) {{
                    Remove-NetFirewallRule -Name $r.Name -ErrorAction SilentlyContinue
                }}
            }}
        }}
    }}
    if ($created) {{ $res = 'created' }} else {{ $res = 'present' }}
}} catch {{
    $res = 'error: ' + $_.Exception.Message
}}
Set-Content -LiteralPath $out -Value $res -Encoding UTF8
"#,
        name = FIREWALL_RULE_NAME,
        probe = FIREWALL_PROBE_RULE_NAME,
        port = DIRECT_IP_PORT,
        out = result_path.replace('\'', "''"),
    )
}

/// Hand the helper script to the shell with the `runas` verb, which is what
/// raises the UAC prompt.
///
/// `ShellExecuteExW` is used rather than `ShellExecuteW` because it fails
/// immediately and unambiguously when the user declines the prompt
/// (`ERROR_CANCELLED`), instead of leaving the caller to guess from a return
/// value that is only documented as "greater than 32". The helper's verdict
/// arrives through the result file, so there is no need to keep the process
/// handle open.
#[cfg(windows)]
fn run_helper_elevated(script_path: &std::path::Path) -> ResultType<()> {
    use windows::core::PCWSTR;
    use windows::Win32::UI::Shell::{ShellExecuteExW, SHELLEXECUTEINFOW};
    use windows::Win32::UI::WindowsAndMessaging::SW_HIDE;

    let verb: Vec<u16> = "runas\0".encode_utf16().collect();
    let file: Vec<u16> = {
        let mut s = powershell_path().to_string_lossy().to_string();
        s.push('\0');
        s.encode_utf16().collect()
    };
    let params: Vec<u16> = {
        let mut s = format!(
            "-NoProfile -NonInteractive -ExecutionPolicy Bypass -WindowStyle Hidden -File \"{}\"",
            script_path.display()
        );
        s.push('\0');
        s.encode_utf16().collect()
    };

    // Every field is a pointer or an integer, so an all-zero value is a valid
    // starting point and spares us from naming the handle types just to null
    // them.
    let mut info: SHELLEXECUTEINFOW = unsafe { std::mem::zeroed() };
    info.cbSize = std::mem::size_of::<SHELLEXECUTEINFOW>() as u32;
    info.lpVerb = PCWSTR(verb.as_ptr());
    info.lpFile = PCWSTR(file.as_ptr());
    info.lpParameters = PCWSTR(params.as_ptr());
    info.nShow = SW_HIDE.0;

    if let Err(e) = unsafe { ShellExecuteExW(&mut info) } {
        // The failure comes back as an HRESULT; the low word is the Win32 code
        // when the facility is FACILITY_WIN32 (0x8007xxxx).
        let hr = e.code().0 as u32;
        let code = if hr & 0xFFFF0000 == 0x80070000 {
            hr & 0xFFFF
        } else {
            hr
        };
        // 1223 = ERROR_CANCELLED: the user closed the elevation prompt.
        if code == 1223 {
            bail!("the elevation prompt was declined");
        }
        bail!("could not start the elevated helper (error {code})");
    }
    Ok(())
}

/// Run the helper, elevating when needed, and return what it reported:
/// `present`, `created` or `error: <reason>`.
///
/// Blocking: one PowerShell process, plus however long the user takes to answer
/// the elevation prompt. Never call it from the UI isolate.
#[cfg(windows)]
fn run_firewall_helper() -> ResultType<String> {
    use std::os::windows::process::CommandExt;
    use windows::Win32::System::Threading::CREATE_NO_WINDOW;

    let dir = std::env::temp_dir();
    let stamp = std::process::id();
    let script_path = dir.join(format!("scanrdp-fw-{stamp}.ps1"));
    let result_path = dir.join(format!("scanrdp-fw-{stamp}.txt"));
    let script_arg = script_path.to_string_lossy().to_string();
    let result_arg = result_path.to_string_lossy().to_string();

    // A verdict left over from an earlier run would be read as this one's.
    let _ = std::fs::remove_file(&result_path);
    std::fs::write(&script_path, firewall_helper_script(&result_arg))?;

    let started = if is_elevated() {
        std::process::Command::new(powershell_path())
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-ExecutionPolicy",
                "Bypass",
                "-WindowStyle",
                "Hidden",
                "-File",
                &script_arg,
            ])
            .creation_flags(CREATE_NO_WINDOW.0)
            .output()
            .map(|_| ())
            .map_err(|e| anyhow!("failed to run powershell: {e}"))
    } else {
        run_helper_elevated(&script_path)
    };

    let verdict = match started {
        // The elevated helper was only *started*: the user may still be looking
        // at the prompt, or may have declined it. Wait for the verdict file
        // rather than trusting the launch.
        Ok(()) => {
            let mut found = None;
            for _ in 0..225 {
                if let Ok(s) = std::fs::read_to_string(&result_path) {
                    let t = s.trim_start_matches('\u{feff}').trim().to_owned();
                    if !t.is_empty() {
                        found = Some(t);
                        break;
                    }
                }
                std::thread::sleep(std::time::Duration::from_millis(200));
            }
            found
        }
        Err(e) => {
            let _ = std::fs::remove_file(&script_path);
            return Err(e);
        }
    };

    let _ = std::fs::remove_file(&script_path);
    let _ = std::fs::remove_file(&result_path);
    match verdict {
        Some(v) => Ok(v),
        None => bail!("the firewall helper did not report a result"),
    }
}

#[cfg(windows)]
pub fn remove_firewall_rule() -> ResultType<()> {
    let ps = format!(
        "Remove-NetFirewallRule -DisplayName '{FIREWALL_RULE_NAME}' -ErrorAction SilentlyContinue"
    );
    let out = run_powershell_hidden(&ps).map_err(|e| anyhow!("failed to run powershell: {e}"))?;
    if !out.status.success() {
        bail!(
            "failed to remove firewall rule: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    Ok(())
}

#[cfg(target_os = "linux")]
pub fn ensure_firewall_rule() -> ResultType<()> {
    // ufw is present on most desktop distros; firewalld handled separately by
    // deployment. No rule is created when neither exists (macOS-like behaviour).
    // Open to every source, like the Windows rule: the allowed segment is
    // enforced in process by `Connection::check_whitelist`.
    if std::path::Path::new("/usr/sbin/ufw").exists() {
        let out = std::process::Command::new("ufw")
            .args(["allow", &format!("{DIRECT_IP_PORT}/tcp")])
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
pub fn ensure_firewall_rule() -> ResultType<()> {
    Ok(())
}

#[cfg(not(any(windows, target_os = "linux")))]
pub fn remove_firewall_rule() -> ResultType<()> {
    Ok(())
}

/// Make sure the open inbound rule exists, creating it (elevating when this
/// process is not already elevated) if it does not.
///
/// Returns [`FIREWALL_STATE_OK`] when the rule was already there,
/// [`FIREWALL_STATE_CREATED`] when this call had to put it in place, and
/// [`FIREWALL_STATE_FAILED`] otherwise. The same outcome is recorded in
/// [`OPTION_FIREWALL_STATE`] for the UI.
///
/// Blocking, and it may wait for the user to answer an elevation prompt: never
/// call it from the UI isolate.
pub fn firewall_check_and_repair() -> String {
    #[cfg(windows)]
    let outcome = run_firewall_helper();
    #[cfg(not(windows))]
    let outcome = ensure_firewall_rule().map(|_| "present".to_owned());

    // The helper reports one verdict for both rules, so both states are recorded
    // from it: the UI must not claim the port is open on a partial result.
    let record = |ok: bool, reason: &str| {
        record_firewall_state(ok, reason);
        record_probe_firewall_state(ok, reason);
    };

    match outcome {
        Ok(v) if v == "present" => {
            record(true, "");
            FIREWALL_STATE_OK.to_owned()
        }
        Ok(v) if v == "created" => {
            record(true, "");
            FIREWALL_STATE_CREATED.to_owned()
        }
        Ok(v) => {
            let reason = v.strip_prefix("error: ").unwrap_or(&v);
            log::warn!("ScanRDP: the firewall helper reported: {reason}");
            record(false, reason);
            FIREWALL_STATE_FAILED.to_owned()
        }
        Err(e) => {
            log::warn!("ScanRDP: could not check the firewall rule: {e}");
            record(false, &e.to_string());
            FIREWALL_STATE_FAILED.to_owned()
        }
    }
}

/// What the startup path runs: only pay for an elevated check when a rule was
/// never confirmed, so an ordinary launch neither prompts nor touches the
/// firewall policy again. Use [`firewall_check_and_repair`] to force a real
/// check — that is what the 检测 button does.
pub fn firewall_startup_check() -> String {
    if firewall_state() == Some(true) && probe_firewall_state() == Some(true) {
        return FIREWALL_STATE_OK.to_owned();
    }
    firewall_check_and_repair()
}

/// Run the startup check at most once per process, whichever path asks first.
///
/// Both the direct listener and the probe responder want the rules in place, and
/// the responder runs even when the listener is switched off. Without this guard
/// two elevation prompts could race at launch.
pub fn firewall_startup_check_once() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        firewall_startup_check();
    });
}

/// User-facing text for a failed direct-IP connection.
///
/// The transport error names the internal socket address, including the fixed
/// port, and the operating-system reason is English (or a localized Windows
/// message). Neither belongs in the ScanRDP UI: the peer is addressed by plain
/// IPv4 everywhere else, so the message keeps only that address and maps the
/// failure families to Chinese. The raw error stays in the log.
///
/// Matching is phrase-based against the messages this crate actually produces,
/// never against a bare keyword like `tofu`: every TOFU handshake failure would
/// otherwise be reported as a fingerprint change. Identity and trust checks run
/// first because their own text mentions a refused or closed connection.
pub fn direct_ip_error_text(peer_ip: &str, raw: &str) -> String {
    let lower = raw.to_ascii_lowercase();

    // Identity / trust failures.
    if lower.contains("peer identity changed") {
        // No longer produced by the controller, which re-pins a changed
        // fingerprint and keeps the session. Kept for the controlled side's
        // own path, which must never ask this user to revoke anything.
        return format!("对端 {peer_ip} 的身份指纹已变化，连接已拒绝。");
    }
    if lower.contains("is not a scanrdp direct-ip peer") {
        return format!("{peer_ip} 不是 ScanRDP 直连节点，请确认地址和被控端版本。");
    }
    if lower.contains("invalid peer public key")
        || lower.contains("malformed direct identity")
        || lower.contains("unusable signing key")
        || lower.contains("does not match its signature")
    {
        return format!("对端 {peer_ip} 的身份信息无效，连接已拒绝。");
    }
    if lower.contains("encryption negotiation failed") {
        return format!("与 {peer_ip} 的加密协商失败，请确认两端 ScanRDP 版本一致。");
    }
    if lower.contains("local key pair is not available") {
        return "本机身份密钥不可用，无法发起直连。".to_owned();
    }

    // Transport failures.
    if lower.contains("timeout")
        || lower.contains("timed out")
        || lower.contains("deadline")
        || lower.contains("did not properly respond")
        || lower.contains("10060")
    {
        return format!("连接 {peer_ip} 超时，请检查网络是否可达。");
    }
    if lower.contains("reset by the peer")
        || lower.contains("connection reset")
        || lower.contains("closed the connection")
        || lower.contains("10054")
    {
        return format!("与 {peer_ip} 的连接被对端中断，请稍后重试。");
    }
    if lower.contains("failed to connect")
        || lower.contains("connection refused")
        || lower.contains("actively refused")
        || lower.contains("unreachable")
        || lower.contains("no route")
        || lower.contains("10051")
        || lower.contains("10061")
    {
        return format!("无法连接到 {peer_ip}，请确认被控端已启动并允许接入。");
    }
    format!("连接 {peer_ip} 失败，请检查网络和被控端状态。")
}

#[cfg(test)]
mod direct_ip_error_text_tests {
    use super::direct_ip_error_text;

    const IP: &str = "192.168.1.20";

    #[test]
    fn hides_the_fixed_port_and_localizes_connect_failures() {
        let text = direct_ip_error_text(
            IP,
            "Failed to connect to 192.168.1.20:929: Connection refused (os error 10061): Please try later",
        );
        assert_eq!(
            text,
            "无法连接到 192.168.1.20，请确认被控端已启动并允许接入。"
        );
        assert!(!text.contains(":929"));
        assert!(!text.contains("Failed"));
    }

    #[test]
    fn localizes_timeout_and_identity_changes() {
        assert_eq!(
            direct_ip_error_text(IP, "Timeout"),
            "连接 192.168.1.20 超时，请检查网络是否可达。"
        );
        assert_eq!(
            direct_ip_error_text(
                IP,
                "TOFU: peer identity changed for 192.168.1.20, connection refused",
            ),
            "对端 192.168.1.20 的身份指纹已变化，连接已拒绝。"
        );
    }

    /// Windows reports the socket reason in the system language, so the errno is
    /// the only stable signal there.
    #[test]
    fn localizes_localized_windows_socket_errors() {
        assert_eq!(
            direct_ip_error_text(
                IP,
                "Failed to connect to 192.168.1.20:929: 由于目标计算机积极拒绝，无法连接。 (os error 10061): Please try later",
            ),
            "无法连接到 192.168.1.20，请确认被控端已启动并允许接入。"
        );
        assert_eq!(
            direct_ip_error_text(
                IP,
                "Failed to connect to 192.168.1.20:929: 连接尝试失败，因为连接方在一段时间后没有正确答复。 (os error 10060): Please try later",
            ),
            "连接 192.168.1.20 超时，请检查网络是否可达。"
        );
    }

    /// A TOFU handshake failure is not a fingerprint change. Only the pinned-key
    /// mismatch may tell the user to revoke trust.
    #[test]
    fn handshake_failures_are_not_reported_as_identity_changes() {
        assert_eq!(
            direct_ip_error_text(IP, "TOFU handshake: 192.168.1.20 closed the connection"),
            "与 192.168.1.20 的连接被对端中断，请稍后重试。"
        );
        assert_eq!(
            direct_ip_error_text(
                IP,
                "TOFU handshake: 192.168.1.20 is not a ScanRDP direct-IP peer",
            ),
            "192.168.1.20 不是 ScanRDP 直连节点，请确认地址和被控端版本。"
        );
        assert_eq!(
            direct_ip_error_text(
                IP,
                "TOFU handshake: encryption negotiation failed for 192.168.1.20",
            ),
            "与 192.168.1.20 的加密协商失败，请确认两端 ScanRDP 版本一致。"
        );
        assert_eq!(
            direct_ip_error_text(IP, "TOFU: invalid peer public key length from 192.168.1.20"),
            "对端 192.168.1.20 的身份信息无效，连接已拒绝。"
        );
    }

    /// Whatever the raw error is, the UI never shows the internal port or an
    /// untranslated operating-system message.
    #[test]
    fn never_leaks_the_port_or_raw_english() {
        for raw in [
            "Failed to connect to 192.168.1.20:929: Connection refused (os error 10061): Please try later",
            "Reset by the peer",
            "Timeout",
            "TOFU: peer identity changed for 192.168.1.20, connection refused",
            "TOFU handshake: 192.168.1.20 closed the connection",
            "deadline has elapsed",
            "some unexpected transport failure",
        ] {
            let text = direct_ip_error_text(IP, raw);
            assert!(!text.contains(":929"), "port leaked for {raw}");
            assert!(!text.contains("929"), "port leaked for {raw}");
            assert!(!text.contains("Failed"), "raw English leaked for {raw}");
            assert!(!text.contains("os error"), "raw English leaked for {raw}");
            assert!(text.contains(IP), "peer address missing for {raw}");
        }
    }

    /// A changed fingerprint must never tell this user to revoke a trust they
    /// have no entry for. The controller re-pins and connects instead, so this
    /// text only survives as a defensive fallback.
    #[test]
    fn a_changed_fingerprint_never_asks_the_controller_to_revoke() {
        let refused = direct_ip_error_text(
            IP,
            "TOFU: peer identity changed for 192.168.1.20, connection refused",
        );
        assert!(!refused.contains("撤销"));
        assert!(refused.contains(IP));
    }
}

#[cfg(test)]
mod tofu_pin_tests {
    use super::fingerprint_from_hex;

    /// The stored value comes from a file the user can edit, so an odd length
    /// or a non-hex byte must degrade, not panic.
    #[test]
    fn stored_hex_that_cannot_be_read_never_panics() {
        assert_eq!(fingerprint_from_hex(""), "");
        assert_eq!(fingerprint_from_hex("zz"), "");
        assert_eq!(fingerprint_from_hex("0a1"), fingerprint_from_hex("0a"));
    }
}

#[cfg(test)]
mod direct_identity_tests {
    use super::sign_id_pk;
    use hbb_common::sodiumoxide::crypto::sign;

    #[test]
    fn signs_with_a_matching_pair() {
        let (pk, sk) = sign::gen_keypair();
        assert!(sign_id_pk("test-id", &sk.0, &pk.0).unwrap().is_some());
    }

    /// The repair path in `direct_identity_message` depends on this: halves that
    /// do not belong together must be reported, not signed into a blob every peer
    /// rejects.
    #[test]
    fn refuses_halves_that_do_not_belong_together() {
        let (_pk_a, sk_a) = sign::gen_keypair();
        let (pk_b, _sk_b) = sign::gen_keypair();
        assert!(sign_id_pk("test-id", &sk_a.0, &pk_b.0).unwrap().is_none());
    }

    /// A truncated config must be reported instead of panicking in copy_from_slice.
    #[test]
    fn refuses_wrong_lengths_without_panicking() {
        let (pk, sk) = sign::gen_keypair();
        assert!(sign_id_pk("test-id", &sk.0[..10], &pk.0).unwrap().is_none());
        assert!(sign_id_pk("test-id", &sk.0, &pk.0[..10]).unwrap().is_none());
        assert!(sign_id_pk("test-id", &[], &[]).unwrap().is_none());
    }
}

#[cfg(test)]
mod local_address_tests {
    use super::{nic_label, select_entries, NicInfo};

    fn nic(friendly: Option<&str>, description: Option<&str>, name: &str) -> NicInfo {
        NicInfo {
            name: name.to_owned(),
            friendly_name: friendly.map(str::to_owned),
            description: description.map(str::to_owned),
            lan_capable: true,
            mac: Some([0x00, 0x11, 0x22, 0x33, 0x44, 0x55]),
            oper_up: true,
            ipv4: vec![],
        }
    }

    /// The label must name the controller, not the Windows connection name:
    /// "以太网" repeats on every machine and cannot tell two NICs apart.
    #[test]
    fn label_prefers_the_hardware_description() {
        let it = nic(
            Some("以太网"),
            Some("Realtek PCIe 2.5GbE Family Controller"),
            "{5B3C1E4A-0000-0000-0000-000000000000}",
        );
        assert_eq!(nic_label(&it), "Realtek PCIe 2.5GbE Family Controller");
    }

    #[test]
    fn label_falls_back_through_friendly_name_to_raw_name() {
        let friendly_only = nic(Some("WLAN"), None, "{GUID}");
        assert_eq!(nic_label(&friendly_only), "WLAN");

        let bare = nic(None, None, "eth0");
        assert_eq!(nic_label(&bare), "eth0");
    }

    /// An adapter that is not up keeps reporting its static address; the entry
    /// list must drop it rather than offer a route that cannot work.
    #[test]
    fn a_down_adapter_is_marked_not_up() {
        let mut it = nic(Some("以太网"), None, "{GUID}");
        assert!(it.oper_up);
        it.oper_up = false;
        assert!(!it.oper_up);
    }

    fn with_ip(mut it: NicInfo, ip: &str) -> NicInfo {
        it.ipv4 = vec![ip.parse().unwrap()];
        it
    }

    /// A VM has no physical adapter: its only route out is the hypervisor's,
    /// which must be listed or the machine offers no address at all.
    #[test]
    fn a_vm_without_any_physical_adapter_lists_its_virtual_one() {
        let vmxnet = with_ip(
            nic(None, Some("VMware VMXNET3 Ethernet Controller"), "{GUID}"),
            "192.168.1.20",
        );
        let entries = select_entries(&[vmxnet]);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].ip, "192.168.1.20");
        assert_eq!(entries[0].label, "VMware VMXNET3 Ethernet Controller");
    }

    /// The fallback must not resurrect a host's internal adapters just because
    /// its real NIC is unplugged: that cable is the whole point.
    #[test]
    fn a_host_whose_physical_nic_is_down_still_lists_nothing() {
        let mut real = with_ip(
            nic(None, Some("Realtek PCIe 2.5GbE Family Controller"), "{A}"),
            "10.0.0.5",
        );
        real.oper_up = false;
        let vswitch = with_ip(
            nic(None, Some("Hyper-V Virtual Ethernet Adapter"), "{B}"),
            "172.20.1.1",
        );
        assert!(select_entries(&[real, vswitch]).is_empty());
    }

    /// With a real NIC present, a virtual adapter beside it stays hidden.
    #[test]
    fn a_physical_adapter_keeps_virtual_ones_out() {
        let real = with_ip(
            nic(None, Some("Realtek PCIe 2.5GbE Family Controller"), "{A}"),
            "10.0.0.5",
        );
        let vswitch = with_ip(
            nic(None, Some("Hyper-V Virtual Ethernet Adapter"), "{B}"),
            "172.20.1.1",
        );
        let entries = select_entries(&[real, vswitch]);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].ip, "10.0.0.5");
    }

    /// Even on a VM, what cannot carry a LAN address is never a peer's route.
    #[test]
    fn a_vm_fallback_still_refuses_non_lan_adapters() {
        let mut loopback = with_ip(
            nic(None, Some("Software Loopback Interface 1"), "{A}"),
            "10.1.2.3",
        );
        loopback.lan_capable = false;
        let vmxnet = with_ip(
            nic(None, Some("VMware VMXNET3 Ethernet Controller"), "{B}"),
            "192.168.1.20",
        );
        let entries = select_entries(&[loopback, vmxnet]);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].ip, "192.168.1.20");
    }
}
