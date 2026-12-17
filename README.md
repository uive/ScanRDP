<p align="center">
  <img src="res/logo-header.svg" alt="ScanRDP" width="420"><br>
  <strong>Focused remote desktop for LAN direct-IP access.</strong>
</p>

<p align="center">
  <a href="#features">Features</a> •
  <a href="#quick-start">Quick start</a> •
  <a href="#security-model">Security model</a> •
  <a href="#portable-vs-installed">Portable vs installed</a> •
  <a href="#build-from-source">Build</a> •
  <a href="#project-layout">Layout</a><br>
  [English] | [中文](docs/README-ZH.md)
</p>

> [!IMPORTANT]
> ScanRDP is intended only for authorized administration of machines you own or
> are explicitly allowed to access. Unauthorized access, control, or privacy
> invasion is not supported.

## What is ScanRDP?

ScanRDP is a Windows-first fork of RustDesk, currently at **0.1.0**. It keeps the
proven Rust remote-desktop engine and Flutter UI, but replaces the default home
screen with a smaller, direct-IP workflow:

- see the IPv4 addresses of this machine, with physical NICs listed first;
- connect to a peer by IPv4 address, without entering an ID or using a relay;
- verify peer identity with a short, human-comparable fingerprint;
- manage explicitly trusted controllers and a recent-connections list;
- keep the Windows Firewall rule for direct connections in a known-good state;
- ship as a single self-extracting `ScanRDP-<version>.exe`.

The upstream ID/rendezvous/relay code is still present in the repository, but
the custom ScanRDP home page is the default desktop experience. This README
describes the ScanRDP workflow as implemented in this branch, not the generic
upstream product.

## Features

### Direct-IP connection

- **Fixed port:** the listener uses TCP **929** only. The port is not shown in
  the UI and is not configurable in 0.1.0.
- **Plain IPv4 target:** type the controlled machine's address in the
  **连接到 / Connect** box and press **连接**. Recent entries are clickable.
- **Inbound switch:** **允许接入** controls whether the direct listener runs.
- **Tray behavior:** closing the window hides it to the system tray; use the
  tray menu to exit the process.

### Local address discovery

`本机地址` lists usable IPv4 addresses. Loopback, unspecified, and APIPA
(`169.254.*.*`) addresses are skipped. On Windows the list is built with
`GetAdaptersAddresses` instead of `default_net`: no gateway `SendARP` probe is
made, so an unreachable gateway on a virtual or stale adapter cannot freeze the
UI for seconds.

Adapters are sorted, not hidden:

1. Ethernet and 802.11 interface types first;
2. adapters whose name or description contains Hyper-V, VMware, VirtualBox,
   WSL, Docker, VPN, TAP/TUN, bridge, or similar virtual markers are moved after
   physical ones;
3. remaining adapters are recognized by vendor/media words such as Intel,
   Realtek, Qualcomm, MediaTek, Ethernet, WLAN, Wi-Fi, or 有线 / 无线.

Unknown adapters sort after recognized hardware but are still available, since
they can be legitimate routes in some setups.

### Peer identity and trust

- Each direct peer presents a signed identity message before the session.
- The public key is pinned on first contact (**TOFU**, trust on first use) and
  displayed as a short fingerprint in a rounded chip.
- If the fingerprint changes for the same IP, the connection is refused until
  the old trust is revoked and the new identity is accepted.
- **已信任的主控端** shows controllers this machine has accepted. Each row
  shows `IP + fingerprint` on one line and the reported peer ID below it. Trust
  can be revoked individually.
- **最近的连接** keeps up to 10 entries with direction and peer fingerprint.
  `未记录指纹` means that peer has not sent an identity yet; it is not a
  connection failure.

### Allowlist and firewall

The allowlist and the OS firewall are deliberately separate:

| Layer | Scope | State |
| --- | --- | --- |
| Windows Firewall rule `ScanRDP-Direct-IP` | Allows inbound **TCP 929** from **Any** | Created/repaired only when missing or unconfirmed |
| In-process `whitelist` option | Decides which source IPs may start a session | Default `0.0.0.0/0`; comma-separated IPv4/CIDR; edited in the UI |

Editing `允许网段` only writes the in-process option. It never rewrites the
firewall rule. The rule is intentionally broad because the real access decision
is made by `Connection::check_whitelist()` after the socket address is known.

On first successful direct-listener start, or when no rule has ever been
confirmed, ScanRDP checks the rule. If missing, it runs a helper through an
elevated PowerShell process and writes the result to a temporary file that the
unprivileged parent can read. Existing usable rules are kept; duplicates are
removed only after a good rule is confirmed. The **检测** button forces a
fresh check and reports `已开放`, `已自动创建`, or `创建失败`.

## Quick start

1. Obtain `ScanRDP-0.1.0.exe` (or build it as described below) and run it.
   The single-file executable extracts its payload to
   `%LOCALAPPDATA%\scanrdp` and launches `ScanRDP.exe`.
2. On the machine you want to control, turn on **允许接入**.
3. Check the shield in **连接安全**. If it is not green, press **检测** and
   approve the elevation prompt if Windows asks.
4. Read the machine's IPv4 address from **本机地址**.
5. On the controlling machine, enter that address in **连接到** and press
   **连接**. Complete the normal session authorization and compare the peer
   fingerprint when prompted.

Only use this on networks and machines you are authorized to administer.

## Security model

- Sessions use the inherited encrypted transport and authentication code.
- Direct-peer identity is a signed long-term key; the short fingerprint is for
  human comparison and TOFU pinning.
- An accepted controller is remembered as a trust record tied to its IP, peer
  ID, hardware ID, and identity. Revoking it removes the shortcut; the next
  session requires acceptance again.
- The in-process allowlist is checked on every inbound connection. Its default
  `0.0.0.0/0` is a usable starting point, not a security boundary by itself;
  narrow it for controlled deployments.
- The firewall rule is a OS-level port gate, not the identity or IP policy.
  It is fixed to `Any / TCP 929` so that changing the allowlist cannot leave
  the port closed.

## Portable vs installed

| | Single-file portable (current default) | Installed build |
| --- | --- | --- |
| Artifact | `ScanRDP-<version>.exe` | Installer launched with `--install` |
| What it does | Brotli-compresses the Release folder into `data.bin`, embeds it in a small packer, then extracts and runs `ScanRDP.exe` | Runs the inherited installer flow, including shortcuts and uninstall support |
| Extract/install location | `%LOCALAPPDATA%\scanrdp` by default | Chosen by the installer |
| Start menu / uninstall entry | No | Yes |
| Update behavior | Re-extracts when the embedded build timestamp changes; removes files no longer in the package | Managed by the installer |
| Trigger | Ordinary double-click | `--install`, or a packer exe whose name ends in `install.exe` |

`build.py` intentionally publishes the portable artifact as
`ScanRDP-<version>.exe`. If the packer were named `install.exe`, the same binary
would enter installer mode instead of the portable path.

## Build from source

Prerequisites on Windows:

- Rust 1.75+ and Visual Studio C++ build tools with the Windows SDK;
- Flutter SDK compatible with Dart 3.1+;
- Python 3 and `pip`;
- vcpkg with `VCPKG_ROOT` set and `libvpx`, `libyuv`, `opus`, `aom`
  installed for the target triplet.

From the repository root:

```powershell
git clone https://github.com/uive/ScanRDP.git
cd ScanRDP
python build.py --flutter
```

The script builds the Rust library, builds the Flutter Windows runner, copies
the virtual-display helper, compresses the Release folder, builds the portable
packer, and writes:

```text
ScanRDP-0.1.0.exe
```

Other useful commands:

```powershell
# Keep only the Release folder, no self-extracting package
python build.py --flutter --skip-portable-pack

# Reuse an existing Flutter build and only refresh the package
python build.py --flutter --skip-cargo

# Print the cargo feature list selected by a set of flags
python build.py --flutter --print-features
```

The packer's resource compiler is discovered by scanning the installed Windows
Kits directories. If the SDK is installed in an unusual place, set
`WINRES_RC_DIR` to the directory containing `rc.exe`.

## Project layout

| Path | Role |
| --- | --- |
| `src/direct_ip.rs` | NIC inventory, allowlist validation, fingerprint/TOFU, trusted peers, recent list, firewall helper |
| `src/flutter_ffi.rs` | Functions exposed to the Flutter UI |
| `src/rendezvous_mediator.rs` | Fixed-port direct listener and startup firewall check |
| `src/server/connection.rs` | Inbound allowlist enforcement, identity pinning, trust recording |
| `flutter/lib/desktop/pages/scanrdp_home_page.dart` | ScanRDP home page |
| `flutter/assets/icon.svg`, `res/` | Title-bar icon, app icons, logo and banners |
| `libs/portable/` | Single-file packer and Brotli payload generator |
| `build.py` | Build and packaging entry point |
| `libs/hbb_common/`, `libs/base/`, `libs/scrap/`, `libs/enigo/`, `libs/clipboard/` | Shared upstream Rust components |

The Cargo package and some internal paths still use the upstream `rustdesk`
names for compatibility. The published Windows executable, UI, icons, and
firewall rule use the ScanRDP name.

## License and credits

ScanRDP is distributed under the **GNU Affero General Public License v3.0**
(see `LICENCE`). It is based on the open-source RustDesk project; all upstream
authors and contributors are credited. ScanRDP is not affiliated with or
endorsed by the upstream RustDesk project.
