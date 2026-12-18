//! ScanRDP 0.1.1 — reachability probe for the recent-connections list.
//!
//! A dedicated UDP responder, deliberately separate from the direct-IP session
//! flow. It answers one fixed request with one fixed answer and touches nothing
//! else: no TOFU, no trust, no recent list, no session state. There is no
//! encryption and no identity here on purpose — the only questions it answers
//! are "is a ScanRDP build running at this address" and "does it currently
//! accept direct-IP sessions". Identity stays where it belongs, in the session
//! handshake.
//!
//! One ASCII datagram each way, fields separated by single spaces:
//!
//! ```text
//! request : SCANRDP-PROBE <proto> <nonce>
//! response: SCANRDP-PROBE-OK <proto> <token> <nonce> accept=on|off
//! ```
//!
//! `<token>` is `ScanRDP-<app version>`, so a probe also tells the UI which
//! build answered. The nonce is echoed so a late or stray datagram cannot be
//! mistaken for this probe's answer; it is correlation, not security.

use hbb_common::{
    config::{self, option2bool, Config},
    log,
    tokio::net::UdpSocket,
};

/// UDP port of the responder. Same number as the session port: the UI never
/// shows a port, and one number keeps the firewall story simple.
pub const PROBE_PORT: u16 = crate::direct_ip::DIRECT_IP_PORT;

/// Wire format version. Bump only when the field layout itself changes.
const PROTO: &str = "1";
const REQUEST_MAGIC: &str = "SCANRDP-PROBE";
const RESPONSE_MAGIC: &str = "SCANRDP-PROBE-OK";
const ACCEPT_ON: &str = "accept=on";
const ACCEPT_OFF: &str = "accept=off";
/// Longest datagram read. A real request is about 40 bytes; anything larger is
/// not ours, and reading it in full would only waste work before dropping it.
const MAX_DATAGRAM: usize = 256;

fn valid_nonce(s: &str) -> bool {
    (8..=64).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_alphanumeric())
}

/// This build's token, `ScanRDP-<version>`. Derived from the crate version, so
/// it cannot drift from the version the UI shows.
pub fn version_token() -> String {
    format!("ScanRDP-{}", crate::VERSION)
}

/// The version a peer's token carries, or an empty string when the token is not
/// one of ours.
pub fn version_from_token(token: &str) -> &str {
    token.strip_prefix("ScanRDP-").unwrap_or("")
}

pub fn encode_request(nonce: &str) -> String {
    format!("{REQUEST_MAGIC} {PROTO} {nonce}")
}

pub fn encode_response(token: &str, nonce: &str, accept: bool) -> String {
    format!(
        "{RESPONSE_MAGIC} {PROTO} {token} {nonce} {}",
        if accept { ACCEPT_ON } else { ACCEPT_OFF }
    )
}

/// The nonce of a well-formed probe request, or `None` for anything else.
///
/// Malformed datagrams are dropped silently: answering them would turn this
/// socket into a reflector for arbitrary traffic.
pub fn parse_request(buf: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(buf).ok()?;
    let mut fields = text.split(' ');
    if fields.next()? != REQUEST_MAGIC || fields.next()? != PROTO {
        return None;
    }
    let nonce = fields.next()?;
    if fields.next().is_some() || !valid_nonce(nonce) {
        return None;
    }
    Some(nonce.to_owned())
}

/// A parsed answer. The caller still has to check that [`ProbeReply::nonce`] is
/// the one it sent.
#[derive(Debug, PartialEq, Eq)]
pub struct ProbeReply {
    pub token: String,
    pub nonce: String,
    pub accept: bool,
}

pub fn parse_response(buf: &[u8]) -> Option<ProbeReply> {
    let text = std::str::from_utf8(buf).ok()?;
    let mut fields = text.split(' ');
    if fields.next()? != RESPONSE_MAGIC || fields.next()? != PROTO {
        return None;
    }
    let token = fields.next()?;
    let nonce = fields.next()?;
    let accept = match fields.next()? {
        ACCEPT_ON => true,
        ACCEPT_OFF => false,
        _ => return None,
    };
    if fields.next().is_some() || token.is_empty() || !valid_nonce(nonce) {
        return None;
    }
    Some(ProbeReply {
        token: token.to_owned(),
        nonce: nonce.to_owned(),
        accept,
    })
}

/// Whether this machine currently accepts direct-IP sessions.
///
/// Mirrors the listener's own gate, so a probe never reports "connectable"
/// while the listener is off.
pub fn accepts_direct_ip() -> bool {
    option2bool(
        config::keys::OPTION_DIRECT_SERVER,
        &Config::get_option(config::keys::OPTION_DIRECT_SERVER),
    ) && !option2bool("stop-service", &Config::get_option("stop-service"))
}

/// The always-on responder.
///
/// It reads the access switch and answers; it never writes configuration, trust
/// or session state. A bind failure is logged and ends the task: another
/// instance of this build may already own the port, and that instance answers
/// just as well.
pub async fn run_responder() {
    let addr = std::net::SocketAddr::from(([0, 0, 0, 0], PROBE_PORT));
    let sock = match UdpSocket::bind(addr).await {
        Ok(s) => s,
        Err(e) => {
            log::warn!("ScanRDP: probe responder not started on UDP {PROBE_PORT}: {e}");
            return;
        }
    };
    log::info!("ScanRDP: probe responder listening on UDP {PROBE_PORT}");
    let mut buf = [0u8; MAX_DATAGRAM];
    loop {
        let (n, from) = match sock.recv_from(&mut buf).await {
            Ok(v) => v,
            Err(e) => {
                log::warn!("ScanRDP: probe responder could not read: {e}");
                continue;
            }
        };
        let Some(nonce) = parse_request(&buf[..n]) else {
            log::debug!("ScanRDP: dropped a malformed probe datagram from {from}");
            continue;
        };
        let reply = encode_response(&version_token(), &nonce, accepts_direct_ip());
        if let Err(e) = sock.send_to(reply.as_bytes(), from).await {
            log::debug!("ScanRDP: could not answer the probe from {from}: {e}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NONCE: &str = "a1b2c3d4e5f60718";

    #[test]
    fn request_round_trips() {
        let request = encode_request(NONCE);
        assert_eq!(parse_request(request.as_bytes()).as_deref(), Some(NONCE));
    }

    #[test]
    fn response_round_trips_and_carries_the_version() {
        let token = version_token();
        let reply = parse_response(encode_response(&token, NONCE, true).as_bytes()).unwrap();
        assert_eq!(
            reply,
            ProbeReply {
                token: token.clone(),
                nonce: NONCE.to_owned(),
                accept: true,
            }
        );
        assert_eq!(version_from_token(&reply.token), crate::VERSION);
        let refused = parse_response(encode_response(&token, NONCE, false).as_bytes()).unwrap();
        assert!(!refused.accept);
    }

    #[test]
    fn foreign_tokens_have_no_version() {
        assert_eq!(version_from_token("Other-1.0"), "");
        assert_eq!(version_from_token(""), "");
    }

    /// Anything that is not exactly our request must be dropped, so the socket
    /// cannot be used to reflect traffic.
    #[test]
    fn malformed_requests_are_dropped() {
        for bad in [
            "",
            "hello",
            "SCANRDP-PROBE",
            "SCANRDP-PROBE 1",
            "SCANRDP-PROBE 2 a1b2c3d4e5f60718",
            "SCANRDP-PROBE 1 short",
            "SCANRDP-PROBE 1 a1b2c3d4e5f60718 extra",
            "SCANRDP-PROBE 1 a1b2-c3d4-e5f6-0718",
            "scanrdp-probe 1 a1b2c3d4e5f60718",
        ] {
            assert!(
                parse_request(bad.as_bytes()).is_none(),
                "accepted {bad:?} as a probe request"
            );
        }
        assert!(parse_request(&[0xff, 0xfe, 0x00]).is_none());
    }

    #[test]
    fn malformed_responses_are_dropped() {
        for bad in [
            "",
            "SCANRDP-PROBE-OK 1 ScanRDP-0.1.1 a1b2c3d4e5f60718 accept=maybe",
            "SCANRDP-PROBE-OK 1 ScanRDP-0.1.1 a1b2c3d4e5f60718",
            "SCANRDP-PROBE-OK 1 ScanRDP-0.1.1 short accept=on",
            "SCANRDP-PROBE-OK 2 ScanRDP-0.1.1 a1b2c3d4e5f60718 accept=on",
            "SCANRDP-PROBE-OK 1  a1b2c3d4e5f60718 accept=on",
        ] {
            assert!(
                parse_response(bad.as_bytes()).is_none(),
                "accepted {bad:?} as a probe response"
            );
        }
    }
}
