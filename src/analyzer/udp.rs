use chrono::Utc;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::UdpSocket;
use tokio::sync::watch;

use crate::analyzer::engine::{Engine, Event};

/// Detects automated QUIC scanners (GREASE versions, invalid versions, or "quicscan" markers).
pub fn is_quic_scanner_signature(buf: &[u8]) -> bool {
    if buf.len() < 6 || (buf[0] & 0xc0) != 0xc0 {
        return false;
    }
    let ver = u32::from_be_bytes([buf[1], buf[2], buf[3], buf[4]]);
    let head = &buf[..buf.len().min(64)];
    if head.windows(8).any(|w| w == b"quicscan") {
        return true;
    }
    if ver == 0x0000_0001 || ver == 0x6b33_43cf {
        return false;
    }
    true
}

/// Reports whether a datagram starting with 0x40..0x7f is clearly a scanner probe
/// (OpenVPN short reset or ASCII SIP/HTTP verb).
pub fn is_known_udp_scanner_probe(buf: &[u8]) -> bool {
    if buf.len() >= 14 && buf[0] == 0x40 && buf.len() < 45 {
        return true;
    }
    if buf.len() >= 10
        && (buf.starts_with(b"OPTIONS ")
            || buf.starts_with(b"INVITE ")
            || buf.starts_with(b"REGISTER ")
            || buf.starts_with(b"GET ")
            || buf.starts_with(b"POST ")
            || buf.starts_with(b"HEAD "))
    {
        return true;
    }
    false
}

/// Classifies an unrecognized UDP datagram into `(category, severity, details)`.
pub fn classify_udp_probe(buf: &[u8], reason: &str) -> (&'static str, &'static str, String) {
    if reason == "bad_mac1" {
        return (
            "bad_mac1_handshake",
            "high",
            "Неверная подпись MAC1 в пакете инициации (попытка подбора ключа или активного зондирования)".into(),
        );
    }
    if reason == "unauthorized_peer" {
        return (
            "unauthorized_peer_key",
            "high",
            "Попытка рукопожатия Noise IK с неизвестным публичным ключом клиента".into(),
        );
    }
    if buf.len() >= 4 {
        let le0 = u32::from_le_bytes([buf[0], buf[1], buf[2], buf[3]]);
        if (le0 == 1 && buf.len() == 148)
            || (le0 == 2 && buf.len() == 92)
            || (le0 == 3 && buf.len() == 64)
        {
            return (
                "dpi_active_probe",
                "critical",
                "Активное зондирование необфусцированным UDP-пакетом (DPI / ТСПУ / Censys)".into(),
            );
        }
    }
    if buf.len() >= 14 && (buf[0] == 0x38 || (buf[0] == 0x40 && buf.len() < 45)) {
        return (
            "openvpn_active_probe",
            "high",
            "Активное зондирование протокола OpenVPN (P_CONTROL_HARD_RESET)".into(),
        );
    }
    if buf.len() >= 16 && (buf[0] & 0xc0) == 0xc0 {
        let ver_hex = hex::encode(&buf[1..5]);
        if is_quic_scanner_signature(buf) {
            return (
                "quic_scanner_probe",
                "high",
                format!("Автоматический QUIC-сканер (version=0x{ver_hex})"),
            );
        }
        return (
            "quic_active_probe",
            "medium",
            format!("Зондирование заголовком QUIC Long Header (version=0x{ver_hex})"),
        );
    }
    if buf.len() >= 10
        && (buf.starts_with(b"OPTIONS ")
            || buf.starts_with(b"INVITE ")
            || buf.starts_with(b"REGISTER "))
    {
        return ("sip_scanner", "low", "Сканирование VoIP/SIP-портов".into());
    }
    if buf.len() >= 10
        && (buf.starts_with(b"GET ") || buf.starts_with(b"POST ") || buf.starts_with(b"HEAD "))
    {
        return ("http_udp_scanner", "medium", "HTTP-зонд поверх UDP".into());
    }
    if buf.len() >= 12
        && (buf[2] & 0x80) == 0
        && u16::from_be_bytes([buf[4], buf[5]]) == 1
    {
        return (
            "dns_scanner",
            "low",
            "UDP DNS-запрос от сетевого сканера".into(),
        );
    }
    (
        "udp_port_scan",
        "medium",
        format!("Неизвестный UDP-пакет ({} байт)", buf.len()),
    )
}

/// Builds an RFC 9000 Section 17.2.1 QUIC Version Negotiation reply.
pub fn build_quic_version_negotiation_reply(probe: &[u8]) -> Vec<u8> {
    let mut client_dcid: &[u8] = &[];
    let mut client_scid: &[u8] = &[];

    if probe.len() >= 15 && (probe[0] & 0x80) != 0 {
        let dcid_len = probe[5] as usize;
        if dcid_len <= 20 && 6 + dcid_len < probe.len() {
            client_dcid = &probe[6..6 + dcid_len];
            let scid_pos = 6 + dcid_len;
            let scid_len = probe[scid_pos] as usize;
            if scid_len <= 20 && scid_pos + 1 + scid_len <= probe.len() {
                client_scid = &probe[scid_pos + 1..scid_pos + 1 + scid_len];
            }
        }
    }
    if client_dcid.is_empty() && probe.len() >= 14 {
        client_dcid = &probe[6..14];
    }

    let mut out = Vec::with_capacity(7 + client_scid.len() + client_dcid.len() + 8);
    out.extend_from_slice(&[0xe3, 0x00, 0x00, 0x00, 0x00]);
    out.push(client_scid.len() as u8);
    out.extend_from_slice(client_scid);
    out.push(client_dcid.len() as u8);
    out.extend_from_slice(client_dcid);
    out.extend_from_slice(&[0x00, 0x00, 0x00, 0x01]); // QUIC v1
    out.extend_from_slice(&[0x6b, 0x33, 0x43, 0xcf]); // QUIC v2
    out
}

/// Builds a minimal RFC 1035 DNS REFUSED (RCODE=5) reply.
pub fn build_dns_refused_reply(probe: &[u8]) -> Option<Vec<u8>> {
    if probe.len() < 12 {
        return None;
    }
    Some(vec![
        probe[0], probe[1], 0x81, 0x05, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ])
}

impl Engine {
    /// Classifies a UDP probe, logs the event, applies auto-ban rules, and returns an optional
    /// anti-amplification mimicry response (`reply.len() <= probe.len()`).
    pub fn inspect_and_deceive_udp(
        &self,
        buf: &[u8],
        addr: Option<SocketAddr>,
        reason: &str,
        target: &str,
    ) -> Option<Vec<u8>> {
        if let Some(a) = addr {
            if self.is_whitelisted_ip(a.ip()) {
                return None;
            }
        }
        let cfg = self.config();
        if !cfg.enabled {
            return None;
        }

        let (cat, sev, details) = classify_udp_probe(buf, reason);
        let mut action = "silent_drop";
        let mut reply: Option<Vec<u8>> = None;

        // Strictly enforce anti-amplification: reply length must never exceed incoming packet length.
        if addr.is_some() && buf.len() >= 20 {
            match cfg.udp_mimic_mode.as_str() {
                "quic_h3" => {
                    let r = build_quic_version_negotiation_reply(buf);
                    if !r.is_empty() && r.len() <= buf.len() {
                        reply = Some(r);
                        action = "mimic_quic_h3";
                    }
                }
                "dns_refused" => {
                    if let Some(r) = build_dns_refused_reply(buf) {
                        if r.len() <= buf.len() {
                            reply = Some(r);
                            action = "mimic_dns_refused";
                        }
                    }
                }
                "sip_404" => {
                    let sip = b"SIP/2.0 404 Not Found\r\nContent-Length: 0\r\n\r\n";
                    if sip.len() <= buf.len() {
                        reply = Some(sip.to_vec());
                        action = "mimic_sip_404";
                    }
                }
                _ => {}
            }
        }

        let (src_ip, src_port) = addr
            .map(|a| (a.ip().to_string(), a.port()))
            .unwrap_or_else(|| (String::new(), 0));

        let (should_log, should_reply) = if !src_ip.is_empty() {
            self.check_udp_rate_limits(&src_ip, reply.is_some())
        } else {
            (true, reply.is_some())
        };

        let final_target = if target.is_empty() {
            "udp/sensor"
        } else {
            target
        };

        if should_log {
            let preview_len = buf.len().min(48);
            let instant_ban = matches!(
                cat,
                "dpi_active_probe"
                    | "bad_mac1_handshake"
                    | "openvpn_active_probe"
                    | "quic_scanner_probe"
            );
            self.record_event(
                Event {
                    id: String::new(),
                    timestamp: Utc::now(),
                    layer: "udp".into(),
                    category: cat.into(),
                    severity: sev.into(),
                    source_ip: src_ip,
                    source_port: src_port,
                    target: final_target.into(),
                    action: action.into(),
                    details,
                    payload_hex: hex::encode(&buf[..preview_len]),
                    user_agent: String::new(),
                },
                instant_ban,
            );
        } else {
            self.inc_udp_probe_counter();
        }

        if should_reply {
            reply
        } else {
            None
        }
    }
}

/// Handle to a running standalone async UDP probe sensor.
pub struct UdpSensor {
    local_addr: SocketAddr,
    shutdown_tx: watch::Sender<bool>,
}

impl UdpSensor {
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
    }
}

impl Drop for UdpSensor {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Binds a standalone async UDP socket and feeds incoming datagrams into `Engine`.
pub async fn start_udp_sensor(
    listen_addr: &str,
    engine: Arc<Engine>,
) -> std::io::Result<UdpSensor> {
    let socket = UdpSocket::bind(listen_addr).await?;
    let local_addr = socket.local_addr()?;
    let target = format!("udp/{local_addr}");
    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);

    tokio::spawn(async move {
        let mut buf = vec![0u8; 2048];
        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }
                recv = socket.recv_from(&mut buf) => {
                    let (n, addr) = match recv {
                        Ok(v) => v,
                        Err(_) => continue,
                    };
                    if n == 0 || engine.is_blocked_ip(addr.ip()) {
                        continue;
                    }
                    if let Some(reply) = engine.inspect_and_deceive_udp(
                        &buf[..n],
                        Some(addr),
                        "udp_sensor",
                        &target,
                    ) {
                        let _ = socket.send_to(&reply, addr).await;
                    }
                }
            }
        }
    });

    Ok(UdpSensor {
        local_addr,
        shutdown_tx,
    })
}
