use axum::http::{HeaderMap, Method};
use chrono::Utc;
use rustc_hash::{FxHashMap, FxHashSet};
use serde::Serialize;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::analyzer::l7_proto::{inspect_l7_tcp, inspect_l7_udp};
use crate::analyzer::smokescreen::{FloodWaveSummary, SmokescreenDetector};
use crate::analyzer::tls_fp::{lookup_known_scanner_ja3, parse_tls_client_hello};
use crate::analyzer::{classify_udp_probe, Engine, Event};
use crate::sigdb::{NormalizeScratch, SigMode, SignatureDbHandle};

const MAX_TRACKED_IPS: usize = 16_384;
const SCAN_WINDOW: Duration = Duration::from_secs(10);
const SCAN_PORT_THRESHOLD: usize = 12;
const ALERT_COOLDOWN: Duration = Duration::from_secs(30);
const MAX_SMALL_PAYLOAD: usize = 2048;
#[cfg(target_os = "linux")]
const AUTO_BAN_SECS: u64 = 86_400; // 24h TTL for confirmed passive scanners

pub const TCP_FIN: u8 = 0x01;
pub const TCP_SYN: u8 = 0x02;
pub const TCP_RST: u8 = 0x04;
pub const TCP_PSH: u8 = 0x08;
pub const TCP_ACK: u8 = 0x10;
pub const TCP_URG: u8 = 0x20;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Transport {
    Tcp { flags: u8 },
    Udp,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedPacket<'a> {
    pub src_ip: IpAddr,
    pub dst_ip: IpAddr,
    pub src_port: u16,
    pub dst_port: u16,
    pub transport: Transport,
    pub payload: &'a [u8],
}

#[derive(Debug, Clone, Serialize)]
pub struct SnifferStats {
    pub active: bool,
    pub packets_seen: u64,
    pub packets_matched: u64,
    pub alerts_emitted: u64,
    pub under_attack: bool,
    pub current_pps: u64,
    pub peak_pps: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub wave: Option<FloodWaveSummary>,
}

pub struct SnifferHandle {
    running: Arc<AtomicBool>,
    packets_seen: Arc<AtomicU64>,
    packets_matched: Arc<AtomicU64>,
    alerts_emitted: Arc<AtomicU64>,
    under_attack: Arc<AtomicBool>,
    current_pps: Arc<AtomicU64>,
    peak_pps: Arc<AtomicU64>,
    wave: Arc<std::sync::RwLock<FloodWaveSummary>>,
}

impl SnifferHandle {
    pub fn inactive() -> Self {
        Self {
            running: Arc::new(AtomicBool::new(false)),
            packets_seen: Arc::new(AtomicU64::new(0)),
            packets_matched: Arc::new(AtomicU64::new(0)),
            alerts_emitted: Arc::new(AtomicU64::new(0)),
            under_attack: Arc::new(AtomicBool::new(false)),
            current_pps: Arc::new(AtomicU64::new(0)),
            peak_pps: Arc::new(AtomicU64::new(0)),
            wave: Arc::new(std::sync::RwLock::new(FloodWaveSummary::default())),
        }
    }

    pub fn stats(&self) -> SnifferStats {
        let wave = self.wave.read().ok().map(|w| w.clone());
        SnifferStats {
            active: self.running.load(Ordering::Relaxed),
            packets_seen: self.packets_seen.load(Ordering::Relaxed),
            packets_matched: self.packets_matched.load(Ordering::Relaxed),
            alerts_emitted: self.alerts_emitted.load(Ordering::Relaxed),
            under_attack: self.under_attack.load(Ordering::Relaxed),
            current_pps: self.current_pps.load(Ordering::Relaxed),
            peak_pps: self.peak_pps.load(Ordering::Relaxed),
            wave,
        }
    }

    pub fn wave_summary(&self) -> FloodWaveSummary {
        self.wave
            .read()
            .map(|w| w.clone())
            .unwrap_or_default()
    }

    pub fn flood_flags(&self) -> (bool, u64, u64) {
        (
            self.under_attack.load(Ordering::Relaxed),
            self.current_pps.load(Ordering::Relaxed),
            self.peak_pps.load(Ordering::Relaxed),
        )
    }

    pub fn shutdown(&self) {
        self.running.store(false, Ordering::Relaxed);
    }
}

/// Parses an Ethernet II (including optional 802.1Q VLAN tag) or raw L3 IPv4/IPv6 frame.
pub fn parse_packet(frame: &[u8]) -> Option<ParsedPacket<'_>> {
    if frame.len() < 20 {
        return None;
    }

    // Try Ethernet II first when ethertype is IPv4/IPv6/VLAN
    if frame.len() >= 14 {
        let mut eth_type = u16::from_be_bytes([frame[12], frame[13]]);
        let mut l3_off = 14usize;
        if eth_type == 0x8100 && frame.len() >= 18 {
            eth_type = u16::from_be_bytes([frame[16], frame[17]]);
            l3_off = 18;
        }
        if eth_type == 0x0800 {
            return parse_ipv4(&frame[l3_off..]);
        }
        if eth_type == 0x86DD {
            return parse_ipv6(&frame[l3_off..]);
        }
    }

    // Fallback: raw L3 IP packet (e.g. TUN/obwg0 interface)
    match frame[0] >> 4 {
        4 => parse_ipv4(frame),
        6 => parse_ipv6(frame),
        _ => None,
    }
}

fn parse_ipv4(ip: &[u8]) -> Option<ParsedPacket<'_>> {
    if ip.len() < 20 || (ip[0] >> 4) != 4 {
        return None;
    }
    let ihl = ((ip[0] & 0x0F) as usize) * 4;
    if ihl < 20 || ip.len() < ihl {
        return None;
    }
    let total_len = u16::from_be_bytes([ip[2], ip[3]]) as usize;
    let end = if total_len >= ihl && total_len <= ip.len() {
        total_len
    } else {
        ip.len()
    };
    let proto = ip[9];
    let src_ip = IpAddr::V4(Ipv4Addr::new(ip[12], ip[13], ip[14], ip[15]));
    let dst_ip = IpAddr::V4(Ipv4Addr::new(ip[16], ip[17], ip[18], ip[19]));
    parse_l4(src_ip, dst_ip, proto, &ip[ihl..end])
}

fn parse_ipv6(ip: &[u8]) -> Option<ParsedPacket<'_>> {
    if ip.len() < 40 || (ip[0] >> 4) != 6 {
        return None;
    }
    let payload_len = u16::from_be_bytes([ip[4], ip[5]]) as usize;
    let end = (40 + payload_len).min(ip.len());
    let proto = ip[6];
    let src_bytes: [u8; 16] = ip[8..24].try_into().ok()?;
    let dst_bytes: [u8; 16] = ip[24..40].try_into().ok()?;
    let src_ip = IpAddr::V6(Ipv6Addr::from(src_bytes));
    let dst_ip = IpAddr::V6(Ipv6Addr::from(dst_bytes));
    parse_l4(src_ip, dst_ip, proto, &ip[40..end])
}

fn parse_l4<'a>(
    src_ip: IpAddr,
    dst_ip: IpAddr,
    proto: u8,
    l4: &'a [u8],
) -> Option<ParsedPacket<'a>> {
    match proto {
        6 => {
            if l4.len() < 20 {
                return None;
            }
            let src_port = u16::from_be_bytes([l4[0], l4[1]]);
            let dst_port = u16::from_be_bytes([l4[2], l4[3]]);
            let data_off = ((l4[12] >> 4) as usize) * 4;
            if data_off < 20 || data_off > l4.len() {
                return None;
            }
            let flags = l4[13];
            Some(ParsedPacket {
                src_ip,
                dst_ip,
                src_port,
                dst_port,
                transport: Transport::Tcp { flags },
                payload: &l4[data_off..],
            })
        }
        17 => {
            if l4.len() < 8 {
                return None;
            }
            let src_port = u16::from_be_bytes([l4[0], l4[1]]);
            let dst_port = u16::from_be_bytes([l4[2], l4[3]]);
            let udp_len = u16::from_be_bytes([l4[4], l4[5]]) as usize;
            let end = if udp_len >= 8 && udp_len <= l4.len() {
                udp_len
            } else {
                l4.len()
            };
            Some(ParsedPacket {
                src_ip,
                dst_ip,
                src_port,
                dst_port,
                transport: Transport::Udp,
                payload: &l4[8..end],
            })
        }
        _ => None,
    }
}

struct ScanBucket {
    started: Instant,
    ports: FxHashSet<u16>,
}

#[derive(Debug, Clone)]
pub struct SnifferConfig {
    pub iface: String,
    pub auto_ban: bool,
    pub under_attack_pps: u64,
    pub auto_agg_24_threshold: usize,
}

impl Default for SnifferConfig {
    fn default() -> Self {
        Self {
            iface: String::new(),
            auto_ban: false,
            under_attack_pps: 5_000,
            auto_agg_24_threshold: 0,
        }
    }
}

/// Stateful passive detector operating on parsed L3/L4 packets without blocking or dropping traffic.
pub struct PacketDetector {
    scans: FxHashMap<IpAddr, ScanBucket>,
    cooldowns: FxHashMap<(IpAddr, &'static str), Instant>,
    scratch: NormalizeScratch,
    smokescreen: SmokescreenDetector,
}

impl Default for PacketDetector {
    fn default() -> Self {
        Self::new()
    }
}

impl PacketDetector {
    pub fn new() -> Self {
        Self::with_smokescreen(5_000, 0)
    }

    pub fn with_smokescreen(under_attack_pps: u64, auto_agg_24_threshold: usize) -> Self {
        Self {
            scans: FxHashMap::default(),
            cooldowns: FxHashMap::default(),
            scratch: NormalizeScratch::with_capacity(256, 256),
            smokescreen: SmokescreenDetector::new(under_attack_pps, auto_agg_24_threshold),
        }
    }

    pub fn is_under_attack(&self) -> bool {
        self.smokescreen.is_under_attack()
    }

    pub fn flood_summary(&self) -> FloodWaveSummary {
        self.smokescreen.summary()
    }

    pub fn check_subnet_agg_24(&mut self, ip: IpAddr, now: Instant) -> Option<String> {
        self.smokescreen.record_attacker_for_agg(ip, now)
    }

    pub fn record_wave_event(&mut self, banned: bool) {
        self.smokescreen.record_wave_event(banned);
    }

    fn should_emit(&mut self, ip: IpAddr, cat: &'static str, now: Instant) -> bool {
        if self.cooldowns.len() > MAX_TRACKED_IPS {
            self.cooldowns
                .retain(|_, ts| now.duration_since(*ts) < ALERT_COOLDOWN);
        }
        if let Some(last) = self.cooldowns.get(&(ip, cat)) {
            if now.duration_since(*last) < ALERT_COOLDOWN {
                return false;
            }
        }
        self.cooldowns.insert((ip, cat), now);
        true
    }

    /// Inspects one packet passively; returns `Some(Event)` when a scan, DPI probe, or HTTP exploit is detected.
    pub fn inspect(
        &mut self,
        pkt: &ParsedPacket<'_>,
        engine: &Engine,
        sigdb: &SignatureDbHandle,
        now: Instant,
    ) -> Option<Event> {
        let src_str = pkt.src_ip.to_string();
        if engine.is_whitelisted_str(&src_str) {
            return None;
        }
        let proto_label = match pkt.transport {
            Transport::Tcp { flags } => {
                if (flags & (TCP_SYN | TCP_ACK | TCP_RST | TCP_FIN)) == TCP_SYN {
                    "syn"
                } else {
                    "tcp"
                }
            }
            Transport::Udp => "udp",
        };
        let (under_attack, _est_pps) = self
            .smokescreen
            .observe_packet_proto(pkt.src_ip, pkt.dst_port, proto_label, now);
        let smoke_tag = if under_attack {
            " [SMOKESCREEN_SUSPECT]"
        } else {
            ""
        };

        match pkt.transport {
            Transport::Tcp { flags } => {
                let is_syn_only = (flags & (TCP_SYN | TCP_ACK | TCP_RST | TCP_FIN)) == TCP_SYN;
                let is_xmas = (flags & (TCP_FIN | TCP_PSH | TCP_URG)) == (TCP_FIN | TCP_PSH | TCP_URG);
                let is_null = flags == 0;
                let is_syn_fin = (flags & (TCP_SYN | TCP_FIN)) == (TCP_SYN | TCP_FIN);

                if is_xmas || is_null || is_syn_fin {
                    let cat = if is_xmas {
                        "tcp_xmas_scan"
                    } else if is_null {
                        "tcp_null_scan"
                    } else {
                        "tcp_syn_fin_scan"
                    };
                    if self.should_emit(pkt.src_ip, cat, now) {
                        return Some(Event {
                            id: String::new(),
                            timestamp: Utc::now(),
                            layer: "l4_sniff".into(),
                            category: cat.into(),
                            severity: "high".into(),
                            source_ip: src_str,
                            source_port: pkt.src_port,
                            target: format!("tcp/{}", pkt.dst_port),
                            action: "passive_detect".into(),
                            details: format!("Passive AF_PACKET abnormal TCP flags=0x{flags:02x}"),
                            payload_hex: String::new(),
                            user_agent: String::new(),
                        });
                    }
                    return None;
                }

                if is_syn_only {
                    if self.scans.len() > MAX_TRACKED_IPS {
                        self.scans
                            .retain(|_, b| now.duration_since(b.started) < SCAN_WINDOW);
                    }
                    let bucket = self.scans.entry(pkt.src_ip).or_insert_with(|| ScanBucket {
                        started: now,
                        ports: FxHashSet::default(),
                    });
                    if now.duration_since(bucket.started) >= SCAN_WINDOW {
                        bucket.started = now;
                        bucket.ports.clear();
                    }
                    bucket.ports.insert(pkt.dst_port);
                    let distinct = bucket.ports.len();
                    if distinct >= SCAN_PORT_THRESHOLD {
                        bucket.ports.clear();
                        if self.should_emit(pkt.src_ip, "tcp_port_scan", now) {
                            return Some(Event {
                                id: String::new(),
                                timestamp: Utc::now(),
                                layer: "l4_sniff".into(),
                                category: "tcp_port_scan".into(),
                                severity: "medium".into(),
                                source_ip: src_str,
                                source_port: pkt.src_port,
                                target: format!("tcp/{}", pkt.dst_port),
                                action: "passive_detect".into(),
                                details: format!(
                                    "Passive AF_PACKET SYN scan: {distinct} distinct ports in 10s"
                                ),
                                payload_hex: String::new(),
                                user_agent: String::new(),
                            });
                        }
                    }
                    return None;
                }

                // Plaintext HTTP exploit inspection via compiled sigdb (9,400+ rules, O(n) SIMD)
                // Strictly split real HTTP headers vs real body after `\r\n\r\n` to prevent header MIME false positives!
                if !pkt.payload.is_empty() && pkt.payload.len() <= MAX_SMALL_PAYLOAD {
                    if let Some((method, path, query, req_headers, req_body)) =
                        extract_http_parts(pkt.payload)
                    {
                        let db = sigdb.load();
                        if let Some(hit) = db.inspect_raw(
                            &method,
                            path,
                            query,
                            &req_headers,
                            req_body,
                            &mut self.scratch,
                        ) {
                            let is_audit = hit.mode == SigMode::Audit
                                && !is_high_confidence_audit_exploit(&hit.meta.id);
                            let cat_key = if is_audit {
                                "sigdb_audit_hit"
                            } else {
                                "sigdb_http_exploit"
                            };
                            if self.should_emit(pkt.src_ip, cat_key, now) {
                                let action = if is_audit {
                                    "audit_only"
                                } else {
                                    "passive_detect"
                                };
                                let sev = format!("{:?}", hit.meta.severity).to_ascii_lowercase();
                                return Some(Event {
                                    id: String::new(),
                                    timestamp: Utc::now(),
                                    layer: "http_sniff".into(),
                                    category: hit.meta.category.clone(),
                                    severity: sev,
                                    source_ip: src_str,
                                    source_port: pkt.src_port,
                                    target: format!(
                                        "{} {}",
                                        method,
                                        String::from_utf8_lossy(path)
                                    ),
                                    action: action.into(),
                                    details: format!(
                                        "{} ({:?}) via AF_PACKET{smoke_tag}",
                                        hit.meta.id, hit.stage
                                    ),
                                    payload_hex: String::new(),
                                    user_agent: String::new(),
                                });
                            }
                        }
                    }
                }
                // TLS ClientHello fingerprinting (JA3 / JA4 + SNI)
                if pkt.payload.len() >= 47 && pkt.payload[0] == 0x16 && pkt.payload[1] == 0x03 {
                    if let Some(meta) = parse_tls_client_hello(pkt.payload) {
                        if let Some(label) = lookup_known_scanner_ja3(&meta.ja3_hash) {
                            if self.should_emit(pkt.src_ip, "tls_ja3_scanner", now) {
                                return Some(Event {
                                    id: String::new(),
                                    timestamp: Utc::now(),
                                    layer: "tls_sniff".into(),
                                    category: "tls_ja3_scanner".into(),
                                    severity: "high".into(),
                                    source_ip: src_str,
                                    source_port: pkt.src_port,
                                    target: format!("tcp/{} {}", pkt.dst_port, meta.sni),
                                    action: "audit_only".into(),
                                    details: format!(
                                        "TLS scanner JA3={} ({label}) JA4={} sni='{}'{smoke_tag}",
                                        meta.ja3_hash, meta.ja4_fingerprint, meta.sni
                                    ),
                                    payload_hex: String::new(),
                                    user_agent: String::new(),
                                });
                            }
                        }
                    }
                }
                // L7 TCP infrastructure decoders (SSH, Redis, Docker API, SMB, RDP)
                if !pkt.payload.is_empty() && pkt.payload.len() <= MAX_SMALL_PAYLOAD {
                    if let Some(finding) = inspect_l7_tcp(pkt.dst_port, pkt.payload) {
                        if self.should_emit(pkt.src_ip, finding.category, now) {
                            return Some(Event {
                                id: String::new(),
                                timestamp: Utc::now(),
                                layer: "l7_sniff".into(),
                                category: finding.category.into(),
                                severity: finding.severity.into(),
                                source_ip: src_str,
                                source_port: pkt.src_port,
                                target: format!("tcp/{}", pkt.dst_port),
                                action: if finding.high_confidence {
                                    "passive_detect".into()
                                } else {
                                    "audit_only".into()
                                },
                                details: format!("{} via AF_PACKET{smoke_tag}", finding.details),
                                payload_hex: String::new(),
                                user_agent: String::new(),
                            });
                        }
                    }
                }
                None
            }
            Transport::Udp => {
                // Skip large encrypted VPN data packets (> 512B) and standard server return ports
                // (HTTPS/HTTP3, DNS, NTP, DoT, mDNS) to eliminate false positives on replies from 8.8.8.8/Apple/etc.
                if pkt.payload.is_empty()
                    || pkt.payload.len() > 512
                    || matches!(pkt.src_port, 53 | 123 | 443 | 853 | 5353)
                {
                    return None;
                }
                // L7 UDP amplification / infrastructure decoders (NTP monlist, SNMP, SSDP, Memcached, DNS ANY)
                if let Some(finding) = inspect_l7_udp(pkt.dst_port, pkt.payload) {
                    if self.should_emit(pkt.src_ip, finding.category, now) {
                        return Some(Event {
                            id: String::new(),
                            timestamp: Utc::now(),
                            layer: "udp_sniff".into(),
                            category: finding.category.into(),
                            severity: finding.severity.into(),
                            source_ip: src_str,
                            source_port: pkt.src_port,
                            target: format!("udp/{}", pkt.dst_port),
                            action: if finding.high_confidence {
                                "passive_detect".into()
                            } else {
                                "audit_only".into()
                            },
                            details: format!("Passive AF_PACKET: {}{smoke_tag}", finding.details),
                            payload_hex: String::new(),
                            user_agent: String::new(),
                        });
                    }
                    return None;
                }
                // Only emit high-confidence scanner signatures in passive AF_PACKET mode
                // (1-byte QUIC/OpenVPN prefixes collide with normal HTTP/3 & WireGuard traffic;
                // also skip quic_scanner_probe targeting port 443 to protect OBWG traffic).
                let (cat, sev, desc) = classify_udp_probe(pkt.payload, "");
                if !matches!(
                    cat,
                    "dpi_active_probe" | "quic_scanner_probe" | "sip_scanner" | "http_udp_scanner"
                ) {
                    return None;
                }
                // On dst_port == 443, skip the broad 1-byte QUIC heuristic (protects real HTTP/3 & OBWG),
                // EXCEPT known scanner-only bogus/GREASE QUIC version markers (e.g. Expanse/Driftnet/0xbabababa).
                let is_known_bad_quic_ver = cat == "quic_scanner_probe"
                    && pkt.payload.len() >= 5
                    && {
                        let v_bytes = [
                            pkt.payload[1],
                            pkt.payload[2],
                            pkt.payload[3],
                            pkt.payload[4],
                        ];
                        let ver = u32::from_be_bytes(v_bytes);
                        let is_repeating_grease = v_bytes[0] == v_bytes[1]
                            && v_bytes[1] == v_bytes[2]
                            && v_bytes[2] == v_bytes[3]
                            && (v_bytes[0] & 0x0f) == 0x0a;
                        let has_marker = pkt.payload[..pkt.payload.len().min(64)]
                            .windows(8)
                            .any(|w| w == b"quicscan");
                        is_repeating_grease
                            || has_marker
                            || matches!(
                                ver,
                                0xdead_beef
                                    | 0x0004_fa00
                                    | 0xfeed_face
                                    | 0xcafe_babe
                                    | 0xbadc_0ded
                                    | 0x1a2a_3a4a
                            )
                    };
                // Skip the broad 1-byte QUIC heuristic on ALL ports (protects real HTTP/3, OBWG,
                // WireGuard, WebRTC, VoIP and high-entropy encrypted UDP on ephemeral ports).
                // Only fire on unmistakable scanner-only bogus/GREASE QUIC signatures.
                if cat == "quic_scanner_probe" && !is_known_bad_quic_ver {
                    return None;
                }
                if self.should_emit(pkt.src_ip, cat, now) {
                    return Some(Event {
                        id: String::new(),
                        timestamp: Utc::now(),
                        layer: "udp_sniff".into(),
                        category: cat.into(),
                        severity: sev.into(),
                        source_ip: src_str,
                        source_port: pkt.src_port,
                        target: format!("udp/{}", pkt.dst_port),
                        action: "passive_detect".into(),
                        details: format!("Passive AF_PACKET: {desc}"),
                        payload_hex: String::new(),
                        user_agent: String::new(),
                    });
                }
                None
            }
        }
    }
}

fn extract_http_parts(payload: &[u8]) -> Option<(Method, &[u8], &[u8], HeaderMap, &[u8])> {
    let hdr_end = payload
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|p| (p, p + 4));
    let (head, body) = match hdr_end {
        Some((p, bstart)) => (&payload[..p], &payload[bstart..]),
        None => (payload, &[][..]),
    };

    let line_end = memchr::memchr(b'\r', head)
        .or_else(|| memchr::memchr(b'\n', head))
        .unwrap_or(head.len().min(512));
    let first = &head[..line_end];
    let sp1 = memchr::memchr(b' ', first)?;
    let method = match &first[..sp1] {
        b"GET" => Method::GET,
        b"POST" => Method::POST,
        b"PUT" => Method::PUT,
        b"DELETE" => Method::DELETE,
        b"HEAD" => Method::HEAD,
        b"PATCH" => Method::PATCH,
        b"OPTIONS" => Method::OPTIONS,
        b"CONNECT" => Method::CONNECT,
        _ => return None,
    };
    let rest = &first[sp1 + 1..];
    let sp2 = memchr::memchr(b' ', rest).unwrap_or(rest.len());
    let target = &rest[..sp2];
    if target.is_empty() || (!target.starts_with(b"/") && method != Method::CONNECT) {
        return None;
    }

    let mut headers = HeaderMap::new();
    if line_end < head.len() {
        for line in head[line_end..].split(|&b| b == b'\n') {
            let trimmed = line.strip_suffix(b"\r").unwrap_or(line);
            if let Some(colon) = memchr::memchr(b':', trimmed) {
                let k = &trimmed[..colon];
                let v = &trimmed[colon + 1..];
                if let (Ok(ks), Ok(vs)) = (std::str::from_utf8(k), std::str::from_utf8(v)) {
                    let kt = ks.trim().to_ascii_lowercase();
                    if let (Ok(hn), Ok(hv)) = (
                        axum::http::HeaderName::from_bytes(kt.as_bytes()),
                        axum::http::HeaderValue::from_str(vs.trim()),
                    ) {
                        headers.insert(hn, hv);
                    }
                }
            }
        }
    }

    let (path, query) = if let Some(qpos) = memchr::memchr(b'?', target) {
        (&target[..qpos], &target[qpos + 1..])
    } else {
        (target, &[][..])
    };
    Some((method, path, query, headers, body))
}

/// High-confidence scanner/exploit signatures from external feeds that are safe to auto-ban
/// immediately with zero false positives on normal web/Gitea traffic.
pub fn is_high_confidence_audit_exploit(sig_id: &str) -> bool {
    matches!(
        sig_id,
        "SIG-ET-2029054"           // Mozilla/5.0 zgrab/0.x mass scanner UA
            | "SIG-NUC-CVE-2025-64328" // FreePBX /admin/config.php & /admin/ajax.php RCE (CISA KEV)
            | "SIG-ET-2026105"         // Zyxel/OpenWrt /cgi-bin/luci/ RCE CVE-2017-6884 (CISA KEV)
    )
}

#[cfg(target_os = "linux")]
fn should_autoban_event(ev: &Event) -> bool {
    if ev.action == "audit_only" {
        return false;
    }
    matches!(
        ev.category.as_str(),
        "dpi_active_probe"
            | "quic_scanner_probe"
            | "sip_scanner"
            | "http_udp_scanner"
            | "tcp_xmas_scan"
            | "tcp_null_scan"
            | "tcp_syn_fin_scan"
            | "tcp_port_scan"
            | "ssh_scanner_banner"
            | "redis_exploit_probe"
            | "docker_api_probe"
            | "ntp_monlist_amp"
            | "memcached_amp_probe"
    ) || ev.layer == "http_sniff"
}

/// Starts the Pure Rust Linux `AF_PACKET` (`SOCK_RAW`, `ETH_P_ALL`) passive kernel capture thread.
/// Listens on ALL network interfaces when `cfg.iface` is empty/`"all"`, or binds to a specific interface.
#[cfg(target_os = "linux")]
pub fn start_kernel_sniffer_with_config(
    engine: Arc<Engine>,
    sigdb: SignatureDbHandle,
    cfg: SnifferConfig,
) -> Result<SnifferHandle, String> {
    use tracing::{info, warn};

    let auto_ban = cfg.auto_ban;
    // ETH_P_ALL = 0x0003 in network byte order
    let proto = (libc::ETH_P_ALL as u16).to_be() as i32;
    let fd = unsafe { libc::socket(libc::AF_PACKET, libc::SOCK_RAW, proto) };
    if fd < 0 {
        return Err(format!(
            "AF_PACKET SOCK_RAW failed (need root/CAP_NET_RAW): {}",
            std::io::Error::last_os_error()
        ));
    }

    let iface_label = if cfg.iface.trim().is_empty() || cfg.iface.trim().eq_ignore_ascii_case("all") {
        "ALL".to_string()
    } else {
        let cname = std::ffi::CString::new(cfg.iface.trim())
            .map_err(|_| "invalid iface name".to_string())?;
        let ifindex = unsafe { libc::if_nametoindex(cname.as_ptr()) };
        if ifindex == 0 {
            unsafe { libc::close(fd) };
            return Err(format!("interface '{}' not found", cfg.iface.trim()));
        }
        let sll = libc::sockaddr_ll {
            sll_family: libc::AF_PACKET as u16,
            sll_protocol: (libc::ETH_P_ALL as u16).to_be(),
            sll_ifindex: ifindex as i32,
            sll_hatype: 0,
            sll_pkttype: 0,
            sll_halen: 0,
            sll_addr: [0; 8],
        };
        let rc = unsafe {
            libc::bind(
                fd,
                &sll as *const libc::sockaddr_ll as *const libc::sockaddr,
                std::mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t,
            )
        };
        if rc < 0 {
            let err = std::io::Error::last_os_error();
            unsafe { libc::close(fd) };
            return Err(format!("bind AF_PACKET to '{}': {err}", cfg.iface.trim()));
        }
        cfg.iface.trim().to_string()
    };

    // Receive timeout so the thread exits promptly on shutdown
    let tv = libc::timeval {
        tv_sec: 0,
        tv_usec: 250_000,
    };
    unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_RCVTIMEO,
            &tv as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::timeval>() as libc::socklen_t,
        );
    }

    let running = Arc::new(AtomicBool::new(true));
    let packets_seen = Arc::new(AtomicU64::new(0));
    let packets_matched = Arc::new(AtomicU64::new(0));
    let alerts_emitted = Arc::new(AtomicU64::new(0));
    let under_attack = Arc::new(AtomicBool::new(false));
    let current_pps = Arc::new(AtomicU64::new(0));
    let peak_pps = Arc::new(AtomicU64::new(0));
    let wave = Arc::new(std::sync::RwLock::new(FloodWaveSummary::default()));

    let r = Arc::clone(&running);
    let ps = Arc::clone(&packets_seen);
    let pm = Arc::clone(&packets_matched);
    let ae = Arc::clone(&alerts_emitted);
    let ua = Arc::clone(&under_attack);
    let cp = Arc::clone(&current_pps);
    let pp = Arc::clone(&peak_pps);
    let wv = Arc::clone(&wave);

    std::thread::Builder::new()
        .name("aa-af-packet".into())
        .spawn(move || {
            let mut buf = vec![0u8; 2048];
            let mut detector = PacketDetector::with_smokescreen(
                cfg.under_attack_pps,
                cfg.auto_agg_24_threshold,
            );
            let mut last_sync = Instant::now();
            info!(
                "AF_PACKET kernel sniffer started on {iface_label} interfaces (auto_ban={auto_ban}, ttl=24h, under_attack_pps={})",
                cfg.under_attack_pps
            );

            while r.load(Ordering::Relaxed) {
                let n = unsafe {
                    libc::recv(
                        fd,
                        buf.as_mut_ptr() as *mut libc::c_void,
                        buf.len(),
                        0,
                    )
                };
                let now = Instant::now();
                if now.duration_since(last_sync) >= Duration::from_millis(250) {
                    let fs = detector.flood_summary();
                    ua.store(fs.under_attack, Ordering::Relaxed);
                    cp.store(fs.current_pps, Ordering::Relaxed);
                    pp.store(fs.peak_pps, Ordering::Relaxed);
                    if let Ok(mut g) = wv.write() {
                        *g = fs;
                    }
                    last_sync = now;
                }
                if n <= 0 {
                    let err = std::io::Error::last_os_error();
                    if matches!(err.raw_os_error(), Some(libc::EAGAIN) | Some(libc::EINTR)) {
                        continue;
                    }
                    warn!("AF_PACKET recv error: {err}");
                    std::thread::sleep(Duration::from_millis(100));
                    continue;
                }
                ps.fetch_add(1, Ordering::Relaxed);
                let frame = &buf[..(n as usize).min(buf.len())];
                if let Some(pkt) = parse_packet(frame) {
                    if let Some(mut ev) = detector.inspect(&pkt, &engine, &sigdb, now) {
                        pm.fetch_add(1, Ordering::Relaxed);
                        ae.fetch_add(1, Ordering::Relaxed);
                        let mut banned_this_ev = false;
                        if engine.is_blocked_str(&ev.source_ip) {
                            ev.action = "dropped_by_nft".into();
                        } else if engine.is_learning_mode_active() {
                            ev.action = "learning_audit".into();
                        } else if auto_ban
                            && should_autoban_event(&ev)
                            && !engine.is_whitelisted_str(&ev.source_ip)
                        {
                            let reason = format!("{} ({})", ev.category, ev.target);
                            ev.action = "auto_banned_24h".into();
                            banned_this_ev = true;
                            engine.block_target_with_duration(
                                &ev.source_ip,
                                &reason,
                                1,
                                AUTO_BAN_SECS,
                            );
                            if let Some(cidr) = detector.check_subnet_agg_24(pkt.src_ip, now) {
                                if !engine.is_whitelisted_str(&cidr) {
                                    engine.block_target_with_duration(
                                        &cidr,
                                        "auto_agg_24_attack",
                                        1,
                                        AUTO_BAN_SECS,
                                    );
                                    detector.record_wave_event(true);
                                }
                            }
                        }
                        detector.record_wave_event(banned_this_ev);
                        engine.record_passive_event(ev);
                    }
                }
            }
            unsafe {
                libc::close(fd);
            }
            info!("AF_PACKET kernel sniffer stopped");
        })
        .map_err(|e| format!("spawn sniffer thread: {e}"))?;

    Ok(SnifferHandle {
        running,
        packets_seen,
        packets_matched,
        alerts_emitted,
        under_attack,
        current_pps,
        peak_pps,
        wave,
    })
}

#[cfg(target_os = "linux")]
pub fn start_kernel_sniffer(
    engine: Arc<Engine>,
    sigdb: SignatureDbHandle,
    auto_ban: bool,
) -> Result<SnifferHandle, String> {
    start_kernel_sniffer_with_config(
        engine,
        sigdb,
        SnifferConfig {
            auto_ban,
            ..Default::default()
        },
    )
}

#[cfg(not(target_os = "linux"))]
pub fn start_kernel_sniffer_with_config(
    _engine: Arc<Engine>,
    _sigdb: SignatureDbHandle,
    _cfg: SnifferConfig,
) -> Result<SnifferHandle, String> {
    Err("AF_PACKET kernel capture is Linux-only".into())
}

#[cfg(not(target_os = "linux"))]
pub fn start_kernel_sniffer(
    _engine: Arc<Engine>,
    _sigdb: SignatureDbHandle,
    _auto_ban: bool,
) -> Result<SnifferHandle, String> {
    Err("AF_PACKET kernel capture is Linux-only".into())
}
