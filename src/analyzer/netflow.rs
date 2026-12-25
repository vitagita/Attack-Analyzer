//! Pure-Rust zero-panic NetFlow v5, NetFlow v9, and IPFIX (RFC 7011) collector.
//! Supports exporter templates cached per `(exporter_ip, domain_id, template_id)`,
//! extracts `src_ip`, `dst_ip`, `src_port`, `dst_port`, `proto`, `tcp_flags`, `packets`, `bytes`,
//! `src_as`, and optional `src_country` IE (for world threat map correlation).

use chrono::Utc;
use rustc_hash::{FxHashMap, FxHashSet};
use serde::Serialize;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;
use tokio::sync::watch;
use tracing::info;

use crate::analyzer::{Engine, Event};

const MAX_TEMPLATES: usize = 512;
const MAX_TOP_TALKERS: usize = 1_024;
const MAX_FLOW_SCANS: usize = 8_192;
const FLOW_SCAN_THRESHOLD: usize = 15;
const FLOW_SCAN_WINDOW: Duration = Duration::from_secs(30);

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FlowRecord {
    pub version: u16,
    pub src_ip: IpAddr,
    pub dst_ip: IpAddr,
    pub src_port: u16,
    pub dst_port: u16,
    pub proto: u8,
    pub tcp_flags: u8,
    pub packets: u64,
    pub bytes: u64,
    pub src_as: u32,
    pub src_country: String,
}

#[derive(Debug, Clone)]
struct TemplateField {
    ie_id: u16,
    length: u16,
    enterprise: bool,
}

#[derive(Debug, Clone)]
struct FlowTemplate {
    fields: Vec<TemplateField>,
    record_len: usize,
}

/// Zero-panic stateful parser supporting NetFlow v5, NetFlow v9, and IPFIX (v10).
#[derive(Default)]
pub struct NetFlowParser {
    templates: FxHashMap<(IpAddr, u32, u16), FlowTemplate>,
}

impl NetFlowParser {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn parse_packet(&mut self, exporter: IpAddr, buf: &[u8]) -> (u16, Vec<FlowRecord>) {
        if buf.len() < 4 {
            return (0, Vec::new());
        }
        let version = u16::from_be_bytes([buf[0], buf[1]]);
        match version {
            5 => (5, parse_netflow_v5(buf)),
            9 => (9, self.parse_netflow_v9(exporter, buf)),
            10 => (10, self.parse_ipfix(exporter, buf)),
            _ => (version, Vec::new()),
        }
    }

    fn parse_netflow_v9(&mut self, exporter: IpAddr, buf: &[u8]) -> Vec<FlowRecord> {
        // Header: version(2) count(2) sys_uptime(4) unix_secs(4) seq(4) source_id(4) = 20B
        if buf.len() < 20 {
            return Vec::new();
        }
        let source_id = u32::from_be_bytes([buf[16], buf[17], buf[18], buf[19]]);
        let mut off = 20usize;
        let mut out = Vec::new();

        while off + 4 <= buf.len() {
            let flowset_id = u16::from_be_bytes([buf[off], buf[off + 1]]);
            let length = u16::from_be_bytes([buf[off + 2], buf[off + 3]]) as usize;
            if length < 4 || off + length > buf.len() {
                break;
            }
            let body = &buf[off + 4..off + length];
            off += length;

            if flowset_id == 0 {
                // Template FlowSet
                self.parse_template_set(exporter, source_id, body, false);
            } else if flowset_id >= 256 {
                if let Some(tpl) = self.templates.get(&(exporter, source_id, flowset_id)).cloned() {
                    parse_data_set(9, &tpl, body, &mut out);
                }
            }
        }
        out
    }

    fn parse_ipfix(&mut self, exporter: IpAddr, buf: &[u8]) -> Vec<FlowRecord> {
        // IPFIX Header: version(2) length(2) export_time(4) seq(4) obs_domain_id(4) = 16B
        if buf.len() < 16 {
            return Vec::new();
        }
        let msg_len = u16::from_be_bytes([buf[2], buf[3]]) as usize;
        let end = msg_len.min(buf.len());
        let domain_id = u32::from_be_bytes([buf[12], buf[13], buf[14], buf[15]]);
        let mut off = 16usize;
        let mut out = Vec::new();

        while off + 4 <= end {
            let set_id = u16::from_be_bytes([buf[off], buf[off + 1]]);
            let set_len = u16::from_be_bytes([buf[off + 2], buf[off + 3]]) as usize;
            if set_len < 4 || off + set_len > end {
                break;
            }
            let body = &buf[off + 4..off + set_len];
            off += set_len;

            if set_id == 2 {
                self.parse_template_set(exporter, domain_id, body, true);
            } else if set_id >= 256 {
                if let Some(tpl) = self.templates.get(&(exporter, domain_id, set_id)).cloned() {
                    parse_data_set(10, &tpl, body, &mut out);
                }
            }
        }
        out
    }

    fn parse_template_set(
        &mut self,
        exporter: IpAddr,
        domain_id: u32,
        body: &[u8],
        allow_enterprise: bool,
    ) {
        let mut off = 0usize;
        while off + 4 <= body.len() {
            let tpl_id = u16::from_be_bytes([body[off], body[off + 1]]);
            let field_count = u16::from_be_bytes([body[off + 2], body[off + 3]]) as usize;
            off += 4;
            if tpl_id < 256 || field_count == 0 || field_count > 128 {
                break;
            }
            let mut fields = Vec::with_capacity(field_count);
            let mut rec_len = 0usize;
            let mut ok = true;
            for _ in 0..field_count {
                if off + 4 > body.len() {
                    ok = false;
                    break;
                }
                let raw_ie = u16::from_be_bytes([body[off], body[off + 1]]);
                let flen = u16::from_be_bytes([body[off + 2], body[off + 3]]);
                off += 4;
                let enterprise = allow_enterprise && (raw_ie & 0x8000) != 0;
                let ie_id = if enterprise { raw_ie & 0x7fff } else { raw_ie };
                if enterprise {
                    if off + 4 > body.len() {
                        ok = false;
                        break;
                    }
                    off += 4; // skip PEN
                }
                if flen == 0 || flen == 0xffff {
                    ok = false;
                    break;
                }
                rec_len = rec_len.saturating_add(flen as usize);
                fields.push(TemplateField {
                    ie_id,
                    length: flen,
                    enterprise,
                });
            }
            if ok && rec_len > 0 {
                if self.templates.len() >= MAX_TEMPLATES {
                    self.templates.clear();
                }
                self.templates.insert(
                    (exporter, domain_id, tpl_id),
                    FlowTemplate {
                        fields,
                        record_len: rec_len,
                    },
                );
            }
        }
    }
}

/// Parses NetFlow v5 datagram (24-byte header + N * 48-byte records).
pub fn parse_netflow_v5(buf: &[u8]) -> Vec<FlowRecord> {
    if buf.len() < 24 {
        return Vec::new();
    }
    let count = u16::from_be_bytes([buf[2], buf[3]]) as usize;
    let max_records = ((buf.len() - 24) / 48).min(count).min(64);
    let mut out = Vec::with_capacity(max_records);

    for i in 0..max_records {
        let r = &buf[24 + i * 48..24 + (i + 1) * 48];
        let src_ip = IpAddr::V4(Ipv4Addr::new(r[0], r[1], r[2], r[3]));
        let dst_ip = IpAddr::V4(Ipv4Addr::new(r[4], r[5], r[6], r[7]));
        let packets = u32::from_be_bytes([r[16], r[17], r[18], r[19]]) as u64;
        let bytes = u32::from_be_bytes([r[20], r[21], r[22], r[23]]) as u64;
        let src_port = u16::from_be_bytes([r[32], r[33]]);
        let dst_port = u16::from_be_bytes([r[34], r[35]]);
        let tcp_flags = r[37];
        let proto = r[38];
        let src_as = u16::from_be_bytes([r[40], r[41]]) as u32;
        out.push(FlowRecord {
            version: 5,
            src_ip,
            dst_ip,
            src_port,
            dst_port,
            proto,
            tcp_flags,
            packets,
            bytes,
            src_as,
            src_country: String::new(),
        });
    }
    out
}

fn read_be_u64(bytes: &[u8]) -> u64 {
    let mut v = 0u64;
    for &b in bytes.iter().take(8) {
        v = (v << 8) | (b as u64);
    }
    v
}

fn parse_data_set(version: u16, tpl: &FlowTemplate, body: &[u8], out: &mut Vec<FlowRecord>) {
    let mut off = 0usize;
    while off + tpl.record_len <= body.len() && out.len() < 128 {
        let mut src_ip = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
        let mut dst_ip = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
        let mut src_port = 0u16;
        let mut dst_port = 0u16;
        let mut proto = 0u8;
        let mut tcp_flags = 0u8;
        let mut packets = 0u64;
        let mut bytes = 0u64;
        let mut src_as = 0u32;
        let mut src_country = String::new();

        for f in &tpl.fields {
            let fl = f.length as usize;
            let val = &body[off..off + fl];
            off += fl;

            if f.enterprise {
                // Common custom/enterprise IE carrying 2-letter ISO country code
                if fl == 2 && val.iter().all(|b| b.is_ascii_alphabetic()) {
                    if let Ok(cc) = std::str::from_utf8(val) {
                        src_country = cc.to_ascii_uppercase();
                    }
                }
                continue;
            }

            match f.ie_id {
                1 => bytes = read_be_u64(val),
                2 => packets = read_be_u64(val),
                4 => proto = val.first().copied().unwrap_or(0),
                6 => tcp_flags = val.first().copied().unwrap_or(0),
                7 => src_port = read_be_u64(val) as u16,
                8 if fl == 4 => src_ip = IpAddr::V4(Ipv4Addr::new(val[0], val[1], val[2], val[3])),
                11 => dst_port = read_be_u64(val) as u16,
                12 if fl == 4 => dst_ip = IpAddr::V4(Ipv4Addr::new(val[0], val[1], val[2], val[3])),
                16 => src_as = read_be_u64(val) as u32,
                27 if fl == 16 => {
                    if let Ok(b) = <[u8; 16]>::try_from(val) {
                        src_ip = IpAddr::V6(Ipv6Addr::from(b));
                    }
                }
                28 if fl == 16 => {
                    if let Ok(b) = <[u8; 16]>::try_from(val) {
                        dst_ip = IpAddr::V6(Ipv6Addr::from(b));
                    }
                }
                _ => {}
            }
        }
        out.push(FlowRecord {
            version,
            src_ip,
            dst_ip,
            src_port,
            dst_port,
            proto,
            tcp_flags,
            packets,
            bytes,
            src_as,
            src_country,
        });
    }
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct NetFlowStats {
    pub active: bool,
    pub bind_addr: String,
    pub flows_seen: u64,
    pub v5_flows: u64,
    pub v9_flows: u64,
    pub ipfix_flows: u64,
    pub bytes_seen: u64,
    pub packets_seen: u64,
    pub countries: Vec<(String, u64)>,
    pub top_talkers: Vec<(String, u64)>,
}

struct NetFlowStateInner {
    active: bool,
    bind_addr: String,
    flows_seen: u64,
    v5_flows: u64,
    v9_flows: u64,
    ipfix_flows: u64,
    bytes_seen: u64,
    packets_seen: u64,
    countries: FxHashMap<String, u64>,
    talkers: FxHashMap<String, u64>,
    scans: FxHashMap<IpAddr, (Instant, FxHashSet<u16>)>,
}

#[derive(Clone)]
pub struct NetFlowHandle(Arc<RwLock<NetFlowStateInner>>);

impl NetFlowHandle {
    pub fn inactive() -> Self {
        Self(Arc::new(RwLock::new(NetFlowStateInner {
            active: false,
            bind_addr: String::new(),
            flows_seen: 0,
            v5_flows: 0,
            v9_flows: 0,
            ipfix_flows: 0,
            bytes_seen: 0,
            packets_seen: 0,
            countries: FxHashMap::default(),
            talkers: FxHashMap::default(),
            scans: FxHashMap::default(),
        })))
    }

    pub fn stats(&self) -> NetFlowStats {
        let g = self.0.read().expect("netflow lock");
        let mut countries: Vec<(String, u64)> = g.countries.iter().map(|(k, &v)| (k.clone(), v)).collect();
        countries.sort_by(|a, b| b.1.cmp(&a.1));
        countries.truncate(20);
        let mut talkers: Vec<(String, u64)> = g.talkers.iter().map(|(k, &v)| (k.clone(), v)).collect();
        talkers.sort_by(|a, b| b.1.cmp(&a.1));
        talkers.truncate(15);
        NetFlowStats {
            active: g.active,
            bind_addr: g.bind_addr.clone(),
            flows_seen: g.flows_seen,
            v5_flows: g.v5_flows,
            v9_flows: g.v9_flows,
            ipfix_flows: g.ipfix_flows,
            bytes_seen: g.bytes_seen,
            packets_seen: g.packets_seen,
            countries,
            top_talkers: talkers,
        }
    }

    fn ingest(&self, rec: &FlowRecord, engine: &Engine, now: Instant) {
        let mut g = self.0.write().expect("netflow lock");
        g.flows_seen = g.flows_seen.saturating_add(1);
        g.bytes_seen = g.bytes_seen.saturating_add(rec.bytes);
        g.packets_seen = g.packets_seen.saturating_add(rec.packets);
        match rec.version {
            5 => g.v5_flows += 1,
            9 => g.v9_flows += 1,
            10 => g.ipfix_flows += 1,
            _ => {}
        }
        if !rec.src_country.is_empty() {
            *g.countries.entry(rec.src_country.clone()).or_insert(0) += rec.packets.max(1);
        }
        let src_str = rec.src_ip.to_string();
        if g.talkers.len() >= MAX_TOP_TALKERS && !g.talkers.contains_key(&src_str) {
            g.talkers.clear();
        }
        *g.talkers.entry(src_str.clone()).or_insert(0) += rec.bytes.max(rec.packets).max(1);

        if engine.is_whitelisted_str(&src_str) {
            return;
        }
        if g.scans.len() > MAX_FLOW_SCANS {
            g.scans.retain(|_, (t, _)| now.duration_since(*t) < FLOW_SCAN_WINDOW);
        }
        let (started, ports) = g
            .scans
            .entry(rec.src_ip)
            .or_insert_with(|| (now, FxHashSet::default()));
        if now.duration_since(*started) >= FLOW_SCAN_WINDOW {
            *started = now;
            ports.clear();
        }
        ports.insert(rec.dst_port);
        if ports.len() >= FLOW_SCAN_THRESHOLD {
            let distinct = ports.len();
            ports.clear();
            drop(g);
            engine.record_event(
                Event {
                    id: String::new(),
                    timestamp: Utc::now(),
                    layer: "netflow".into(),
                    category: "netflow_port_scan".into(),
                    severity: "medium".into(),
                    source_ip: src_str,
                    source_port: rec.src_port,
                    target: format!("proto{}/{}", rec.proto, rec.dst_port),
                    action: "flow_detect".into(),
                    details: format!(
                        "NetFlow v{} scan: {distinct} distinct dst ports in 30s (country={}, AS{})",
                        rec.version,
                        if rec.src_country.is_empty() { "?" } else { &rec.src_country },
                        rec.src_as
                    ),
                    payload_hex: String::new(),
                    user_agent: String::new(),
                },
                false,
            );
        }
    }
}

pub struct NetFlowCollector {
    pub handle: NetFlowHandle,
    shutdown_tx: watch::Sender<bool>,
}

impl NetFlowCollector {
    pub fn shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
    }
}

/// Spawns a UDP NetFlow v5/v9/IPFIX collector bound to `addr` (e.g. `0.0.0.0:2055`).
pub async fn start_netflow_collector(
    addr: &str,
    engine: Arc<Engine>,
    shared: Option<NetFlowHandle>,
) -> Result<NetFlowCollector, String> {
    let sock = UdpSocket::bind(addr)
        .await
        .map_err(|e| format!("netflow bind {addr}: {e}"))?;
    let local: SocketAddr = sock
        .local_addr()
        .map_err(|e| format!("netflow local_addr: {e}"))?;
    let handle = shared.unwrap_or_else(NetFlowHandle::inactive);
    {
        let mut g = handle.0.write().expect("netflow lock");
        g.active = true;
        if g.bind_addr.is_empty() {
            g.bind_addr = local.to_string();
        } else {
            g.bind_addr = format!("{}, {}", g.bind_addr, local);
        }
    }
    let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
    let h = handle.clone();
    info!("NetFlow v5/v9/IPFIX collector listening on {local}");

    tokio::spawn(async move {
        let mut buf = vec![0u8; 65_535];
        let mut parser = NetFlowParser::new();
        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }
                res = sock.recv_from(&mut buf) => {
                    let Ok((n, peer)) = res else { continue; };
                    let (_ver, recs) = parser.parse_packet(peer.ip(), &buf[..n]);
                    let now = Instant::now();
                    for rec in &recs {
                        h.ingest(rec, &engine, now);
                    }
                }
            }
        }
    });

    Ok(NetFlowCollector {
        handle,
        shutdown_tx,
    })
}
