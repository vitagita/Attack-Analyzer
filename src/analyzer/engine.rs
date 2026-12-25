use chrono::{DateTime, Duration as ChronoDuration, Utc};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};
use tokio::sync::mpsc;

use crate::analyzer::firewall::KernelFirewall;
use crate::analyzer::ipset::{
    canonicalize_ip, is_intrinsic_safe_ip, net_overlaps_intrinsic_safe, parse_target, IpSet,
    TargetAddr,
};

pub const DEFAULT_WHITELIST_CIDRS: &[&str] = &[
    "127.0.0.0/8",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
];

const STRIKE_TTL: Duration = Duration::from_secs(300);
const MAX_STRIKES: usize = 16_384;
const MAX_EVENTS: usize = 250;
const MAX_CRITICAL_INCIDENTS: usize = 250;

/// A single intercepted probe, scanner packet, CVE exploit attempt, or trap hit.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Event {
    pub id: String,
    pub timestamp: DateTime<Utc>,
    pub layer: String,
    pub category: String,
    pub severity: String,
    pub source_ip: String,
    #[serde(default, skip_serializing_if = "is_zero_u16")]
    pub source_port: u16,
    pub target: String,
    pub action: String,
    pub details: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub payload_hex: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub user_agent: String,
}

fn is_zero_u16(v: &u16) -> bool {
    *v == 0
}

/// Active blocked IP or CIDR subnet entry.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BlockedEntry {
    pub ip: String,
    pub reason: String,
    pub hits: u32,
    pub blocked_at: DateTime<Utc>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<DateTime<Utc>>,
    pub permanent: bool,
}

/// Delivery mode for Telegram attack notifications.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NotifyMode {
    /// Send immediately as its own message.
    Immediate,
    /// Group into a periodic digest summary.
    Digest,
    /// Do not send notifications.
    Off,
    /// Only meaningful for category overrides: fall back to the event's severity mode.
    Inherit,
}

impl NotifyMode {
    pub fn as_str(&self) -> &'static str {
        match self {
            NotifyMode::Immediate => "immediate",
            NotifyMode::Digest => "digest",
            NotifyMode::Off => "off",
            NotifyMode::Inherit => "inherit",
        }
    }

    fn no_inherit(self, fallback: NotifyMode) -> NotifyMode {
        if self == NotifyMode::Inherit {
            fallback
        } else {
            self
        }
    }
}

/// Per-severity and per-category Telegram notification routing policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TelegramNotifyPolicy {
    #[serde(default = "default_mode_immediate")]
    pub critical: NotifyMode,
    #[serde(default = "default_mode_immediate")]
    pub high: NotifyMode,
    #[serde(default = "default_mode_digest")]
    pub medium: NotifyMode,
    #[serde(default = "default_mode_off")]
    pub low: NotifyMode,
    /// Override for port/QUIC/SIP/DNS/UDP/active probe scanners.
    #[serde(default = "default_mode_digest")]
    pub scanners: NotifyMode,
    /// Override for CVE/SigDB/honeytoken/RCE/SQLi/web-trap exploits.
    #[serde(default = "default_mode_immediate")]
    pub exploits: NotifyMode,
    /// Override for password/login brute-force attempts.
    #[serde(default = "default_mode_digest")]
    pub bruteforce: NotifyMode,
    /// Policy for repeat hits from already-blocked IPs (`action == "dropped_by_nft"`).
    /// Defaults to `digest` so repeat drops are summarized hourly instead of spamming or disappearing.
    #[serde(default = "default_mode_digest")]
    pub dropped_by_nft: NotifyMode,
    /// Digest flush interval in minutes (1..=1440, default 60 = hourly).
    #[serde(default = "default_digest_interval_minutes")]
    pub digest_interval_minutes: u64,
    /// Legacy boolean kept for backwards-compatible JSON deserialization.
    #[serde(default)]
    pub ignore_already_blocked: bool,
}

fn default_mode_immediate() -> NotifyMode {
    NotifyMode::Immediate
}
fn default_mode_digest() -> NotifyMode {
    NotifyMode::Digest
}
fn default_mode_off() -> NotifyMode {
    NotifyMode::Off
}
fn default_digest_interval_minutes() -> u64 {
    60
}

impl Default for TelegramNotifyPolicy {
    fn default() -> Self {
        Self {
            critical: NotifyMode::Immediate,
            high: NotifyMode::Immediate,
            medium: NotifyMode::Digest,
            low: NotifyMode::Off,
            scanners: NotifyMode::Digest,
            exploits: NotifyMode::Immediate,
            bruteforce: NotifyMode::Digest,
            dropped_by_nft: NotifyMode::Digest,
            digest_interval_minutes: 60,
            ignore_already_blocked: false,
        }
    }
}

/// Classifies an event category into a high-level notification group for policy overrides.
pub fn classify_event_group(ev: &Event) -> Option<&'static str> {
    let cat = ev.category.to_ascii_lowercase();
    if cat.contains("brute") || cat.contains("auth_fail") || cat.contains("credential_stuff") {
        return Some("bruteforce");
    }
    let has_token = |tok: &str| {
        cat.split(|c: char| !c.is_ascii_alphanumeric())
            .any(|part| part == tok)
    };
    if cat.contains("honeytoken")
        || cat.contains("exploit")
        || cat.contains("webshell")
        || cat.contains("web_trap")
        || cat.contains("cmd_injection")
        || cat.contains("path_traversal")
        || cat.contains("jndi")
        || cat.contains("log4j")
        || cat.contains("deserial")
        || has_token("cve")
        || has_token("sqli")
        || has_token("rce")
        || has_token("lfi")
        || has_token("ssrf")
        || has_token("xxe")
        || has_token("ssti")
    {
        return Some("exploits");
    }
    if cat == "tcp_port_scan"
        || cat == "udp_port_scan"
        || cat == "quic_scanner_probe"
        || cat == "sip_scanner"
        || cat == "dns_scanner"
        || cat == "http_udp_scanner"
        || cat == "dpi_active_probe"
        || cat.contains("scan")
        || cat.contains("probe")
    {
        return Some("scanners");
    }
    None
}

impl TelegramNotifyPolicy {
    pub fn normalized(mut self) -> Self {
        self.critical = self.critical.no_inherit(NotifyMode::Immediate);
        self.high = self.high.no_inherit(NotifyMode::Immediate);
        self.medium = self.medium.no_inherit(NotifyMode::Digest);
        self.low = self.low.no_inherit(NotifyMode::Off);
        self.dropped_by_nft = self.dropped_by_nft.no_inherit(NotifyMode::Digest);
        self.digest_interval_minutes = self.digest_interval_minutes.clamp(1, 1440);
        self
    }

    pub fn resolve_mode(&self, ev: &Event) -> NotifyMode {
        if ev.action == "dropped_by_nft" {
            return self.dropped_by_nft.no_inherit(NotifyMode::Digest);
        }
        let sev_mode = match ev.severity.to_ascii_lowercase().as_str() {
            "critical" => self.critical,
            "high" => self.high,
            "medium" => self.medium,
            "low" => self.low,
            _ => self.low,
        }
        .no_inherit(NotifyMode::Off);

        let override_mode = match classify_event_group(ev) {
            Some("exploits") => self.exploits,
            Some("scanners") => self.scanners,
            Some("bruteforce") => self.bruteforce,
            _ => NotifyMode::Inherit,
        };
        if override_mode == NotifyMode::Inherit {
            sev_mode
        } else {
            override_mode
        }
    }
}

/// Live analyzer configuration.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Config {
    #[serde(default = "default_true")]
    pub enabled: bool,
    #[serde(default = "default_mimic")]
    pub udp_mimic_mode: String,
    #[serde(default = "default_true")]
    pub web_traps_enabled: bool,
    #[serde(default = "default_tarpit")]
    pub tarpit_delay_ms: u64,
    #[serde(default = "default_true")]
    pub auto_block: bool,
    #[serde(default = "default_threshold")]
    pub block_threshold: u32,
    #[serde(default = "default_duration_secs")]
    pub block_duration_seconds: u64,
    #[serde(default = "default_duration_mins")]
    pub block_duration_minutes: u64,
    #[serde(default = "default_true")]
    pub telegram_alerts: bool,
    #[serde(default = "default_honeytokens")]
    pub honeytoken_logins: Vec<String>,
    #[serde(default)]
    pub whitelist_cidrs: Vec<String>,
}

fn default_true() -> bool {
    true
}
fn default_mimic() -> String {
    "quic_h3".to_string()
}
fn default_tarpit() -> u64 {
    1200
}
fn default_threshold() -> u32 {
    3
}
fn default_duration_secs() -> u64 {
    86_400
}
fn default_duration_mins() -> u64 {
    1440
}
fn default_honeytokens() -> Vec<String> {
    vec![
        "root".into(),
        "admin_backup".into(),
        "support".into(),
        "test_vpn".into(),
        "superadmin_old".into(),
    ]
}

impl Default for Config {
    fn default() -> Self {
        Self {
            enabled: true,
            udp_mimic_mode: default_mimic(),
            web_traps_enabled: true,
            tarpit_delay_ms: default_tarpit(),
            auto_block: true,
            block_threshold: default_threshold(),
            block_duration_seconds: default_duration_secs(),
            block_duration_minutes: default_duration_mins(),
            telegram_alerts: true,
            honeytoken_logins: default_honeytokens(),
            whitelist_cidrs: DEFAULT_WHITELIST_CIDRS
                .iter()
                .map(|s| (*s).to_string())
                .collect(),
        }
    }
}

/// Construction options for `Engine`.
#[derive(Debug, Clone)]
pub struct EngineOptions {
    pub enable_kernel_firewall: bool,
    pub firewall_chain: String,
    pub firewall_table: String,
    pub whitelist_cidrs: Vec<String>,
}

impl Default for EngineOptions {
    fn default() -> Self {
        Self {
            enable_kernel_firewall: false,
            firewall_chain: "ATTACK_ANALYZER".to_string(),
            firewall_table: "attack_analyzer".to_string(),
            whitelist_cidrs: Vec::new(),
        }
    }
}

/// Aggregate counters returned in `Snapshot`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Stats {
    pub udp_probes: u64,
    pub web_traps: u64,
    pub honeytokens: u64,
    pub blocked_drops: u64,
    pub active_bans: u64,
    pub critical_incidents: u64,
}

/// Complete engine state snapshot for REST API and SSE updates.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Snapshot {
    pub config: Config,
    pub whitelist_cidrs: Vec<String>,
    pub trusted_ips_count: usize,
    pub stats: Stats,
    pub blocked_ips: Vec<BlockedEntry>,
    pub events: Vec<Event>,
    pub critical_incidents: Vec<Event>,
}

/// Result of a batch ban request.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BatchBlockResult {
    pub blocked: Vec<String>,
    pub skipped_whitelisted: Vec<String>,
    pub invalid: Vec<String>,
}

#[derive(Debug, Clone)]
struct StrikeEntry {
    hits: u32,
    last_seen: Instant,
    last_hit: Option<Instant>,
    last_reply: Option<Instant>,
}

struct EngineInner {
    cfg: Config,
    whitelist: IpSet,
    whitelist_strs: Vec<String>,
    trusted: IpSet,
    blocked_entries: HashMap<String, BlockedEntry>,
    blocked_set: IpSet,
    strikes: HashMap<String, StrikeEntry>,
    events: VecDeque<Event>,
    critical_incidents: VecDeque<Event>,
}

pub type PersistCallback = Arc<dyn Fn(Vec<BlockedEntry>) + Send + Sync>;
pub type EventCallback = Arc<dyn Fn(&Event) + Send + Sync>;

/// Live per-rule/category stats collected while Learning Mode is active.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LearningRuleStat {
    pub key: String,
    pub sample_target: String,
    pub hits: u64,
    pub unique_ips: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub nodes: Vec<String>,
}

#[derive(Debug, Default)]
struct LearningBucket {
    sample_target: String,
    hits: u64,
    ips: std::collections::HashSet<String>,
    nodes: std::collections::HashSet<String>,
}

fn extract_learning_node(ev: &Event) -> String {
    let d = ev.details.trim_start();
    if let Some(rest) = d.strip_prefix('[') {
        if let Some(end) = rest.find(']') {
            let tag = &rest[..end];
            if !tag.is_empty()
                && tag.len() <= 32
                && tag
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
            {
                return tag.to_string();
            }
        }
    }
    "server".to_string()
}

fn extract_learning_key(ev: &Event) -> String {
    if let Some(idx) = ev.details.find("SIG-") {
        let rest = &ev.details[idx..];
        let end = rest
            .find(|c: char| !c.is_ascii_alphanumeric() && c != '-' && c != '_')
            .unwrap_or(rest.len());
        if end > 4 {
            return rest[..end].to_string();
        }
    }
    ev.category.clone()
}

/// Multi-layer threat engine with O(1) IP/CIDR sets, batched nftables sync,
/// and dual-lane anti-Smokescreen event/alert protection.
pub struct Engine {
    inner: RwLock<EngineInner>,
    fw: KernelFirewall,
    has_blocked: AtomicBool,
    total_udp_probes: AtomicU64,
    total_web_traps: AtomicU64,
    total_honeytokens: AtomicU64,
    total_blocked_drops: AtomicU64,
    seq: AtomicU64,

    persist_hook: RwLock<Option<PersistCallback>>,
    event_hook: RwLock<Option<EventCallback>>,
    critical_alert_tx: RwLock<Option<mpsc::Sender<Event>>>,
    normal_alert_tx: RwLock<Option<mpsc::Sender<Event>>>,
    telegram_policy: RwLock<TelegramNotifyPolicy>,
    learning_mode_until: RwLock<Option<DateTime<Utc>>>,
    learning_stats: RwLock<HashMap<String, LearningBucket>>,
}

/// Enforces: 0 = permanent, otherwise >= 60s.
pub fn normalize_block_duration_seconds(sec: u64) -> u64 {
    if sec == 0 {
        0
    } else if sec < 60 {
        60
    } else {
        sec
    }
}

fn normalize_cidrs(raw: &[String]) -> (Vec<String>, IpSet) {
    let mut seen = HashMap::new();
    let mut out = Vec::new();
    let mut set = IpSet::new();

    let mut add = |s: &str| {
        if let Some(target) = parse_target(s) {
            let canon = match target {
                TargetAddr::Ip(ip) => {
                    let suffix = if ip.is_ipv4() { "/32" } else { "/128" };
                    format!("{ip}{suffix}")
                }
                TargetAddr::Net(n) => n.trunc().to_string(),
            };
            if seen.insert(canon.clone(), ()).is_none() {
                set.insert(target);
                out.push(canon);
            }
        }
    };

    for c in DEFAULT_WHITELIST_CIDRS {
        add(c);
    }
    for c in raw {
        add(c);
    }
    (out, set)
}

impl Engine {
    pub fn new(opts: EngineOptions) -> Arc<Self> {
        let mut cfg = Config::default();
        let (wl_strs, wl_set) = normalize_cidrs(&opts.whitelist_cidrs);
        cfg.whitelist_cidrs = wl_strs.clone();

        let fw = KernelFirewall::new(
            opts.enable_kernel_firewall,
            opts.firewall_chain,
            opts.firewall_table,
            wl_strs.clone(),
        );

        let engine = Arc::new(Self {
            inner: RwLock::new(EngineInner {
                cfg,
                whitelist: wl_set,
                whitelist_strs: wl_strs,
                trusted: IpSet::new(),
                blocked_entries: HashMap::new(),
                blocked_set: IpSet::new(),
                strikes: HashMap::new(),
                events: VecDeque::with_capacity(MAX_EVENTS),
                critical_incidents: VecDeque::with_capacity(MAX_CRITICAL_INCIDENTS),
            }),
            fw,
            has_blocked: AtomicBool::new(false),
            total_udp_probes: AtomicU64::new(0),
            total_web_traps: AtomicU64::new(0),
            total_honeytokens: AtomicU64::new(0),
            total_blocked_drops: AtomicU64::new(0),
            seq: AtomicU64::new(0),
            persist_hook: RwLock::new(None),
            event_hook: RwLock::new(None),
            critical_alert_tx: RwLock::new(None),
            normal_alert_tx: RwLock::new(None),
            telegram_policy: RwLock::new(TelegramNotifyPolicy::default()),
            learning_mode_until: RwLock::new(None),
            learning_stats: RwLock::new(HashMap::new()),
        });

        // Start background expiry reaper if inside a Tokio runtime
        if tokio::runtime::Handle::try_current().is_ok() {
            let weak = Arc::downgrade(&engine);
            tokio::spawn(async move {
                let mut ticker = tokio::time::interval(Duration::from_secs(5));
                ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
                loop {
                    ticker.tick().await;
                    let Some(eng) = weak.upgrade() else {
                        break;
                    };
                    eng.reap_expired(Utc::now(), Instant::now());
                }
            });
        }

        engine
    }

    pub fn firewall_enabled(&self) -> bool {
        self.fw.is_enabled()
    }

    pub fn nft_drop_counters(&self) -> (u64, u64) {
        self.fw.drop_counters()
    }

    pub fn set_persist_hook(&self, cb: PersistCallback) {
        *self.persist_hook.write().unwrap() = Some(cb);
    }

    pub fn set_event_hook(&self, cb: EventCallback) {
        *self.event_hook.write().unwrap() = Some(cb);
    }

    /// Configures dual-lane alert channels so DDoS noise can never starve critical exploit alerts.
    pub fn set_alert_channels(
        &self,
        critical_tx: mpsc::Sender<Event>,
        normal_tx: mpsc::Sender<Event>,
    ) {
        *self.critical_alert_tx.write().unwrap() = Some(critical_tx);
        *self.normal_alert_tx.write().unwrap() = Some(normal_tx);
    }

    pub fn config(&self) -> Config {
        self.inner.read().unwrap().cfg.clone()
    }

    pub fn telegram_policy(&self) -> TelegramNotifyPolicy {
        self.telegram_policy.read().unwrap().clone()
    }

    pub fn set_telegram_policy(&self, policy: TelegramNotifyPolicy) -> TelegramNotifyPolicy {
        let norm = policy.normalized();
        *self.telegram_policy.write().unwrap() = norm.clone();
        norm
    }

    pub fn set_learning_mode_until(&self, until: Option<DateTime<Utc>>) {
        *self.learning_mode_until.write().unwrap() = until;
    }

    pub fn learning_mode_until(&self) -> Option<DateTime<Utc>> {
        *self.learning_mode_until.read().unwrap()
    }

    pub fn is_learning_mode_active(&self) -> bool {
        self.learning_mode_until()
            .map(|u| Utc::now() < u)
            .unwrap_or(false)
    }

    pub fn learning_stats_snapshot(&self) -> Vec<LearningRuleStat> {
        let mut list: Vec<LearningRuleStat> = self
            .learning_stats
            .read()
            .unwrap()
            .iter()
            .map(|(k, b)| {
                let mut nodes: Vec<String> = b.nodes.iter().cloned().collect();
                nodes.sort();
                LearningRuleStat {
                    key: k.clone(),
                    sample_target: b.sample_target.clone(),
                    hits: b.hits,
                    unique_ips: b.ips.len() as u64,
                    nodes,
                }
            })
            .collect();
        list.sort_by(|a, b| b.unique_ips.cmp(&a.unique_ips).then_with(|| b.hits.cmp(&a.hits)));
        list.truncate(100);
        list
    }

    pub fn clear_learning_stats(&self) {
        self.learning_stats.write().unwrap().clear();
    }

    fn is_whitelisted_target_locked(inner: &EngineInner, target: TargetAddr) -> bool {
        match target {
            TargetAddr::Ip(ip) => {
                is_intrinsic_safe_ip(ip)
                    || inner.whitelist.contains_ip(ip)
                    || inner.trusted.contains_ip(ip)
            }
            TargetAddr::Net(net) => {
                net_overlaps_intrinsic_safe(net)
                    || inner.whitelist.overlaps_target(target)
                    || inner.trusted.overlaps_target(target)
            }
        }
    }

    pub fn is_whitelisted_ip(&self, ip: IpAddr) -> bool {
        let ip = canonicalize_ip(ip);
        if is_intrinsic_safe_ip(ip) {
            return true;
        }
        let inner = self.inner.read().unwrap();
        inner.whitelist.contains_ip(ip) || inner.trusted.contains_ip(ip)
    }

    pub fn is_whitelisted_str(&self, raw: &str) -> bool {
        let Some(target) = parse_target(raw) else {
            return true;
        };
        let inner = self.inner.read().unwrap();
        Self::is_whitelisted_target_locked(&inner, target)
    }

    /// Updates live config, refreshes whitelist CIDRs, and automatically unblocks any newly whitelisted targets.
    pub fn update_config(&self, mut cfg: Config) -> Config {
        if cfg.udp_mimic_mode.trim().is_empty() {
            cfg.udp_mimic_mode = "quic_h3".to_string();
        }
        if cfg.block_threshold == 0 {
            cfg.block_threshold = 3;
        }
        cfg.block_duration_seconds = normalize_block_duration_seconds(cfg.block_duration_seconds);
        cfg.block_duration_minutes = cfg.block_duration_seconds / 60;
        if cfg.tarpit_delay_ms > 10_000 {
            cfg.tarpit_delay_ms = 10_000;
        }
        let (wl_strs, wl_set) = normalize_cidrs(&cfg.whitelist_cidrs);
        cfg.whitelist_cidrs = wl_strs.clone();

        let (to_unblock, persist_snap) = {
            let mut inner = self.inner.write().unwrap();
            inner.cfg = cfg.clone();
            inner.whitelist_strs = wl_strs.clone();
            inner.whitelist = wl_set;
            let removed = self.prune_whitelisted_bans_locked(&mut inner);
            let snap = if !removed.is_empty() {
                Some(Self::active_blocked_locked(&inner, Utc::now()))
            } else {
                None
            };
            (removed, snap)
        };

        self.fw.sync_whitelist(wl_strs);
        for (target_str, is_v4) in to_unblock {
            self.fw.enqueue_unban(target_str, is_v4);
        }
        if let Some(snap) = persist_snap {
            self.notify_persist(snap);
        }
        cfg
    }

    /// Replaces dynamic trusted infrastructure IPs/CIDRs and immediately unblocks matching bans.
    pub fn set_trusted_ips(&self, ips: &[String]) {
        let mut next = IpSet::new();
        for raw in ips {
            let s = raw.trim();
            if s.is_empty() {
                continue;
            }
            // Strip optional :port (IPv4)
            let candidate = if let Ok(sa) = s.parse::<std::net::SocketAddr>() {
                sa.ip().to_string()
            } else {
                s.to_string()
            };
            if let Some(t) = parse_target(&candidate) {
                next.insert(t);
            }
        }

        let (to_unblock, persist_snap) = {
            let mut inner = self.inner.write().unwrap();
            inner.trusted = next;
            let removed = self.prune_whitelisted_bans_locked(&mut inner);
            let snap = if !removed.is_empty() {
                Some(Self::active_blocked_locked(&inner, Utc::now()))
            } else {
                None
            };
            (removed, snap)
        };

        for (target_str, is_v4) in to_unblock {
            self.fw.enqueue_unban(target_str, is_v4);
        }
        if let Some(snap) = persist_snap {
            self.notify_persist(snap);
        }
    }

    fn prune_whitelisted_bans_locked(&self, inner: &mut EngineInner) -> Vec<(String, bool)> {
        let mut to_remove = Vec::new();
        for key in inner.blocked_entries.keys() {
            if let Some(target) = parse_target(key) {
                if Self::is_whitelisted_target_locked(inner, target) {
                    to_remove.push((key.clone(), target));
                }
            }
        }
        let mut fw_removed = Vec::with_capacity(to_remove.len());
        for (key, target) in to_remove {
            inner.blocked_entries.remove(&key);
            inner.blocked_set.remove(target);
            inner.strikes.remove(&key);
            fw_removed.push((key, target.is_ipv4()));
        }
        self.has_blocked
            .store(!inner.blocked_entries.is_empty(), Ordering::Relaxed);
        fw_removed
    }

    /// Restores persisted blocked IPs/CIDRs on startup, skipping expired or whitelisted entries.
    pub fn restore_blocked(&self, list: Vec<BlockedEntry>) {
        let now = Utc::now();
        let mut fw_bans = Vec::new();
        {
            let mut inner = self.inner.write().unwrap();
            for entry in list {
                let Some(target) = parse_target(&entry.ip) else {
                    continue;
                };
                if Self::is_whitelisted_target_locked(&inner, target) {
                    continue;
                }
                if !entry.permanent {
                    if let Some(exp) = entry.expires_at {
                        if now >= exp {
                            continue;
                        }
                    }
                }
                let canon = target.canonical_string();
                let rem_secs = if entry.permanent {
                    0
                } else {
                    entry
                        .expires_at
                        .map(|exp| (exp - now).num_seconds().max(60) as u64)
                        .unwrap_or(0)
                };
                let mut cp = entry;
                cp.ip = canon.clone();
                inner.blocked_entries.insert(canon.clone(), cp);
                inner.blocked_set.insert(target);
                fw_bans.push((canon, target.is_ipv4(), rem_secs));
            }
            self.has_blocked
                .store(!inner.blocked_entries.is_empty(), Ordering::Relaxed);
        }
        for (t, is_v4, secs) in fw_bans {
            self.fw.enqueue_ban(t, is_v4, secs);
        }
    }

    /// Fast O(1) IP check against single-IP HashSet + CIDR list.
    pub fn is_blocked_ip(&self, ip: IpAddr) -> bool {
        if !self.has_blocked.load(Ordering::Relaxed) {
            return false;
        }
        let ip = canonicalize_ip(ip);
        let now = Utc::now();
        let expired_key = {
            let inner = self.inner.read().unwrap();
            if !inner.blocked_set.contains_ip(ip) {
                return false;
            }
            // Check expiration on exact IP match first
            let ip_key = ip.to_string();
            if let Some(entry) = inner.blocked_entries.get(&ip_key) {
                if !entry.permanent && entry.expires_at.map(|e| now >= e).unwrap_or(false) {
                    Some(ip_key)
                } else {
                    self.total_blocked_drops.fetch_add(1, Ordering::Relaxed);
                    return true;
                }
            } else {
                // Matched via a CIDR subnet entry
                let mut active = false;
                let mut exp_cidr = None;
                for (k, entry) in &inner.blocked_entries {
                    if let Some(TargetAddr::Net(net)) = parse_target(k) {
                        if net.contains(&ip) {
                            if !entry.permanent
                                && entry.expires_at.map(|e| now >= e).unwrap_or(false)
                            {
                                exp_cidr = Some(k.clone());
                            } else {
                                active = true;
                                break;
                            }
                        }
                    }
                }
                if active {
                    self.total_blocked_drops.fetch_add(1, Ordering::Relaxed);
                    return true;
                }
                exp_cidr
            }
        };

        if let Some(k) = expired_key {
            self.unblock_target(&k);
        }
        false
    }

    pub fn is_blocked_str(&self, raw: &str) -> bool {
        if !self.has_blocked.load(Ordering::Relaxed) {
            return false;
        }
        match parse_target(raw) {
            Some(TargetAddr::Ip(ip)) => self.is_blocked_ip(ip),
            Some(TargetAddr::Net(net)) => {
                let key = net.trunc().to_string();
                let now = Utc::now();
                let inner = self.inner.read().unwrap();
                if let Some(entry) = inner.blocked_entries.get(&key) {
                    if !entry.permanent && entry.expires_at.map(|e| now >= e).unwrap_or(false) {
                        drop(inner);
                        self.unblock_target(&key);
                        return false;
                    }
                    return true;
                }
                false
            }
            None => false,
        }
    }

    pub fn is_permanent_blocked_str(&self, raw: &str) -> bool {
        if !self.has_blocked.load(Ordering::Relaxed) {
            return false;
        }
        let Some(target) = parse_target(raw) else {
            return false;
        };
        let canon = target.canonical_string();
        let inner = self.inner.read().unwrap();
        inner
            .blocked_entries
            .get(&canon)
            .map(|e| e.permanent)
            .unwrap_or(false)
    }

    /// Blocks a single IP or CIDR subnet using configured default duration.
    pub fn block_target(&self, raw: &str, reason: &str, hits: u32) -> bool {
        let sec = self.inner.read().unwrap().cfg.block_duration_seconds;
        self.block_target_with_duration(raw, reason, hits, sec)
    }

    /// Blocks a single IP or CIDR subnet for `duration_sec` (0 = permanent, otherwise >= 60s).
    pub fn block_target_with_duration(
        &self,
        raw: &str,
        reason: &str,
        hits: u32,
        duration_sec: u64,
    ) -> bool {
        let Some(target) = parse_target(raw) else {
            return false;
        };
        let duration_sec = normalize_block_duration_seconds(duration_sec);
        let now = Utc::now();
        let canon = target.canonical_string();

        let (persist_snap, enqueue_fw, overlapped_removed) = {
            let mut inner = self.inner.write().unwrap();
            if Self::is_whitelisted_target_locked(&inner, target) {
                return false;
            }
            // If inserting a CIDR subnet, remove any narrower IPs/subnets already contained in it
            // so nftables interval sets never reject the batch with "interval overlaps".
            let mut overlapped: Vec<(String, bool)> = Vec::new();
            if let TargetAddr::Net(new_net) = target {
                let to_drop: Vec<(String, TargetAddr)> = inner
                    .blocked_entries
                    .keys()
                    .filter(|k| *k != &canon)
                    .filter_map(|k| {
                        let t = parse_target(k)?;
                        let contained = match t {
                            TargetAddr::Ip(ip) => new_net.contains(&ip),
                            TargetAddr::Net(sub) => new_net.contains(&sub),
                        };
                        if contained {
                            Some((k.clone(), t))
                        } else {
                            None
                        }
                    })
                    .collect();
                for (k, t) in to_drop {
                    inner.blocked_entries.remove(&k);
                    inner.blocked_set.remove(t);
                    overlapped.push((k, t.is_ipv4()));
                }
            }
            let new_expires = if duration_sec > 0 {
                Some(now + ChronoDuration::seconds(duration_sec as i64))
            } else {
                None
            };
            let mut should_enqueue = true;
            let entry = if let Some(existing) = inner.blocked_entries.get(&canon) {
                if existing.permanent && duration_sec > 0 {
                    should_enqueue = false;
                    let mut kept = existing.clone();
                    kept.hits = kept.hits.max(hits);
                    kept
                } else if !existing.permanent && duration_sec > 0 {
                    if let (Some(ex), Some(nx)) = (existing.expires_at, new_expires) {
                        if ex > nx {
                            should_enqueue = false;
                            let mut kept = existing.clone();
                            kept.hits = kept.hits.max(hits);
                            kept
                        } else {
                            BlockedEntry {
                                ip: canon.clone(),
                                reason: reason.to_string(),
                                hits: existing.hits.max(hits.max(1)),
                                blocked_at: now,
                                expires_at: new_expires,
                                permanent: false,
                            }
                        }
                    } else {
                        BlockedEntry {
                            ip: canon.clone(),
                            reason: reason.to_string(),
                            hits: existing.hits.max(hits.max(1)),
                            blocked_at: now,
                            expires_at: new_expires,
                            permanent: false,
                        }
                    }
                } else {
                    BlockedEntry {
                        ip: canon.clone(),
                        reason: reason.to_string(),
                        hits: existing.hits.max(hits.max(1)),
                        blocked_at: now,
                        expires_at: new_expires,
                        permanent: duration_sec == 0,
                    }
                }
            } else {
                BlockedEntry {
                    ip: canon.clone(),
                    reason: reason.to_string(),
                    hits: hits.max(1),
                    blocked_at: now,
                    expires_at: new_expires,
                    permanent: duration_sec == 0,
                }
            };
            inner.blocked_entries.insert(canon.clone(), entry);
            inner.blocked_set.insert(target);
            self.has_blocked.store(true, Ordering::Relaxed);
            (Self::active_blocked_locked(&inner, now), should_enqueue, overlapped)
        };

        for (old_k, old_v4) in overlapped_removed {
            self.fw.enqueue_unban(old_k, old_v4);
        }
        if enqueue_fw {
            self.fw.enqueue_ban(canon, target.is_ipv4(), duration_sec);
        }
        self.notify_persist(persist_snap);
        true
    }

    /// Blocks a list of IPs/CIDRs in a single lock acquisition and single state persistence write.
    pub fn block_batch(
        &self,
        targets: &[String],
        reason: &str,
        duration_sec: u64,
    ) -> BatchBlockResult {
        let duration_sec = normalize_block_duration_seconds(duration_sec);
        let now = Utc::now();
        let mut res = BatchBlockResult {
            blocked: Vec::new(),
            skipped_whitelisted: Vec::new(),
            invalid: Vec::new(),
        };
        let mut fw_bans = Vec::new();

        let persist_snap = {
            let mut inner = self.inner.write().unwrap();
            for raw in targets {
                let trimmed = raw.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let Some(target) = parse_target(trimmed) else {
                    res.invalid.push(trimmed.to_string());
                    continue;
                };
                if Self::is_whitelisted_target_locked(&inner, target) {
                    res.skipped_whitelisted.push(target.canonical_string());
                    continue;
                }
                let canon = target.canonical_string();
                let entry = BlockedEntry {
                    ip: canon.clone(),
                    reason: reason.to_string(),
                    hits: 1,
                    blocked_at: now,
                    expires_at: if duration_sec > 0 {
                        Some(now + ChronoDuration::seconds(duration_sec as i64))
                    } else {
                        None
                    },
                    permanent: duration_sec == 0,
                };
                inner.blocked_entries.insert(canon.clone(), entry);
                inner.blocked_set.insert(target);
                res.blocked.push(canon.clone());
                fw_bans.push((canon, target.is_ipv4()));
            }
            self.has_blocked
                .store(!inner.blocked_entries.is_empty(), Ordering::Relaxed);
            if !fw_bans.is_empty() {
                Some(Self::active_blocked_locked(&inner, now))
            } else {
                None
            }
        };

        for (canon, is_v4) in fw_bans {
            self.fw.enqueue_ban(canon, is_v4, duration_sec);
        }
        if let Some(snap) = persist_snap {
            self.notify_persist(snap);
        }
        res
    }

    pub fn unblock_target(&self, raw: &str) {
        let trimmed = raw.trim();
        let target_opt = parse_target(trimmed);
        let canon = target_opt
            .map(|t| t.canonical_string())
            .unwrap_or_else(|| trimmed.to_string());

        let (fw_is_v4, persist_snap) = {
            let mut inner = self.inner.write().unwrap();
            inner.blocked_entries.remove(&canon);
            inner.blocked_entries.remove(trimmed);
            inner.strikes.remove(&canon);
            inner.strikes.remove(trimmed);
            if let Some(t) = target_opt {
                inner.blocked_set.remove(t);
            }
            self.has_blocked
                .store(!inner.blocked_entries.is_empty(), Ordering::Relaxed);
            let snap = Self::active_blocked_locked(&inner, Utc::now());
            (target_opt.map(|t| t.is_ipv4()), snap)
        };

        if let Some(is_v4) = fw_is_v4 {
            self.fw.enqueue_unban(canon, is_v4);
        }
        self.notify_persist(persist_snap);
    }

    pub fn clear_events(&self) {
        let mut inner = self.inner.write().unwrap();
        inner.events.clear();
        inner.critical_incidents.clear();
        inner.strikes.clear();
    }

    /// Checks/updates UDP rate-limit timers for a source IP (`should_log`, `should_reply`).
    pub(crate) fn check_udp_rate_limits(&self, src_ip: &str, wants_reply: bool) -> (bool, bool) {
        let now = Instant::now();
        let mut inner = self.inner.write().unwrap();
        let st = Self::ensure_strike_locked(&mut inner.strikes, src_ip, now);
        let should_log = st
            .last_hit
            .map(|t| now.duration_since(t) >= Duration::from_millis(1500))
            .unwrap_or(true);
        let mut should_reply = wants_reply;
        if should_reply {
            if st
                .last_reply
                .map(|t| now.duration_since(t) < Duration::from_secs(2))
                .unwrap_or(false)
            {
                should_reply = false;
            } else {
                st.last_reply = Some(now);
            }
        }
        (should_log, should_reply)
    }

    pub(crate) fn inc_udp_probe_counter(&self) {
        self.total_udp_probes.fetch_add(1, Ordering::Relaxed);
    }

    fn ensure_strike_locked<'a>(
        strikes: &'a mut HashMap<String, StrikeEntry>,
        ip: &str,
        now: Instant,
    ) -> &'a mut StrikeEntry {
        if strikes.contains_key(ip) {
            let st = strikes.get_mut(ip).unwrap();
            st.last_seen = now;
            return st;
        }
        if strikes.len() >= MAX_STRIKES {
            strikes.retain(|_, st| now.duration_since(st.last_seen) <= STRIKE_TTL);
            if strikes.len() >= MAX_STRIKES {
                if let Some(oldest_key) = strikes
                    .iter()
                    .min_by_key(|(_, st)| st.last_seen)
                    .map(|(k, _)| k.clone())
                {
                    strikes.remove(&oldest_key);
                }
            }
        }
        strikes.entry(ip.to_string()).or_insert(StrikeEntry {
            hits: 0,
            last_seen: now,
            last_hit: None,
            last_reply: None,
        })
    }

    /// Records a passive telemetry/audit event without incrementing strike counters or auto-banning.
    pub fn record_passive_event(&self, mut ev: Event) {
        let id_num = self.seq.fetch_add(1, Ordering::Relaxed) + 1;
        let now_utc = Utc::now();
        if ev.id.is_empty() {
            ev.id = format!("atk_{}_{}", now_utc.format("%H%M%S"), id_num);
        }
        ev.timestamp = now_utc;
        let is_critical = ev.severity == "critical";
        {
            let mut inner = self.inner.write().unwrap();
            inner.events.push_front(ev.clone());
            while inner.events.len() > MAX_EVENTS {
                inner.events.pop_back();
            }
            if is_critical {
                inner.critical_incidents.push_front(ev.clone());
                while inner.critical_incidents.len() > MAX_CRITICAL_INCIDENTS {
                    inner.critical_incidents.pop_back();
                }
            }
        }
        if let Some(cb) = self.event_hook.read().unwrap().clone() {
            cb(&ev);
        }
    }

    /// Records an attack event, evaluates auto-ban policy, updates protected critical incident lane,
    /// and dispatches alerts & event hooks non-blockingly.
    pub fn record_event(&self, mut ev: Event, instant_ban: bool) -> Event {
        let id_num = self.seq.fetch_add(1, Ordering::Relaxed) + 1;
        let now_utc = Utc::now();
        let now_inst = Instant::now();
        if ev.id.is_empty() {
            ev.id = format!("atk_{}_{}", now_utc.format("%H%M%S"), id_num);
        }
        ev.timestamp = now_utc;

        match ev.layer.as_str() {
            "udp" | "udp_sniff" => {
                self.total_udp_probes.fetch_add(1, Ordering::Relaxed);
            }
            "auth" => {
                self.total_honeytokens.fetch_add(1, Ordering::Relaxed);
            }
            "http" | "http_sniff" | "https_mirror" | "external" => {
                if ev.category.contains("honeytoken") {
                    self.total_honeytokens.fetch_add(1, Ordering::Relaxed);
                } else {
                    self.total_web_traps.fetch_add(1, Ordering::Relaxed);
                }
            }
            _ => {}
        }

        let mut fw_ban: Option<(String, bool, u64)> = None;
        let mut persist_snap: Option<Vec<BlockedEntry>> = None;
        let tg_policy = self.telegram_policy();
        let telegram_enabled;
        let is_critical = ev.severity == "critical";

        {
            let mut inner = self.inner.write().unwrap();
            let auto_block = inner.cfg.auto_block;
            let base_threshold = inner.cfg.block_threshold;
            let ban_secs = normalize_block_duration_seconds(inner.cfg.block_duration_seconds);
            telegram_enabled = inner.cfg.telegram_alerts;

            let ip_str = ev.source_ip.trim().to_string();
            let learning_active = self.is_learning_mode_active();
            let is_non_ban_action = ev.action == "dropped_by_nft"
                || ev.action == "audit_only"
                || ev.action == "whitelist_skipped"
                || ev.action == "learning_audit";
            if learning_active && !is_non_ban_action {
                ev.action = "learning_audit".into();
            }
            if learning_active {
                let key = extract_learning_key(&ev);
                let node = extract_learning_node(&ev);
                let mut lstats = self.learning_stats.write().unwrap();
                if lstats.len() < 256 || lstats.contains_key(&key) {
                    let b = lstats.entry(key).or_insert_with(|| LearningBucket {
                        sample_target: ev.target.chars().take(120).collect(),
                        hits: 0,
                        ips: std::collections::HashSet::new(),
                        nodes: std::collections::HashSet::new(),
                    });
                    b.hits = b.hits.saturating_add(1);
                    if !ip_str.is_empty() && b.ips.len() < 128 {
                        b.ips.insert(ip_str.clone());
                    }
                    if b.nodes.len() < 64 {
                        b.nodes.insert(node);
                    }
                }
            }
            if !ip_str.is_empty() && !is_non_ban_action && !learning_active {
                let hits = {
                    let st = Self::ensure_strike_locked(&mut inner.strikes, &ip_str, now_inst);
                    st.hits = st.hits.saturating_add(1);
                    st.last_hit = Some(now_inst);
                    st.hits
                };

                let mut threshold = base_threshold;
                if ev.category == "password_bruteforce" && threshold < 5 {
                    threshold = 5;
                }

                if let Some(target) = parse_target(&ip_str) {
                    let whitelisted = Self::is_whitelisted_target_locked(&inner, target);
                        if auto_block && !whitelisted && (instant_ban || hits >= threshold) {
                            let canon = target.canonical_string();
                            let new_expires = if ban_secs > 0 {
                                Some(now_utc + ChronoDuration::seconds(ban_secs as i64))
                            } else {
                                None
                            };
                            let (entry, enqueue_fw) =
                                if let Some(existing) = inner.blocked_entries.get(&canon) {
                                    if existing.permanent && ban_secs > 0 {
                                        let mut kept = existing.clone();
                                        kept.hits = kept.hits.saturating_add(1);
                                        (kept, false)
                                    } else if !existing.permanent && ban_secs > 0 {
                                        if existing
                                            .expires_at
                                            .zip(new_expires)
                                            .map(|(ex, nx)| ex > nx)
                                            .unwrap_or(false)
                                        {
                                            let mut kept = existing.clone();
                                            kept.hits = kept.hits.saturating_add(1);
                                            (kept, false)
                                        } else {
                                            (
                                                BlockedEntry {
                                                    ip: canon.clone(),
                                                    reason: format!("{}: {}", ev.category, ev.details),
                                                    hits: existing.hits.max(hits),
                                                    blocked_at: now_utc,
                                                    expires_at: new_expires,
                                                    permanent: false,
                                                },
                                                true,
                                            )
                                        }
                                    } else {
                                        (
                                            BlockedEntry {
                                                ip: canon.clone(),
                                                reason: format!("{}: {}", ev.category, ev.details),
                                                hits: existing.hits.max(hits),
                                                blocked_at: now_utc,
                                                expires_at: new_expires,
                                                permanent: ban_secs == 0,
                                            },
                                            true,
                                        )
                                    }
                                } else {
                                    (
                                        BlockedEntry {
                                            ip: canon.clone(),
                                            reason: format!("{}: {}", ev.category, ev.details),
                                            hits,
                                            blocked_at: now_utc,
                                            expires_at: new_expires,
                                            permanent: ban_secs == 0,
                                        },
                                        true,
                                    )
                                };
                            inner.blocked_entries.insert(canon.clone(), entry);
                            inner.blocked_set.insert(target);
                            self.has_blocked.store(true, Ordering::Relaxed);
                            if enqueue_fw {
                                ev.action = format!("{} + auto_blocked_ip", ev.action);
                                fw_ban = Some((canon, target.is_ipv4(), ban_secs));
                            } else {
                                ev.action = "dropped_by_nft".into();
                            }
                            persist_snap = Some(Self::active_blocked_locked(&inner, now_utc));
                        }
                }
            }

            inner.events.push_back(ev.clone());
            while inner.events.len() > MAX_EVENTS {
                inner.events.pop_front();
            }

            if is_critical {
                inner.critical_incidents.push_back(ev.clone());
                while inner.critical_incidents.len() > MAX_CRITICAL_INCIDENTS {
                    inner.critical_incidents.pop_front();
                }
            }
        }

        if let Some((canon, is_v4, secs)) = fw_ban {
            self.fw.enqueue_ban(canon, is_v4, secs);
        }
        if let Some(snap) = persist_snap {
            self.notify_persist(snap);
        }
        if let Some(cb) = self.event_hook.read().unwrap().clone() {
            cb(&ev);
        }
        if telegram_enabled && tg_policy.resolve_mode(&ev) != NotifyMode::Off {
            if is_critical {
                if let Some(tx) = self.critical_alert_tx.read().unwrap().as_ref() {
                    let _ = tx.try_send(ev.clone());
                }
            } else if let Some(tx) = self.normal_alert_tx.read().unwrap().as_ref() {
                let _ = tx.try_send(ev.clone());
            }
        }

        ev
    }

    pub fn reap_expired(&self, now_utc: DateTime<Utc>, now_inst: Instant) {
        let (expired_fw, persist_snap) = {
            let mut inner = self.inner.write().unwrap();
            let mut expired = Vec::new();
            for (k, entry) in &inner.blocked_entries {
                if !entry.permanent && entry.expires_at.map(|e| now_utc >= e).unwrap_or(false) {
                    expired.push(k.clone());
                }
            }
            let mut fw_list = Vec::with_capacity(expired.len());
            for k in &expired {
                inner.blocked_entries.remove(k);
                inner.strikes.remove(k);
                if let Some(t) = parse_target(k) {
                    inner.blocked_set.remove(t);
                    fw_list.push((k.clone(), t.is_ipv4()));
                }
            }
            inner
                .strikes
                .retain(|_, st| now_inst.duration_since(st.last_seen) <= STRIKE_TTL);
            self.has_blocked
                .store(!inner.blocked_entries.is_empty(), Ordering::Relaxed);
            let snap = if !expired.is_empty() {
                Some(Self::active_blocked_locked(&inner, now_utc))
            } else {
                None
            };
            (fw_list, snap)
        };

        for (target, is_v4) in expired_fw {
            self.fw.enqueue_unban(target, is_v4);
        }
        if let Some(snap) = persist_snap {
            self.notify_persist(snap);
        }
    }

    fn active_blocked_locked(inner: &EngineInner, now: DateTime<Utc>) -> Vec<BlockedEntry> {
        let mut out: Vec<BlockedEntry> = inner
            .blocked_entries
            .values()
            .filter(|b| b.permanent || b.expires_at.map(|e| now < e).unwrap_or(true))
            .cloned()
            .collect();
        out.sort_by(|a, b| b.blocked_at.cmp(&a.blocked_at));
        out
    }

    fn notify_persist(&self, snap: Vec<BlockedEntry>) {
        if let Some(cb) = self.persist_hook.read().unwrap().clone() {
            cb(snap);
        }
    }

    pub fn snapshot(&self) -> Snapshot {
        let now = Utc::now();
        let inner = self.inner.read().unwrap();
        let blocked = Self::active_blocked_locked(&inner, now);
        let events: Vec<Event> = inner.events.iter().rev().cloned().collect();
        let critical_incidents: Vec<Event> =
            inner.critical_incidents.iter().rev().cloned().collect();
        Snapshot {
            config: inner.cfg.clone(),
            whitelist_cidrs: inner.whitelist_strs.clone(),
            trusted_ips_count: inner.trusted.len(),
            stats: Stats {
                udp_probes: self.total_udp_probes.load(Ordering::Relaxed),
                web_traps: self.total_web_traps.load(Ordering::Relaxed),
                honeytokens: self.total_honeytokens.load(Ordering::Relaxed),
                blocked_drops: self.total_blocked_drops.load(Ordering::Relaxed),
                active_bans: blocked.len() as u64,
                critical_incidents: critical_incidents.len() as u64,
            },
            blocked_ips: blocked,
            events,
            critical_incidents,
        }
    }
}
