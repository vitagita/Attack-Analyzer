//! Pure Rust service log watcher (`tail -F` with inode/logrotate tracking).
//! Supports:
//! - `nginx` (Nginx/Angie/Apache combined & JSON access logs with `status` correlation)
//! - `sshd_sftp` (`/var/log/auth.log`, `/var/log/secure` SSH & SFTP auth failures + recent-ok grace window)
//! - `custom` (linear `regex-automata` pattern with zero ReDoS risk)

use axum::http::{HeaderMap, HeaderValue, Method};
use chrono::Utc;
use regex_automata::meta::Regex;
use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tracing::{info, warn};

use crate::analyzer::{Engine, Event};
use crate::sigdb::learning::{
    extract_custom_ip, parse_asterisk_freepbx_line, parse_database_log_line,
    parse_freeswitch_line, parse_mail_log_line, parse_nginx_access_line, parse_sshd_sftp_line,
    AllowPathHandle, SshAuthEvent,
};
use crate::sigdb::{NormalizeScratch, SigMode, SignatureDbHandle};

const MAX_RECENT_AUTH_OK: usize = 4_096;
const AUTH_OK_GRACE: Duration = Duration::from_secs(15 * 60);
const MAX_LINE_BYTES: usize = 8_192;

const SENSITIVE_404_PREFIXES: &[&str] = &[
    "/.env",
    "/.git",
    "/.aws",
    "/wp-login",
    "/wp-admin",
    "/xmlrpc.php",
    "/vendor/phpunit",
    "/admin/config.php",
    "/cgi-bin/",
    "/panel/api/inbounds",
    "/actuator/",
    "/boaform/",
    "/shell.php",
];

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq, Eq)]
pub struct LogWatchConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
    pub name: String,
    pub path: String,
    /// `"nginx"`, `"sshd_sftp"`, or `"custom"`
    pub format: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub custom_regex: String,
    #[serde(default = "default_custom_category")]
    pub category: String,
    #[serde(default = "default_high")]
    pub severity: String,
    #[serde(default = "default_strike_threshold")]
    pub strike_threshold: u32,
    #[serde(default = "default_ban_secs")]
    pub ban_duration_seconds: u64,
}

fn default_true() -> bool {
    true
}
fn default_custom_category() -> String {
    "custom_log_match".to_string()
}
fn default_high() -> String {
    "high".to_string()
}
fn default_strike_threshold() -> u32 {
    3
}
fn default_ban_secs() -> u64 {
    86_400
}

pub fn load_log_watches(data_dir: &Path) -> Vec<LogWatchConfig> {
    let path = data_dir.join("log_watches.json");
    if let Ok(bytes) = fs::read(&path) {
        if let Ok(list) = serde_json::from_slice::<Vec<LogWatchConfig>>(&bytes) {
            return list;
        }
    }
    Vec::new()
}

pub fn save_log_watches(data_dir: &Path, watches: &[LogWatchConfig]) -> Result<(), String> {
    fs::create_dir_all(data_dir).map_err(|e| format!("create dir: {e}"))?;
    let path = data_dir.join("log_watches.json");
    let tmp = data_dir.join("log_watches.json.tmp");
    let data = serde_json::to_vec_pretty(watches).map_err(|e| format!("serialize: {e}"))?;
    fs::write(&tmp, &data).map_err(|e| format!("write tmp: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
    }
    fs::rename(&tmp, &path).map_err(|e| format!("rename: {e}"))
}

#[cfg(unix)]
fn file_inode(meta: &fs::Metadata) -> u64 {
    use std::os::unix::fs::MetadataExt;
    meta.ino()
}
#[cfg(not(unix))]
fn file_inode(_meta: &fs::Metadata) -> u64 {
    0
}

struct WatchCursor {
    inode: u64,
    offset: u64,
    custom_re: Option<Regex>,
    strikes: HashMap<String, (u32, Instant)>,
    recent_auth_ok: HashMap<String, Instant>,
}

impl WatchCursor {
    fn new(cfg: &LogWatchConfig) -> Self {
        let custom_re = if cfg.format.eq_ignore_ascii_case("custom") && !cfg.custom_regex.trim().is_empty() {
            match Regex::new(cfg.custom_regex.trim()) {
                Ok(re) => Some(re),
                Err(e) => {
                    warn!("log-watch '{}': invalid custom_regex: {e}", cfg.name);
                    None
                }
            }
        } else {
            None
        };
        let (inode, offset) = fs::metadata(&cfg.path)
            .map(|m| (file_inode(&m), m.len())) // start at EOF so live tail never re-bans old history
            .unwrap_or((0, 0));
        Self {
            inode,
            offset,
            custom_re,
            strikes: HashMap::new(),
            recent_auth_ok: HashMap::new(),
        }
    }

    fn note_auth_ok(&mut self, ip: &str, now: Instant) {
        if self.recent_auth_ok.len() >= MAX_RECENT_AUTH_OK {
            self.recent_auth_ok.retain(|_, ts| now.duration_since(*ts) < AUTH_OK_GRACE);
        }
        self.recent_auth_ok.insert(ip.to_string(), now);
    }
}

/// Processes a single log line according to `cfg` (public for unit testing).
pub fn process_log_line(
    cfg: &LogWatchConfig,
    line: &str,
    engine: &Engine,
    sigdb: &SignatureDbHandle,
    allow_paths: &AllowPathHandle,
    custom_re: Option<&Regex>,
    strike_cb: &mut dyn FnMut(&str) -> bool,
    auth_ok_cb: &mut dyn FnMut(&str),
    is_auth_ok_cb: &dyn Fn(&str) -> bool,
) -> Option<Event> {
    if line.len() > MAX_LINE_BYTES {
        return None;
    }
    let fmt = cfg.format.trim().to_ascii_lowercase();
    match fmt.as_str() {
        "nginx" | "angie" | "apache" | "access" => {
            let parsed = parse_nginx_access_line(line)?;
            if engine.is_whitelisted_str(&parsed.ip) {
                return None;
            }
            let (p, q) = match parsed.uri.split_once('?') {
                Some((a, b)) => (a, b),
                None => (parsed.uri.as_str(), ""),
            };
            let method = parsed.method.parse::<Method>().unwrap_or(Method::GET);
            let mut hdrs = HeaderMap::new();
            if let Ok(hv) = HeaderValue::from_str(&parsed.user_agent) {
                hdrs.insert("user-agent", hv);
            }
            if allow_paths.is_allowed(&method, p.as_bytes(), q.as_bytes(), &hdrs) {
                return None;
            }
            // Successful 2xx requests are not escalated via log_watch (used in dry-run calibration instead)
            if (200..300).contains(&parsed.status) {
                return None;
            }
            let p_low = p.to_ascii_lowercase();
            let mut scratch = NormalizeScratch::with_capacity(256, 256);
            if let Some(hit) = sigdb.load().inspect_raw(&method, p.as_bytes(), q.as_bytes(), &hdrs, b"", &mut scratch) {
                let is_audit = hit.mode == SigMode::Audit;
                let sev = format!("{:?}", hit.meta.severity).to_ascii_lowercase();
                let mut ev = Event {
                    id: String::new(),
                    timestamp: Utc::now(),
                    layer: "log_watch".into(),
                    category: hit.meta.category.clone(),
                    severity: sev,
                    source_ip: parsed.ip.clone(),
                    source_port: 0,
                    target: format!("{} {} ({})", parsed.method, parsed.uri, parsed.status),
                    action: if is_audit { "audit_only".into() } else { "log_watch_detect".into() },
                    details: format!("[{}] {} via {}", cfg.name, hit.meta.id, cfg.path),
                    payload_hex: String::new(),
                    user_agent: parsed.user_agent,
                };
                if !is_audit && strike_cb(&parsed.ip) {
                    ev = engine.record_event(ev, true);
                } else {
                    ev = engine.record_event(ev, false);
                }
                return Some(ev);
            }

            let is_sensitive_404 = (parsed.status == 403 || parsed.status == 404)
                && SENSITIVE_404_PREFIXES.iter().any(|pref| p_low.starts_with(pref));
            let is_auth_brute = parsed.status == 401 || parsed.status == 429;
            if is_sensitive_404 || is_auth_brute {
                let cat = if is_auth_brute { "log_http_bruteforce" } else { "log_http_scan" };
                let sev = if is_sensitive_404 { "high" } else { "medium" };
                let should_ban = strike_cb(&parsed.ip);
                let ev = Event {
                    id: String::new(),
                    timestamp: Utc::now(),
                    layer: "log_watch".into(),
                    category: cat.into(),
                    severity: sev.into(),
                    source_ip: parsed.ip,
                    source_port: 0,
                    target: format!("{} {} ({})", parsed.method, parsed.uri, parsed.status),
                    action: if should_ban { "log_watch_ban".into() } else { "audit_only".into() },
                    details: format!("[{}] status={} via {}", cfg.name, parsed.status, cfg.path),
                    payload_hex: String::new(),
                    user_agent: parsed.user_agent,
                };
                return Some(engine.record_event(ev, should_ban));
            }
            None
        }
        "sshd_sftp" | "ssh" | "sftp" | "auth" => {
            let ev = parse_sshd_sftp_line(line)?;
            match ev {
                SshAuthEvent::Accepted { ip, .. } => {
                    auth_ok_cb(&ip);
                    None
                }
                SshAuthEvent::Failed { ip, category, severity, details } => {
                    if engine.is_whitelisted_str(&ip) || is_auth_ok_cb(&ip) {
                        return None;
                    }
                    let should_ban = strike_cb(&ip);
                    let ev = Event {
                        id: String::new(),
                        timestamp: Utc::now(),
                        layer: "log_watch".into(),
                        category: category.into(),
                        severity: severity.into(),
                        source_ip: ip,
                        source_port: 22,
                        target: format!("sshd/sftp ({})", cfg.name),
                        action: if should_ban { "log_watch_ban".into() } else { "audit_only".into() },
                        details,
                        payload_hex: String::new(),
                        user_agent: String::new(),
                    };
                    Some(engine.record_event(ev, should_ban))
                }
            }
        }
        "freepbx" | "asterisk" | "freeswitch" | "voip" | "sip" => {
            let ev = match fmt.as_str() {
                "freeswitch" => parse_freeswitch_line(line)?,
                "freepbx" | "asterisk" => parse_asterisk_freepbx_line(line)?,
                _ => parse_asterisk_freepbx_line(line).or_else(|| parse_freeswitch_line(line))?,
            };
            match ev {
                SshAuthEvent::Accepted { ip, .. } => {
                    auth_ok_cb(&ip);
                    None
                }
                SshAuthEvent::Failed { ip, category, severity, details } => {
                    if engine.is_whitelisted_str(&ip) || is_auth_ok_cb(&ip) {
                        return None;
                    }
                    let should_ban = strike_cb(&ip);
                    let ev = Event {
                        id: String::new(),
                        timestamp: Utc::now(),
                        layer: "log_watch".into(),
                        category: category.into(),
                        severity: severity.into(),
                        source_ip: ip,
                        source_port: 5060,
                        target: format!("{fmt} ({})", cfg.name),
                        action: if should_ban { "log_watch_ban".into() } else { "audit_only".into() },
                        details,
                        payload_hex: String::new(),
                        user_agent: String::new(),
                    };
                    Some(engine.record_event(ev, should_ban))
                }
            }
        }
        "mail" | "postfix" | "dovecot" | "exim" => {
            let ev = parse_mail_log_line(line)?;
            match ev {
                SshAuthEvent::Accepted { ip, .. } => {
                    auth_ok_cb(&ip);
                    None
                }
                SshAuthEvent::Failed { ip, category, severity, details } => {
                    if engine.is_whitelisted_str(&ip) || is_auth_ok_cb(&ip) {
                        return None;
                    }
                    let should_ban = strike_cb(&ip);
                    let ev = Event {
                        id: String::new(),
                        timestamp: Utc::now(),
                        layer: "log_watch".into(),
                        category: category.into(),
                        severity: severity.into(),
                        source_ip: ip,
                        source_port: 0,
                        target: format!("mail ({})", cfg.name),
                        action: if should_ban { "log_watch_ban".into() } else { "audit_only".into() },
                        details,
                        payload_hex: String::new(),
                        user_agent: String::new(),
                    };
                    Some(engine.record_event(ev, should_ban))
                }
            }
        }
        "database" | "db" | "postgres" | "postgresql" | "mysql" | "mariadb" | "redis" | "mongodb" => {
            let ev = parse_database_log_line(line)?;
            match ev {
                SshAuthEvent::Accepted { ip, .. } => {
                    auth_ok_cb(&ip);
                    None
                }
                SshAuthEvent::Failed { ip, category, severity, details } => {
                    if engine.is_whitelisted_str(&ip) || is_auth_ok_cb(&ip) {
                        return None;
                    }
                    let should_ban = strike_cb(&ip);
                    let ev = Event {
                        id: String::new(),
                        timestamp: Utc::now(),
                        layer: "log_watch".into(),
                        category: category.into(),
                        severity: severity.into(),
                        source_ip: ip,
                        source_port: 0,
                        target: format!("database ({})", cfg.name),
                        action: if should_ban { "log_watch_ban".into() } else { "audit_only".into() },
                        details,
                        payload_hex: String::new(),
                        user_agent: String::new(),
                    };
                    Some(engine.record_event(ev, should_ban))
                }
            }
        }
        "custom" => {
            let re = custom_re?;
            let ip = extract_custom_ip(re, line)?;
            if engine.is_whitelisted_str(&ip) {
                return None;
            }
            let should_ban = strike_cb(&ip);
            let ev = Event {
                id: String::new(),
                timestamp: Utc::now(),
                layer: "log_watch".into(),
                category: cfg.category.clone(),
                severity: cfg.severity.clone(),
                source_ip: ip,
                source_port: 0,
                target: format!("log:{}", cfg.name),
                action: if should_ban { "log_watch_ban".into() } else { "audit_only".into() },
                details: format!("[{}] {}", cfg.name, line.chars().take(160).collect::<String>()),
                payload_hex: String::new(),
                user_agent: String::new(),
            };
            Some(engine.record_event(ev, should_ban))
        }
        _ => None,
    }
}

/// Spawns background non-blocking `tail -F` watchers for all enabled entries in `watches`.
pub fn spawn_log_watchers(
    watches: Vec<LogWatchConfig>,
    engine: Arc<Engine>,
    sigdb: SignatureDbHandle,
    allow_paths: AllowPathHandle,
) {
    let enabled: Vec<LogWatchConfig> = watches.into_iter().filter(|w| w.enabled && !w.path.trim().is_empty()).collect();
    if enabled.is_empty() {
        return;
    }
    info!("attack-analyzer: starting {} service log watcher(s)", enabled.len());

    let (journal_watches, file_watches): (Vec<_>, Vec<_>) = enabled
        .into_iter()
        .partition(|w| w.path.trim().starts_with("journald://"));

    for cfg in journal_watches {
        let eng = Arc::clone(&engine);
        let db = sigdb.clone();
        let ap = allow_paths.clone();
        tokio::spawn(async move {
            use tokio::io::AsyncBufReadExt;
            let unit = cfg.path.trim().strip_prefix("journald://").unwrap_or("ssh").to_string();
            let mut strikes: HashMap<String, (u32, Instant)> = HashMap::new();
            let mut auth_ok: HashMap<String, Instant> = HashMap::new();
            loop {
                let mut cmd = tokio::process::Command::new("journalctl");
                cmd.arg("-f").arg("-n").arg("0").arg("--no-pager").arg("-o").arg("short");
                if unit == "ssh" || unit == "sshd" {
                    cmd.arg("-u").arg("ssh").arg("-u").arg("sshd");
                } else if !unit.is_empty() && unit != "all" {
                    cmd.arg("-u").arg(&unit);
                }
                cmd.stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::null());
                let Ok(mut child) = cmd.spawn() else {
                    warn!("log-watch '{}': failed to spawn journalctl", cfg.name);
                    tokio::time::sleep(Duration::from_secs(15)).await;
                    continue;
                };
                if let Some(stdout) = child.stdout.take() {
                    let mut lines = tokio::io::BufReader::new(stdout).lines();
                    while let Ok(Some(line)) = lines.next_line().await {
                        let now = Instant::now();
                        let threshold = cfg.strike_threshold;
                        let mut new_ok: Option<String> = None;
                        let _ = process_log_line(
                            &cfg,
                            &line,
                            &eng,
                            &db,
                            &ap,
                            None,
                            &mut |ip| {
                                let window = Duration::from_secs(300);
                                if strikes.len() >= 8_192 {
                                    strikes.retain(|_, (_, ts)| now.duration_since(*ts) < window);
                                }
                                let entry = strikes.entry(ip.to_string()).or_insert((0, now));
                                if now.duration_since(entry.1) > window {
                                    *entry = (1, now);
                                } else {
                                    entry.0 = entry.0.saturating_add(1);
                                    entry.1 = now;
                                }
                                entry.0 >= threshold.max(1)
                            },
                            &mut |ip| new_ok = Some(ip.to_string()),
                            &|ip| {
                                auth_ok
                                    .get(ip)
                                    .map(|ts| now.duration_since(*ts) < AUTH_OK_GRACE)
                                    .unwrap_or(false)
                            },
                        );
                        if let Some(ip) = new_ok {
                            if auth_ok.len() >= MAX_RECENT_AUTH_OK {
                                auth_ok.retain(|_, ts| now.duration_since(*ts) < AUTH_OK_GRACE);
                            }
                            auth_ok.insert(ip, now);
                        }
                    }
                }
                let _ = child.wait().await;
                tokio::time::sleep(Duration::from_secs(5)).await;
            }
        });
    }

    if file_watches.is_empty() {
        return;
    }

    tokio::spawn(async move {
        let mut cursors: Vec<(LogWatchConfig, WatchCursor)> = file_watches
            .into_iter()
            .map(|cfg| {
                let c = WatchCursor::new(&cfg);
                (cfg, c)
            })
            .collect();

        let mut ticker = tokio::time::interval(Duration::from_secs(1));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        loop {
            ticker.tick().await;
            let now = Instant::now();
            for (cfg, cursor) in cursors.iter_mut() {
                let p = PathBuf::from(cfg.path.trim());
                let Ok(meta) = fs::metadata(&p) else {
                    continue;
                };
                let ino = file_inode(&meta);
                let len = meta.len();
                // Handle logrotate or truncate
                if ino != cursor.inode || len < cursor.offset {
                    cursor.inode = ino;
                    cursor.offset = 0;
                }
                if len == cursor.offset {
                    continue;
                }
                let Ok(mut f) = File::open(&p) else {
                    continue;
                };
                if f.seek(SeekFrom::Start(cursor.offset)).is_err() {
                    continue;
                }
                let mut reader = BufReader::new(f);
                let mut buf = Vec::with_capacity(512);
                let mut lines_read = 0usize;
                while lines_read < 500 {
                    buf.clear();
                    match reader.read_until(b'\n', &mut buf) {
                        Ok(0) => break,
                        Ok(n) => {
                            cursor.offset = cursor.offset.saturating_add(n as u64);
                            lines_read += 1;
                            let line = String::from_utf8_lossy(&buf);
                            let line = line.trim_end_matches(&['\r', '\n'][..]);
                            let threshold = cfg.strike_threshold;
                            let strikes_map = &mut cursor.strikes;
                            let auth_ok_map = &mut cursor.recent_auth_ok;
                            let mut new_ok: Option<String> = None;
                            let _ = process_log_line(
                                cfg,
                                line,
                                &engine,
                                &sigdb,
                                &allow_paths,
                                cursor.custom_re.as_ref(),
                                &mut |ip| {
                                    let window = Duration::from_secs(300);
                                    if strikes_map.len() >= 8_192 {
                                        strikes_map.retain(|_, (_, ts)| now.duration_since(*ts) < window);
                                    }
                                    let entry = strikes_map.entry(ip.to_string()).or_insert((0, now));
                                    if now.duration_since(entry.1) > window {
                                        *entry = (1, now);
                                    } else {
                                        entry.0 = entry.0.saturating_add(1);
                                        entry.1 = now;
                                    }
                                    entry.0 >= threshold.max(1)
                                },
                                &mut |ip| {
                                    new_ok = Some(ip.to_string());
                                },
                                &|ip| {
                                    auth_ok_map
                                        .get(ip)
                                        .map(|ts| now.duration_since(*ts) < AUTH_OK_GRACE)
                                        .unwrap_or(false)
                                },
                            );
                            if let Some(ip) = new_ok {
                                cursor.note_auth_ok(&ip, now);
                            }
                        }
                        Err(_) => break,
                    }
                }
            }
        }
    });
}
