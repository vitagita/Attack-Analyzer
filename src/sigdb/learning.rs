//! Self-learning & user feedback subsystem (005-self-learning-and-log-watch):
//! - `allow_paths.json`: user-defined HTTP path allowlist (always enforces anti-evasion traversal/injection checks)
//! - `clean_corpus.json`: user-verified benign requests merged into the FP Safety Gate on every bundle rebuild
//! - Dry-run log calibration (`analyze_log_dry_run`) for Nginx/Angie/Apache and SSH/SFTP logs
//! - Shared pure parsers for Nginx combined/JSON access logs and OpenSSH/SFTP auth logs

use axum::http::{HeaderMap, HeaderValue, Method};
use chrono::{DateTime, Utc};
use regex_automata::meta::Regex;
use rustc_hash::{FxHashMap, FxHashSet};
use serde::{Deserialize, Serialize};
use std::fs::{self, File};
use std::io::{BufRead, BufReader};
use std::path::Path;
use std::sync::{Arc, RwLock};

use super::{CompiledSignatureDb, NormalizeScratch};

const MAX_ALLOW_PATHS: usize = 512;
const MAX_CLEAN_CORPUS: usize = 512;
const MAX_DRY_RUN_CANDIDATES: usize = 50;

/// Checks for path traversal, null bytes, or injection metacharacters.
/// Allowlist rules NEVER bypass inspection when any of these are present.
pub fn is_suspicious_uri_part(raw: &str) -> bool {
    let low = raw.to_ascii_lowercase();
    low.contains("..")
        || low.contains("%2e")
        || low.contains("%2f")
        || low.contains('\\')
        || low.contains('<')
        || low.contains('>')
        || low.contains(';')
        || low.contains('|')
        || low.contains("${")
        || low.contains('\0')
        || low.contains("%00")
        || low.contains('\'')
        || low.contains('"')
        || low.contains('`')
}

/// User-defined HTTP allowlist rule saved in `allow_paths.json`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AllowPathRule {
    pub id: String,
    #[serde(default = "default_any_method")]
    pub method: String,
    pub path_prefix: String,
    #[serde(default)]
    pub exact: bool,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub user_agent_contains: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub host_contains: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub note: String,
    #[serde(default = "Utc::now")]
    pub created_at: DateTime<Utc>,
}

fn default_any_method() -> String {
    "GET".to_string()
}

impl AllowPathRule {
    pub fn matches(&self, method: &Method, path: &[u8], query: &[u8], host: &str, ua: &str) -> bool {
        let m_rule = self.method.trim().to_ascii_uppercase();
        if m_rule != "*" && !m_rule.is_empty() {
            let req_m = method.as_str();
            let allowed = (m_rule == "GET" && (req_m == "GET" || req_m == "HEAD")) || req_m == m_rule;
            if !allowed {
                return false;
            }
        }
        let Ok(p) = std::str::from_utf8(path) else {
            return false;
        };
        let Ok(q) = std::str::from_utf8(query) else {
            return false;
        };
        if is_suspicious_uri_part(p) || is_suspicious_uri_part(q) {
            return false;
        }
        let p_low = p.to_ascii_lowercase();
        let rule_p = self.path_prefix.trim().to_ascii_lowercase();
        if rule_p.is_empty() || rule_p == "/" {
            return false;
        }
        let path_ok = if self.exact {
            p_low == rule_p
        } else {
            p_low.starts_with(&rule_p)
        };
        if !path_ok {
            return false;
        }
        let ua_filter = self.user_agent_contains.trim().to_ascii_lowercase();
        if !ua_filter.is_empty() && !ua.to_ascii_lowercase().contains(&ua_filter) {
            return false;
        }
        let host_filter = self.host_contains.trim().to_ascii_lowercase();
        if !host_filter.is_empty() && !host.to_ascii_lowercase().contains(&host_filter) {
            return false;
        }
        true
    }
}

/// Default benign rules (verified OBWG Android client update endpoints).
pub fn default_allow_paths() -> Vec<AllowPathRule> {
    let now = Utc::now();
    vec![
        AllowPathRule {
            id: "allow-client-version".into(),
            method: "GET".into(),
            path_prefix: "/api/v1/client/version".into(),
            exact: true,
            user_agent_contains: String::new(),
            host_contains: String::new(),
            note: "Android/desktop client update version check".into(),
            created_at: now,
        },
        AllowPathRule {
            id: "allow-client-download".into(),
            method: "GET".into(),
            path_prefix: "/api/v1/client/download/".into(),
            exact: false,
            user_agent_contains: String::new(),
            host_contains: String::new(),
            note: "Client APK/binary update download".into(),
            created_at: now,
        },
    ]
}

/// Thread-safe hot-reloadable handle for `allow_paths.json`.
#[derive(Clone)]
pub struct AllowPathHandle {
    inner: Arc<RwLock<Vec<AllowPathRule>>>,
}

impl AllowPathHandle {
    pub fn new(rules: Vec<AllowPathRule>) -> Self {
        Self {
            inner: Arc::new(RwLock::new(rules)),
        }
    }

    pub fn list(&self) -> Vec<AllowPathRule> {
        self.inner.read().unwrap().clone()
    }

    pub fn len(&self) -> usize {
        self.inner.read().unwrap().len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn replace(&self, mut rules: Vec<AllowPathRule>) {
        if rules.len() > MAX_ALLOW_PATHS {
            rules.truncate(MAX_ALLOW_PATHS);
        }
        *self.inner.write().unwrap() = rules;
    }

    pub fn add_unique(&self, rule: AllowPathRule) -> (bool, Vec<AllowPathRule>) {
        let mut guard = self.inner.write().unwrap();
        let exists = guard.iter().any(|r| {
            r.method.eq_ignore_ascii_case(&rule.method)
                && r.path_prefix.eq_ignore_ascii_case(&rule.path_prefix)
                && r.exact == rule.exact
                && r.user_agent_contains.eq_ignore_ascii_case(&rule.user_agent_contains)
        });
        if exists || guard.len() >= MAX_ALLOW_PATHS {
            return (false, guard.clone());
        }
        guard.push(rule);
        (true, guard.clone())
    }

    pub fn is_allowed(&self, method: &Method, path: &[u8], query: &[u8], headers: &HeaderMap) -> bool {
        let ua = headers
            .get("user-agent")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        let host = headers
            .get("host")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        self.inner
            .read()
            .unwrap()
            .iter()
            .any(|r| r.matches(method, path, query, host, ua))
    }
}

/// User-verified benign HTTP request stored in `clean_corpus.json`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CleanCorpusSample {
    #[serde(default = "default_any_method")]
    pub method: String,
    pub path: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub query: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub user_agent: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub host: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub note: String,
    #[serde(default = "Utc::now")]
    pub created_at: DateTime<Utc>,
}

/// Parses an event target string like `"GET /api/v1/client/version?platform=android"` into `(method, path, query)`.
pub fn parse_target_method_path_query(target: &str) -> (String, String, String) {
    let trimmed = target.trim();
    let (method, uri) = match trimmed.split_once(' ') {
        Some((m, rest))
            if matches!(
                m.to_ascii_uppercase().as_str(),
                "GET" | "HEAD" | "POST" | "PUT" | "DELETE" | "PATCH" | "OPTIONS"
            ) =>
        {
            (m.to_ascii_uppercase(), rest.trim())
        }
        _ => ("GET".to_string(), trimmed),
    };
    let uri = uri.split_whitespace().next().unwrap_or("/");
    let (path, query) = match uri.split_once('?') {
        Some((p, q)) => (p.to_string(), q.to_string()),
        None => (uri.to_string(), String::new()),
    };
    let norm_path = if path.starts_with('/') {
        path
    } else {
        format!("/{path}")
    };
    (method, norm_path, query)
}

fn write_json_atomic<T: Serialize + ?Sized>(path: &Path, val: &T) -> Result<(), String> {
    if let Some(dir) = path.parent() {
        fs::create_dir_all(dir).map_err(|e| format!("create dir: {e}"))?;
    }
    let bytes = serde_json::to_vec_pretty(val).map_err(|e| format!("serialize: {e}"))?;
    let tmp = path.with_extension("json.tmp");
    fs::write(&tmp, &bytes).map_err(|e| format!("write tmp: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
    }
    fs::rename(&tmp, path).map_err(|e| format!("rename: {e}"))
}

pub fn load_allow_paths(data_dir: &Path) -> Vec<AllowPathRule> {
    let path = data_dir.join("allow_paths.json");
    if let Ok(bytes) = fs::read(&path) {
        if let Ok(list) = serde_json::from_slice::<Vec<AllowPathRule>>(&bytes) {
            return list;
        }
    }
    default_allow_paths()
}

pub fn save_allow_paths(data_dir: &Path, rules: &[AllowPathRule]) -> Result<(), String> {
    write_json_atomic(&data_dir.join("allow_paths.json"), rules)
}

/// Computes a stable SHA-256 hex hash of `allow_paths` for cluster delta/change detection.
pub fn allow_paths_hash(rules: &[AllowPathRule]) -> String {
    let bytes = serde_json::to_vec(rules).unwrap_or_default();
    let d = ring::digest::digest(&ring::digest::SHA256, &bytes);
    hex::encode(d.as_ref())
}

pub fn load_clean_corpus(data_dir: &Path) -> Vec<CleanCorpusSample> {
    let path = data_dir.join("clean_corpus.json");
    if let Ok(bytes) = fs::read(&path) {
        if let Ok(list) = serde_json::from_slice::<Vec<CleanCorpusSample>>(&bytes) {
            return list;
        }
    }
    Vec::new()
}

pub fn save_clean_corpus(data_dir: &Path, samples: &[CleanCorpusSample]) -> Result<(), String> {
    let capped = if samples.len() > MAX_CLEAN_CORPUS {
        &samples[samples.len() - MAX_CLEAN_CORPUS..]
    } else {
        samples
    };
    write_json_atomic(&data_dir.join("clean_corpus.json"), capped)
}

/// Appends a sample to `clean_corpus.json` if not already present.
pub fn append_clean_corpus_sample(
    data_dir: &Path,
    sample: CleanCorpusSample,
) -> Result<bool, String> {
    let mut list = load_clean_corpus(data_dir);
    let exists = list.iter().any(|s| {
        s.method.eq_ignore_ascii_case(&sample.method)
            && s.path == sample.path
            && s.query == sample.query
    });
    if exists {
        return Ok(false);
    }
    list.push(sample);
    save_clean_corpus(data_dir, &list)?;
    Ok(true)
}

// ---------------------------------------------------------------------------
// Shared pure log parsers (Nginx/Angie/Apache & OpenSSH/SFTP)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedAccessLog {
    pub ip: String,
    pub method: String,
    pub uri: String,
    pub status: u16,
    pub user_agent: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SshAuthEvent {
    Failed {
        ip: String,
        category: &'static str,
        severity: &'static str,
        details: String,
    },
    Accepted {
        ip: String,
        details: String,
    },
}

/// Parses Nginx/Angie/Apache Combined log lines OR structured JSON access log lines.
pub fn parse_nginx_access_line(line: &str) -> Option<ParsedAccessLog> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.starts_with('{') {
        let v: serde_json::Value = serde_json::from_str(trimmed).ok()?;
        let ip = v
            .get("remote_addr")
            .or_else(|| v.get("client_ip"))
            .or_else(|| v.get("ip"))
            .and_then(|x| x.as_str())?
            .trim()
            .to_string();
        if ip.parse::<std::net::IpAddr>().is_err() {
            return None;
        }
        let status = v
            .get("status")
            .and_then(|x| x.as_u64().or_else(|| x.as_str()?.parse().ok()))? as u16;
        let (method, uri) = if let Some(req) = v.get("request").and_then(|x| x.as_str()) {
            let mut parts = req.split_whitespace();
            let m = parts.next().unwrap_or("GET").to_string();
            let u = parts.next().unwrap_or("/").to_string();
            (m, u)
        } else {
            let m = v
                .get("method")
                .or_else(|| v.get("request_method"))
                .and_then(|x| x.as_str())
                .unwrap_or("GET")
                .to_string();
            let u = v
                .get("request_uri")
                .or_else(|| v.get("uri"))
                .or_else(|| v.get("path"))
                .and_then(|x| x.as_str())
                .unwrap_or("/")
                .to_string();
            (m, u)
        };
        let ua = v
            .get("http_user_agent")
            .or_else(|| v.get("user_agent"))
            .and_then(|x| x.as_str())
            .unwrap_or("")
            .to_string();
        return Some(ParsedAccessLog {
            ip,
            method,
            uri,
            status,
            user_agent: ua,
        });
    }

    // Combined format: <ip> - - [date] "METHOD /uri HTTP/1.1" <status> <bytes> "referer" "ua"
    let ip = trimmed.split_whitespace().next()?;
    if ip.parse::<std::net::IpAddr>().is_err() {
        return None;
    }
    let q1 = trimmed.find('"')?;
    let rest1 = &trimmed[q1 + 1..];
    let q2 = rest1.find('"')?;
    let request = &rest1[..q2];
    let mut rparts = request.split_whitespace();
    let method = rparts.next()?.to_ascii_uppercase();
    let uri = rparts.next()?.to_string();
    let after_req = rest1[q2 + 1..].trim_start();
    let status: u16 = after_req.split_whitespace().next()?.parse().ok()?;
    // User-agent is the 3rd quoted string when present
    let mut user_agent = String::new();
    let mut quote_iter = after_req.split('"');
    let _ = quote_iter.next(); // status + bytes
    let _ = quote_iter.next(); // referer
    let _ = quote_iter.next(); // space
    if let Some(ua) = quote_iter.next() {
        if ua != "-" {
            user_agent = ua.to_string();
        }
    }
    Some(ParsedAccessLog {
        ip: ip.to_string(),
        method,
        uri,
        status,
        user_agent,
    })
}

fn extract_ip_after(text: &str, needle: &str) -> Option<String> {
    let idx = text.find(needle)?;
    let tail = text[idx + needle.len()..].trim_start();
    let token = tail
        .split(|c: char| c.is_whitespace() || c == ',' || c == ';' || c == ']')
        .next()?;
    let clean = token.trim_end_matches(':');
    if clean.parse::<std::net::IpAddr>().is_ok() {
        Some(clean.to_string())
    } else {
        None
    }
}

/// Parses OpenSSH / SFTP lines from `/var/log/auth.log`, `/var/log/secure`, or `journald`.
pub fn parse_sshd_sftp_line(line: &str) -> Option<SshAuthEvent> {
    let low = line.to_ascii_lowercase();
    if !low.contains("sshd") && !low.contains("sftp-server") && !low.contains("internal-sftp") {
        return None;
    }
    if low.contains("accepted publickey for ")
        || low.contains("accepted password for ")
        || low.contains("accepted keyboard-interactive")
        || low.contains("subsystem request for sftp")
    {
        if let Some(ip) = extract_ip_after(&low, " from ") {
            return Some(SshAuthEvent::Accepted {
                ip,
                details: truncate_line(line, 160),
            });
        }
        return None;
    }
    if low.contains("failed password for ") || low.contains("failed none for ") {
        if let Some(ip) = extract_ip_after(&low, " from ") {
            return Some(SshAuthEvent::Failed {
                ip,
                category: "ssh_sftp_bruteforce",
                severity: "high",
                details: truncate_line(line, 160),
            });
        }
    }
    if low.contains("invalid user ") {
        if let Some(ip) = extract_ip_after(&low, " from ") {
            return Some(SshAuthEvent::Failed {
                ip,
                category: "ssh_sftp_invalid_user",
                severity: "high",
                details: truncate_line(line, 160),
            });
        }
    }
    if low.contains("did not receive identification string from ") {
        if let Some(ip) = extract_ip_after(&low, " from ") {
            return Some(SshAuthEvent::Failed {
                ip,
                category: "ssh_sftp_probe",
                severity: "medium",
                details: truncate_line(line, 160),
            });
        }
    }
    if low.contains("kex_exchange_identification") || low.contains("banner exchange: connection from ") {
        if let Some(ip) = extract_ip_after(&low, " from ")
            .or_else(|| extract_ip_after(&low, "connection from "))
        {
            return Some(SshAuthEvent::Failed {
                ip,
                category: "ssh_sftp_probe",
                severity: "medium",
                details: truncate_line(line, 160),
            });
        }
    }
    if low.contains("connection closed by authenticating user ")
        || low.contains("disconnected from authenticating user ")
        || low.contains("authentication failure;")
    {
        if let Some(ip) = extract_ip_after(&low, " from ")
            .or_else(|| extract_ip_after(&low, "rhost="))
        {
            return Some(SshAuthEvent::Failed {
                ip,
                category: "ssh_sftp_bruteforce",
                severity: "medium",
                details: truncate_line(line, 160),
            });
        }
    }
    None
}

fn extract_ip_in_field(text: &str, needle: &str) -> Option<String> {
    let idx = text.find(needle)?;
    let tail = &text[idx + needle.len()..];
    // Handles formats like: "IPV4/UDP/198.51.100.5/5060", "'198.51.100.5:5060'", "[198.51.100.5]"
    for part in tail.split(|c: char| {
        matches!(
            c,
            '/' | ':' | '\'' | '"' | '[' | ']' | '(' | ')' | ',' | ';' | ' ' | '\t'
        )
    }) {
        let p = part.trim();
        if !p.is_empty() && p.parse::<std::net::IpAddr>().is_ok() {
            return Some(p.to_string());
        }
        // Stop scanning if we wandered too far past the field value
        if p.contains('=') {
            break;
        }
    }
    None
}

/// Parses Asterisk / FreePBX logs (`/var/log/asterisk/full`, `/var/log/asterisk/security`).
pub fn parse_asterisk_freepbx_line(line: &str) -> Option<SshAuthEvent> {
    let low = line.to_ascii_lowercase();
    // Asterisk security event log (e.g., RemoteAddress="IPV4/UDP/198.51.100.5/5060")
    if low.contains("remoteaddress=\"") {
        let ip = extract_ip_in_field(&low, "remoteaddress=\"")?;
        if low.contains("successfulauth") {
            return Some(SshAuthEvent::Accepted {
                ip,
                details: truncate_line(line, 160),
            });
        }
        if low.contains("invalidpassword")
            || low.contains("challengeresponsefailed")
            || low.contains("invalidaccountid")
            || low.contains("failedacl")
            || low.contains("requestnotallowed")
        {
            return Some(SshAuthEvent::Failed {
                ip,
                category: "freepbx_sip_auth_fail",
                severity: "high",
                details: truncate_line(line, 160),
            });
        }
    }
    // Asterisk classic full log
    if low.contains("registration from ")
        && (low.contains("wrong password")
            || low.contains("no matching peer found")
            || low.contains("username/auth name mismatch")
            || low.contains("device does not match acl")
            || low.contains("failed for"))
    {
        if let Some(ip) = extract_ip_in_field(&low, "failed for '")
            .or_else(|| extract_ip_in_field(&low, "failed for "))
        {
            return Some(SshAuthEvent::Failed {
                ip,
                category: "freepbx_sip_bruteforce",
                severity: "high",
                details: truncate_line(line, 160),
            });
        }
    }
    if low.contains("rejected because extension not found") {
        if let Some(ip) = extract_ip_in_field(&low, "call from '")
            .or_else(|| extract_ip_in_field(&low, "from '"))
            .or_else(|| extract_ip_after(&low, " from "))
        {
            return Some(SshAuthEvent::Failed {
                ip,
                category: "freepbx_extension_scan",
                severity: "medium",
                details: truncate_line(line, 160),
            });
        }
    }
    if low.contains("registered sip ") || low.contains("is now reachable") {
        if let Some(ip) = extract_ip_in_field(&low, " at ")
            .or_else(|| extract_ip_in_field(&low, " from "))
        {
            return Some(SshAuthEvent::Accepted {
                ip,
                details: truncate_line(line, 160),
            });
        }
    }
    None
}

/// Parses FreeSWITCH logs (`/var/log/freeswitch/freeswitch.log`, `/usr/local/freeswitch/log/freeswitch.log`).
pub fn parse_freeswitch_line(line: &str) -> Option<SshAuthEvent> {
    let low = line.to_ascii_lowercase();
    if low.contains("sip auth failure") {
        if let Some(ip) = extract_ip_in_field(&low, "from [")
            .or_else(|| extract_ip_in_field(&low, "from ip "))
            .or_else(|| extract_ip_after(&low, " from "))
        {
            return Some(SshAuthEvent::Failed {
                ip,
                category: "freeswitch_sip_auth_fail",
                severity: "high",
                details: truncate_line(line, 160),
            });
        }
    }
    if low.contains("can't find user") || low.contains("failed registration") {
        if let Some(ip) = extract_ip_in_field(&low, "from [")
            .or_else(|| extract_ip_in_field(&low, "from ip "))
            .or_else(|| extract_ip_after(&low, " from "))
        {
            return Some(SshAuthEvent::Failed {
                ip,
                category: "freeswitch_sip_scan",
                severity: "high",
                details: truncate_line(line, 160),
            });
        }
    }
    if low.contains("rejected by acl") || low.contains("denied access from") {
        if let Some(ip) = extract_ip_in_field(&low, "from ")
            .or_else(|| extract_ip_in_field(&low, "acl "))
        {
            return Some(SshAuthEvent::Failed {
                ip,
                category: "freeswitch_acl_reject",
                severity: "high",
                details: truncate_line(line, 160),
            });
        }
    }
    if low.contains("successfully registered") || low.contains("sip auth ok") {
        if let Some(ip) = extract_ip_in_field(&low, "from [")
            .or_else(|| extract_ip_in_field(&low, "from ip "))
            .or_else(|| extract_ip_after(&low, " from "))
        {
            return Some(SshAuthEvent::Accepted {
                ip,
                details: truncate_line(line, 160),
            });
        }
    }
    None
}

/// Parses mail server logs: Postfix, Dovecot, and Exim (`/var/log/mail.log`, `/var/log/maillog`, `/var/log/exim4/mainlog`).
pub fn parse_mail_log_line(line: &str) -> Option<SshAuthEvent> {
    let low = line.to_ascii_lowercase();
    // Dovecot: "dovecot: imap-login: Aborted login (auth failed, ...): user=<...>, rip=198.51.100.5"
    if low.contains("dovecot") || low.contains("imap-login") || low.contains("pop3-login") {
        if let Some(ip) = extract_ip_in_field(&low, "rip=") {
            if low.contains("auth failed")
                || low.contains("password mismatch")
                || low.contains("unknown user")
            {
                return Some(SshAuthEvent::Failed {
                    ip,
                    category: "mail_dovecot_auth_fail",
                    severity: "high",
                    details: truncate_line(line, 160),
                });
            }
            if low.contains("login: user=<") {
                return Some(SshAuthEvent::Accepted {
                    ip,
                    details: truncate_line(line, 160),
                });
            }
        }
    }
    // Postfix: SASL auth failed / Relay access denied / lost connection after AUTH
    if low.contains("postfix/") || low.contains("sasl_username=") || low.contains("sasl login authentication failed") {
        if low.contains("sasl login authentication failed")
            || low.contains("sasl plain authentication failed")
            || low.contains("sasl cram-md5 authentication failed")
            || low.contains("lost connection after auth from")
        {
            if let Some(ip) = extract_ip_in_field(&low, "[")
                .or_else(|| extract_ip_after(&low, " from "))
            {
                return Some(SshAuthEvent::Failed {
                    ip,
                    category: "mail_postfix_auth_fail",
                    severity: "high",
                    details: truncate_line(line, 160),
                });
            }
        }
        if low.contains("relay access denied") {
            if let Some(ip) = extract_ip_in_field(&low, "[") {
                return Some(SshAuthEvent::Failed {
                    ip,
                    category: "mail_postfix_relay_probe",
                    severity: "medium",
                    details: truncate_line(line, 160),
                });
            }
        }
        if low.contains("sasl_username=") && low.contains("client=") {
            if let Some(ip) = extract_ip_in_field(&low, "client=") {
                return Some(SshAuthEvent::Accepted {
                    ip,
                    details: truncate_line(line, 160),
                });
            }
        }
    }
    // Exim: authenticator failed / rejected RCPT
    if low.contains("authenticator failed for") {
        if let Some(ip) = extract_ip_in_field(&low, "[") {
            return Some(SshAuthEvent::Failed {
                ip,
                category: "mail_exim_auth_fail",
                severity: "high",
                details: truncate_line(line, 160),
            });
        }
    }
    if low.contains("rejected rcpt") && low.contains('[') {
        if let Some(ip) = extract_ip_in_field(&low, "[") {
            return Some(SshAuthEvent::Failed {
                ip,
                category: "mail_exim_relay_probe",
                severity: "medium",
                details: truncate_line(line, 160),
            });
        }
    }
    None
}

/// Parses database server logs: PostgreSQL, MySQL/MariaDB, Redis, and MongoDB.
pub fn parse_database_log_line(line: &str) -> Option<SshAuthEvent> {
    let low = line.to_ascii_lowercase();
    // PostgreSQL
    if low.contains("password authentication failed for user")
        || low.contains("no pg_hba.conf entry for host")
    {
        if let Some(ip) = extract_ip_in_field(&low, "host \"")
            .or_else(|| extract_ip_in_field(&low, "host="))
            .or_else(|| extract_ip_in_field(&low, "client="))
            .or_else(|| extract_ip_in_field(&low, "["))
        {
            return Some(SshAuthEvent::Failed {
                ip,
                category: "db_postgres_auth_fail",
                severity: "high",
                details: truncate_line(line, 160),
            });
        }
    }
    if low.contains("connection authorized:") && low.contains("host=") {
        if let Some(ip) = extract_ip_in_field(&low, "host=") {
            return Some(SshAuthEvent::Accepted {
                ip,
                details: truncate_line(line, 160),
            });
        }
    }
    // MySQL / MariaDB
    if low.contains("access denied for user") && low.contains('@') {
        if let Some(ip) = extract_ip_in_field(&low, "@'")
            .or_else(|| extract_ip_in_field(&low, "@"))
        {
            return Some(SshAuthEvent::Failed {
                ip,
                category: "db_mysql_auth_fail",
                severity: "high",
                details: truncate_line(line, 160),
            });
        }
    }
    // Redis
    if low.contains("possible security attack detected")
        || (low.contains("redis") && (low.contains("wrongpass") || low.contains("auth failed")))
    {
        if let Some(ip) = extract_ip_in_field(&low, "from ")
            .or_else(|| extract_ip_in_field(&low, "client="))
            .or_else(|| extract_ip_in_field(&low, "ip="))
        {
            return Some(SshAuthEvent::Failed {
                ip,
                category: "db_redis_probe",
                severity: "high",
                details: truncate_line(line, 160),
            });
        }
    }
    // MongoDB (structured JSON or classic text)
    if (low.contains("authentication failed") || low.contains("scram-sha"))
        && (low.contains("mongod") || low.contains("\"remote\"") || low.contains("\"attr\""))
    {
        if let Some(ip) = extract_ip_in_field(&low, "\"remote\":\"")
            .or_else(|| extract_ip_in_field(&low, "remote\":\""))
            .or_else(|| extract_ip_after(&low, " from "))
        {
            return Some(SshAuthEvent::Failed {
                ip,
                category: "db_mongodb_auth_fail",
                severity: "high",
                details: truncate_line(line, 160),
            });
        }
    }
    None
}

fn truncate_line(s: &str, max_chars: usize) -> String {
    let mut it = s.trim().chars();
    let out: String = it.by_ref().take(max_chars).collect();
    if it.next().is_some() {
        format!("{out}…")
    } else {
        out
    }
}

// ---------------------------------------------------------------------------
// Dry-Run Log Calibration (Stage 3)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FpCandidate {
    pub sig_id: String,
    pub severity: String,
    pub sample_path: String,
    pub hit_count: u64,
    pub unique_ips: u64,
    pub status_200_count: u64,
    pub suggested_action: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AllowPathCandidate {
    pub method: String,
    pub path_prefix: String,
    pub hit_count: u64,
    pub unique_ips: u64,
    pub status_200_count: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AttackCandidate {
    pub ip: String,
    pub category: String,
    pub count: u64,
    pub sample_target: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiscoveredLog {
    pub path: String,
    pub format: String,
    pub size_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CalibrationReport {
    pub path: String,
    pub format: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub discovered_files: Vec<DiscoveredLog>,
    pub total_lines: u64,
    pub parsed_lines: u64,
    pub benign_2xx_lines: u64,
    pub error_4xx_lines: u64,
    pub auth_failed_lines: u64,
    pub auth_ok_lines: u64,
    pub fp_candidates: Vec<FpCandidate>,
    pub allow_path_candidates: Vec<AllowPathCandidate>,
    pub attack_candidates: Vec<AttackCandidate>,
}

fn is_skipped_log_filename(path: &Path) -> bool {
    let name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    if name.is_empty() || name.starts_with('.') {
        return true;
    }
    const SKIP_EXTS: &[&str] = &[
        ".gz", ".bz2", ".xz", ".zst", ".zip", ".tar", ".db", ".sqlite", ".journal", ".pid", ".sock",
    ];
    if SKIP_EXTS.iter().any(|ext| name.ends_with(ext)) {
        return true;
    }
    matches!(
        name.as_str(),
        "wtmp" | "btmp" | "lastlog" | "faillog" | "utmp" | "tallylog" | "alternatives.log" | "dpkg.log"
    )
}

/// Automatically detects a log file's format (`nginx`, `sshd_sftp`, `freepbx`, `freeswitch`)
/// by sampling up to 40 non-empty text lines (skips binary / compressed files).
pub fn detect_log_format(path: &Path) -> Option<&'static str> {
    if !path.is_file() || is_skipped_log_filename(path) {
        return None;
    }
    let meta = fs::metadata(path).ok()?;
    if meta.len() == 0 {
        return None;
    }
    let file = File::open(path).ok()?;
    let mut reader = BufReader::new(file);
    let mut buf = Vec::with_capacity(512);

    let mut nginx_score = 0u32;
    let mut ssh_score = 0u32;
    let mut freepbx_score = 0u32;
    let mut fs_score = 0u32;
    let mut mail_score = 0u32;
    let mut db_score = 0u32;
    let mut sampled = 0u32;

    while sampled < 40 {
        buf.clear();
        let Ok(n) = reader.read_until(b'\n', &mut buf) else {
            break;
        };
        if n == 0 {
            break;
        }
        // Reject binary files immediately
        if buf.contains(&0u8) {
            return None;
        }
        let line = String::from_utf8_lossy(&buf);
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        sampled += 1;
        if parse_nginx_access_line(trimmed).is_some() {
            nginx_score += 1;
        }
        if parse_sshd_sftp_line(trimmed).is_some() {
            ssh_score += 1;
        }
        if parse_asterisk_freepbx_line(trimmed).is_some() {
            freepbx_score += 1;
        }
        if parse_freeswitch_line(trimmed).is_some() {
            fs_score += 1;
        }
        if parse_mail_log_line(trimmed).is_some() {
            mail_score += 1;
        }
        if parse_database_log_line(trimmed).is_some() {
            db_score += 1;
        }
    }

    let path_low = path.to_string_lossy().to_ascii_lowercase();
    let best = [
        ("nginx", nginx_score, path_low.contains("nginx") || path_low.contains("angie") || path_low.contains("apache") || path_low.contains("access")),
        ("sshd_sftp", ssh_score, path_low.contains("auth.log") || path_low.contains("secure") || path_low.contains("sshd")),
        ("freepbx", freepbx_score, path_low.contains("asterisk") || path_low.contains("freepbx")),
        ("freeswitch", fs_score, path_low.contains("freeswitch")),
        ("mail", mail_score, path_low.contains("mail.log") || path_low.contains("maillog") || path_low.contains("dovecot") || path_low.contains("postfix") || path_low.contains("exim")),
        ("database", db_score, path_low.contains("postgres") || path_low.contains("mysql") || path_low.contains("mariadb") || path_low.contains("redis") || path_low.contains("mongo")),
    ];
    if let Some((fmt, _, _)) = best
        .into_iter()
        .filter(|(_, score, _)| *score > 0)
        .max_by_key(|(_, score, hint)| (*score, *hint as u8))
    {
        return Some(fmt);
    }

    // Path-based fallback for healthy service logs that have no auth failures in the first 40 lines
    // (e.g., normal Redis RDB save logs, quiet PostgreSQL/Mail/FreePBX logs).
    if path_low.contains("redis-server") || path_low.contains("/redis/") {
        return Some("database");
    }
    if path_low.contains("postgresql") || path_low.contains("/mysql/error") || path_low.contains("mariadb") || path_low.contains("mongod.log") {
        return Some("database");
    }
    if path_low.contains("/mail.log") || path_low.contains("/maillog") || path_low.contains("dovecot") || path_low.contains("exim4/mainlog") || path_low.contains("exim/main.log") {
        return Some("mail");
    }
    if path_low.contains("/asterisk/full") || path_low.contains("/asterisk/security") {
        return Some("freepbx");
    }
    if path_low.contains("freeswitch.log") {
        return Some("freeswitch");
    }
    if path_low.contains("/auth.log") || path_low.contains("/secure") {
        return Some("sshd_sftp");
    }
    if (path_low.contains("nginx") || path_low.contains("angie") || path_low.contains("apache")) && path_low.contains("access") {
        return Some("nginx");
    }
    None
}

fn walk_discover(
    dir: &Path,
    depth: usize,
    max_depth: usize,
    max_files: usize,
    out: &mut Vec<DiscoveredLog>,
) {
    if depth > max_depth || out.len() >= max_files {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut paths: Vec<std::path::PathBuf> = entries.filter_map(|e| e.ok().map(|x| x.path())).collect();
    paths.sort();
    for p in paths {
        if out.len() >= max_files {
            return;
        }
        let Ok(sym_meta) = fs::symlink_metadata(&p) else {
            continue;
        };
        if sym_meta.file_type().is_symlink() {
            continue;
        }
        if sym_meta.is_dir() {
            walk_discover(&p, depth + 1, max_depth, max_files, out);
        } else if sym_meta.is_file() {
            if let Some(fmt) = detect_log_format(&p) {
                out.push(DiscoveredLog {
                    path: p.display().to_string(),
                    format: fmt.to_string(),
                    size_bytes: sym_meta.len(),
                });
            }
        }
    }
}

/// Recursively discovers recognizable log files inside `root` (or inspects a single file).
/// Also discovers `journald://ssh` when systemd-journald is present (Debian 13+ without rsyslog).
/// Safely skips symlinks, binary files, and compressed archives.
pub fn discover_log_files(root: &Path, max_depth: usize, max_files: usize) -> Vec<DiscoveredLog> {
    let mut out = Vec::new();
    let root_s = root.to_string_lossy();
    if root_s.starts_with("journald://") {
        out.push(DiscoveredLog {
            path: root_s.to_string(),
            format: "sshd_sftp".to_string(),
            size_bytes: 0,
        });
        return out;
    }
    if root.is_file() {
        if let (Ok(meta), Some(fmt)) = (fs::metadata(root), detect_log_format(root)) {
            out.push(DiscoveredLog {
                path: root.display().to_string(),
                format: fmt.to_string(),
                size_bytes: meta.len(),
            });
        }
        return out;
    }
    if root.is_dir() {
        walk_discover(root, 0, max_depth.min(6), max_files.clamp(1, 256), &mut out);
        if root.join("journal").is_dir()
            && !out.iter().any(|d| d.format == "sshd_sftp")
            && std::path::Path::new("/usr/bin/journalctl").exists()
        {
            out.push(DiscoveredLog {
                path: "journald://ssh".to_string(),
                format: "sshd_sftp".to_string(),
                size_bytes: 0,
            });
        }
    }
    out
}

/// Safely extracts an IPv4/IPv6 address from a line using a linear `regex-automata` pattern.
/// Prefers the named capture group `(?P<ip>...)`, otherwise falls back to the first valid IP token.
pub fn extract_custom_ip(re: &Regex, line: &str) -> Option<String> {
    let mut caps = re.create_captures();
    re.captures(line, &mut caps);
    if !caps.is_match() {
        return None;
    }
    if let Some(m) = caps.get_group_by_name("ip") {
        let s = &line[m.start..m.end];
        if s.parse::<std::net::IpAddr>().is_ok() {
            return Some(s.to_string());
        }
    }
    line.split_whitespace()
        .map(|tok| tok.trim_matches(|c: char| matches!(c, ',' | ';' | '[' | ']' | '(' | ')' | ':' | '"')))
        .find(|tok| tok.parse::<std::net::IpAddr>().is_ok())
        .map(str::to_string)
}

/// Strictly read-only dry-run calibration over a single log file OR recursively across a log directory
/// (0 bans, 0 alerts). Pass `format = "auto"` (or a directory path) for automatic format detection.
pub fn analyze_log_dry_run(
    log_path: &Path,
    format: &str,
    max_lines: usize,
    sigdb: &CompiledSignatureDb,
    allow_paths: &AllowPathHandle,
    custom_regex: Option<&str>,
) -> Result<CalibrationReport, String> {
    let fmt = format.trim().to_ascii_lowercase();
    let limit = max_lines.clamp(100, 500_000);

    let targets: Vec<DiscoveredLog> = if log_path.is_dir() || fmt == "auto" || fmt.is_empty() {
        let found = discover_log_files(log_path, 4, 64);
        if found.is_empty() {
            return Err(format!(
                "No recognizable log files found in {}",
                log_path.display()
            ));
        }
        found
    } else {
        let meta = fs::metadata(log_path).map_err(|e| format!("open {}: {e}", log_path.display()))?;
        vec![DiscoveredLog {
            path: log_path.display().to_string(),
            format: fmt.clone(),
            size_bytes: meta.len(),
        }]
    };

    let custom_re = if fmt == "custom" {
        let pat = custom_regex
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "custom_regex is required for format=custom".to_string())?;
        Some(Regex::new(pat).map_err(|e| format!("invalid custom_regex: {e}"))?)
    } else {
        None
    };

    let mut report = CalibrationReport {
        path: log_path.display().to_string(),
        format: if log_path.is_dir() {
            "auto".to_string()
        } else {
            targets
                .first()
                .map(|t| t.format.clone())
                .unwrap_or_else(|| fmt.clone())
        },
        discovered_files: targets.clone(),
        total_lines: 0,
        parsed_lines: 0,
        benign_2xx_lines: 0,
        error_4xx_lines: 0,
        auth_failed_lines: 0,
        auth_ok_lines: 0,
        fp_candidates: Vec::new(),
        allow_path_candidates: Vec::new(),
        attack_candidates: Vec::new(),
    };

    #[derive(Default)]
    struct SigAgg {
        severity: String,
        sample_path: String,
        hits: u64,
        status_200: u64,
        ips: FxHashSet<String>,
    }
    #[derive(Default)]
    struct PathAgg {
        hits: u64,
        status_200: u64,
        ips: FxHashSet<String>,
    }
    #[derive(Default)]
    struct AtkAgg {
        category: String,
        count: u64,
        sample: String,
    }

    let mut sig_agg: FxHashMap<String, SigAgg> = FxHashMap::default();
    let mut path_agg: FxHashMap<(String, String), PathAgg> = FxHashMap::default();
    let mut atk_agg: FxHashMap<String, AtkAgg> = FxHashMap::default();
    let mut scratch = NormalizeScratch::with_capacity(256, 256);

    for target in &targets {
        if report.total_lines as usize >= limit {
            break;
        }
        let target_fmt = target.format.as_str();
        let remaining = limit.saturating_sub(report.total_lines as usize);
        let lines_iter: Box<dyn Iterator<Item = String>> = if let Some(unit) = target.path.strip_prefix("journald://") {
            let mut cmd = std::process::Command::new("journalctl");
            cmd.arg("--no-pager").arg("-o").arg("short").arg("-n").arg(remaining.min(50_000).to_string());
            if unit == "ssh" || unit == "sshd" {
                cmd.arg("-u").arg("ssh").arg("-u").arg("sshd");
            } else if !unit.is_empty() && unit != "all" {
                cmd.arg("-u").arg(unit);
            }
            let Ok(out) = cmd.output() else {
                continue;
            };
            let text = String::from_utf8_lossy(&out.stdout).into_owned();
            Box::new(text.lines().map(str::to_string).collect::<Vec<_>>().into_iter())
        } else {
            let Ok(file) = File::open(&target.path) else {
                continue;
            };
            let reader = BufReader::new(file);
            Box::new(reader.lines().filter_map(Result::ok))
        };

        for line in lines_iter {
            if report.total_lines as usize >= limit {
                break;
            }
            report.total_lines += 1;

            match target_fmt {
            "nginx" | "angie" | "apache" | "access" => {
                let Some(entry) = parse_nginx_access_line(&line) else {
                    continue;
                };
                report.parsed_lines += 1;
                let (p, q) = match entry.uri.split_once('?') {
                    Some((a, b)) => (a, b),
                    None => (entry.uri.as_str(), ""),
                };
                let method = entry.method.parse::<Method>().unwrap_or(Method::GET);
                let mut hdrs = HeaderMap::new();
                if let Ok(hv) = HeaderValue::from_str(&entry.user_agent) {
                    hdrs.insert("user-agent", hv);
                }

                if (200..300).contains(&entry.status) {
                    report.benign_2xx_lines += 1;
                    if path_agg.len() < 2048 || path_agg.contains_key(&(entry.method.clone(), p.to_string())) {
                        let pa = path_agg
                            .entry((entry.method.clone(), p.to_string()))
                            .or_default();
                        pa.hits += 1;
                        pa.status_200 += 1;
                        if pa.ips.len() < 128 {
                            pa.ips.insert(entry.ip.clone());
                        }
                    }
                } else if (400..500).contains(&entry.status) {
                    report.error_4xx_lines += 1;
                }

                if allow_paths.is_allowed(&method, p.as_bytes(), q.as_bytes(), &hdrs) {
                    continue;
                }

                if let Some(hit) = sigdb.inspect_raw(&method, p.as_bytes(), q.as_bytes(), &hdrs, b"", &mut scratch) {
                    let sa = sig_agg.entry(hit.meta.id.clone()).or_insert_with(|| SigAgg {
                        severity: format!("{:?}", hit.meta.severity).to_ascii_lowercase(),
                        sample_path: format!("{} {}", entry.method, truncate_line(&entry.uri, 100)),
                        hits: 0,
                        status_200: 0,
                        ips: FxHashSet::default(),
                    });
                    sa.hits += 1;
                    if (200..300).contains(&entry.status) {
                        sa.status_200 += 1;
                    }
                    if sa.ips.len() < 128 {
                        sa.ips.insert(entry.ip.clone());
                    }

                    if (400..500).contains(&entry.status) {
                        let aa = atk_agg.entry(entry.ip.clone()).or_insert_with(|| AtkAgg {
                            category: hit.meta.category.clone(),
                            count: 0,
                            sample: format!("{} {} ({})", entry.method, truncate_line(&entry.uri, 80), entry.status),
                        });
                        aa.count += 1;
                    }
                } else if entry.status == 401 || entry.status == 429 {
                    let aa = atk_agg.entry(entry.ip.clone()).or_insert_with(|| AtkAgg {
                        category: "log_http_bruteforce".into(),
                        count: 0,
                        sample: format!("{} {} ({})", entry.method, truncate_line(&entry.uri, 80), entry.status),
                    });
                    aa.count += 1;
                }
            }
            "sshd_sftp" | "ssh" | "sftp" | "auth" => {
                let Some(ev) = parse_sshd_sftp_line(&line) else {
                    continue;
                };
                report.parsed_lines += 1;
                match ev {
                    SshAuthEvent::Accepted { .. } => {
                        report.auth_ok_lines += 1;
                    }
                    SshAuthEvent::Failed { ip, category, details, .. } => {
                        report.auth_failed_lines += 1;
                        let aa = atk_agg.entry(ip).or_insert_with(|| AtkAgg {
                            category: category.to_string(),
                            count: 0,
                            sample: details,
                        });
                        aa.count += 1;
                    }
                }
            }
            "freepbx" | "asterisk" | "freeswitch" | "voip" | "sip" => {
                let parsed = match target_fmt {
                    "freeswitch" => parse_freeswitch_line(&line),
                    "freepbx" | "asterisk" => parse_asterisk_freepbx_line(&line),
                    _ => parse_asterisk_freepbx_line(&line)
                        .or_else(|| parse_freeswitch_line(&line)),
                };
                let Some(ev) = parsed else {
                    continue;
                };
                report.parsed_lines += 1;
                match ev {
                    SshAuthEvent::Accepted { .. } => {
                        report.auth_ok_lines += 1;
                    }
                    SshAuthEvent::Failed { ip, category, details, .. } => {
                        report.auth_failed_lines += 1;
                        let aa = atk_agg.entry(ip).or_insert_with(|| AtkAgg {
                            category: category.to_string(),
                            count: 0,
                            sample: details,
                        });
                        aa.count += 1;
                    }
                }
            }
            "mail" | "postfix" | "dovecot" | "exim" => {
                let Some(ev) = parse_mail_log_line(&line) else {
                    continue;
                };
                report.parsed_lines += 1;
                match ev {
                    SshAuthEvent::Accepted { .. } => report.auth_ok_lines += 1,
                    SshAuthEvent::Failed { ip, category, details, .. } => {
                        report.auth_failed_lines += 1;
                        let aa = atk_agg.entry(ip).or_insert_with(|| AtkAgg {
                            category: category.to_string(),
                            count: 0,
                            sample: details,
                        });
                        aa.count += 1;
                    }
                }
            }
            "database" | "db" | "postgres" | "postgresql" | "mysql" | "mariadb" | "redis" | "mongodb" => {
                let Some(ev) = parse_database_log_line(&line) else {
                    continue;
                };
                report.parsed_lines += 1;
                match ev {
                    SshAuthEvent::Accepted { .. } => report.auth_ok_lines += 1,
                    SshAuthEvent::Failed { ip, category, details, .. } => {
                        report.auth_failed_lines += 1;
                        let aa = atk_agg.entry(ip).or_insert_with(|| AtkAgg {
                            category: category.to_string(),
                            count: 0,
                            sample: details,
                        });
                        aa.count += 1;
                    }
                }
            }
            "custom" => {
                if let Some(re) = &custom_re {
                    if let Some(ip) = extract_custom_ip(re, &line) {
                        report.parsed_lines += 1;
                        report.auth_failed_lines += 1;
                        let aa = atk_agg.entry(ip).or_insert_with(|| AtkAgg {
                            category: "custom_log_match".into(),
                            count: 0,
                            sample: truncate_line(&line, 120),
                        });
                        aa.count += 1;
                    }
                }
            }
            _ => {
                return Err(format!("Unsupported format '{target_fmt}' (use auto, nginx, sshd_sftp, freepbx, freeswitch, voip, mail, database, or custom)"));
            }
        }
      }
    }

    let mut fp_list: Vec<FpCandidate> = sig_agg
        .into_iter()
        .map(|(sig_id, sa)| {
            let suggested = if sa.status_200 > 0 {
                "disable_or_allow_path"
            } else {
                "review"
            };
            FpCandidate {
                sig_id,
                severity: sa.severity,
                sample_path: sa.sample_path,
                hit_count: sa.hits,
                unique_ips: sa.ips.len() as u64,
                status_200_count: sa.status_200,
                suggested_action: suggested.to_string(),
            }
        })
        .collect();
    fp_list.sort_by(|a, b| {
        b.status_200_count
            .cmp(&a.status_200_count)
            .then_with(|| b.unique_ips.cmp(&a.unique_ips))
            .then_with(|| b.hit_count.cmp(&a.hit_count))
    });
    fp_list.truncate(MAX_DRY_RUN_CANDIDATES);
    report.fp_candidates = fp_list;

    let mut allow_list: Vec<AllowPathCandidate> = path_agg
        .into_iter()
        .filter(|(_, pa)| pa.status_200 >= 2 && !pa.ips.is_empty())
        .map(|((method, path_prefix), pa)| AllowPathCandidate {
            method,
            path_prefix,
            hit_count: pa.hits,
            unique_ips: pa.ips.len() as u64,
            status_200_count: pa.status_200,
        })
        .collect();
    allow_list.sort_by(|a, b| {
        b.unique_ips
            .cmp(&a.unique_ips)
            .then_with(|| b.hit_count.cmp(&a.hit_count))
    });
    allow_list.truncate(MAX_DRY_RUN_CANDIDATES);
    report.allow_path_candidates = allow_list;

    let mut atk_list: Vec<AttackCandidate> = atk_agg
        .into_iter()
        .map(|(ip, aa)| AttackCandidate {
            ip,
            category: aa.category,
            count: aa.count,
            sample_target: aa.sample,
        })
        .collect();
    atk_list.sort_by(|a, b| b.count.cmp(&a.count));
    atk_list.truncate(MAX_DRY_RUN_CANDIDATES);
    report.attack_candidates = atk_list;

    Ok(report)
}
