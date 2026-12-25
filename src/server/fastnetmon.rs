//! Carrier-grade FastNetMon (Community & Advanced) integration.
//! Designed for 100-400 Gbps ISP backbones:
//! - Strictly control-plane webhook (`ban`, `unban`, `attack_details`) — never mirrors transit packets.
//! - Modes: `signal_only` (default, safest at carrier scale) and `sync_bans` (rate-limited + TTL).
//! - Optional `protected_prefixes` CIDR filter so transit-only attacks are ignored.
//! - Strict ban ownership: `unban` removes only `fastnetmon:`-prefixed bans.
//! - Optional outbound FastNetMon Advanced REST API blackhole/unban client with hard active cap.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{HashSet, VecDeque};
use std::fs::{self, OpenOptions};
use std::io::Write;
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};
use subtle::ConstantTimeEq;

use crate::analyzer::ipset::{parse_target, IpSet};
use crate::analyzer::Engine;
use crate::server::deploy::mask_secret;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FastNetMonSettings {
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// `"signal_only"` (default, carrier-safe) or `"sync_bans"` (rate-limited nftables/cluster bans)
    #[serde(default = "default_mode")]
    pub mode: String,
    #[serde(default)]
    pub webhook_token_override: String,
    #[serde(default)]
    pub protected_prefixes: Vec<String>,
    #[serde(default = "default_under_attack_ttl")]
    pub under_attack_ttl_secs: u64,
    #[serde(default = "default_ban_ttl")]
    pub ban_ttl_secs: u64,
    #[serde(default = "default_max_bans_per_min")]
    pub max_bans_per_min: u32,
    // FastNetMon Advanced outbound REST API (optional)
    #[serde(default)]
    pub adv_api_url: String,
    #[serde(default)]
    pub adv_api_user: String,
    #[serde(default)]
    pub adv_api_pass_override: String,
    #[serde(default)]
    pub adv_auto_blackhole: bool,
    #[serde(default = "default_max_blackholes")]
    pub adv_max_active_blackholes: usize,
}

fn default_true() -> bool {
    true
}
fn default_mode() -> String {
    "signal_only".to_string()
}
fn default_under_attack_ttl() -> u64 {
    120
}
fn default_ban_ttl() -> u64 {
    3_600
}
fn default_max_bans_per_min() -> u32 {
    60
}
fn default_max_blackholes() -> usize {
    16
}

impl Default for FastNetMonSettings {
    fn default() -> Self {
        Self {
            enabled: true,
            mode: default_mode(),
            webhook_token_override: String::new(),
            protected_prefixes: Vec::new(),
            under_attack_ttl_secs: default_under_attack_ttl(),
            ban_ttl_secs: default_ban_ttl(),
            max_bans_per_min: default_max_bans_per_min(),
            adv_api_url: String::new(),
            adv_api_user: String::new(),
            adv_api_pass_override: String::new(),
            adv_auto_blackhole: false,
            adv_max_active_blackholes: default_max_blackholes(),
        }
    }
}

impl FastNetMonSettings {
    pub fn normalized(mut self) -> Self {
        let m = self.mode.trim().to_ascii_lowercase();
        self.mode = if m == "sync_bans" {
            "sync_bans".to_string()
        } else {
            "signal_only".to_string()
        };
        self.webhook_token_override = self.webhook_token_override.trim().to_string();
        self.protected_prefixes = self
            .protected_prefixes
            .into_iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty() && parse_target(s).is_some())
            .collect();
        self.under_attack_ttl_secs = self.under_attack_ttl_secs.clamp(15, 900);
        self.ban_ttl_secs = self.ban_ttl_secs.clamp(60, 86_400);
        self.max_bans_per_min = self.max_bans_per_min.clamp(1, 1_000);
        self.adv_api_url = self.adv_api_url.trim().trim_end_matches('/').to_string();
        self.adv_api_user = self.adv_api_user.trim().to_string();
        self.adv_api_pass_override = self.adv_api_pass_override.trim().to_string();
        self.adv_max_active_blackholes = self.adv_max_active_blackholes.clamp(1, 256);
        self
    }
}

fn settings_path(data_dir: &Path) -> PathBuf {
    data_dir.join("fastnetmon_settings.json")
}

pub fn load_settings(data_dir: &Path) -> FastNetMonSettings {
    if data_dir.as_os_str().is_empty() {
        return FastNetMonSettings::default();
    }
    let Ok(bytes) = fs::read(settings_path(data_dir)) else {
        return FastNetMonSettings::default();
    };
    serde_json::from_slice::<FastNetMonSettings>(&bytes)
        .map(FastNetMonSettings::normalized)
        .unwrap_or_default()
}

pub fn save_settings(data_dir: &Path, settings: &FastNetMonSettings) -> Result<(), String> {
    if data_dir.as_os_str().is_empty() {
        return Ok(());
    }
    fs::create_dir_all(data_dir).map_err(|e| format!("create data_dir: {e}"))?;
    let tmp = data_dir.join("fastnetmon_settings.json.tmp");
    let data = serde_json::to_vec_pretty(settings).map_err(|e| format!("serialize: {e}"))?;
    let mut opts = OpenOptions::new();
    opts.create(true).write(true).truncate(true);
    #[cfg(unix)]
    opts.mode(0o600);
    let mut f = opts.open(&tmp).map_err(|e| format!("open tmp: {e}"))?;
    f.write_all(&data).map_err(|e| format!("write tmp: {e}"))?;
    f.sync_all().ok();
    drop(f);
    fs::rename(&tmp, settings_path(data_dir)).map_err(|e| format!("rename: {e}"))?;
    Ok(())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FastNetMonWebhookReq {
    /// `"ban"`, `"unban"`, or `"attack_details"`
    pub action: String,
    /// Attacking or attacked IP reported by FastNetMon
    #[serde(default)]
    pub ip: String,
    /// Optional target IP/prefix being attacked (used for `protected_prefixes` filter)
    #[serde(default)]
    pub target_ip: String,
    #[serde(default)]
    pub attack_type: String,
    #[serde(default)]
    pub direction: String,
    #[serde(default)]
    pub pps: u64,
    #[serde(default)]
    pub mbps: f64,
    #[serde(default)]
    pub gbps: f64,
    #[serde(default)]
    pub flows: u64,
    #[serde(default)]
    pub details: String,
    #[serde(default)]
    pub origin_agent_id: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct FastNetMonWave {
    pub active: bool,
    pub until: Option<DateTime<Utc>>,
    pub last_action: String,
    pub last_ip: String,
    pub last_attack_type: String,
    pub last_direction: String,
    pub last_pps: u64,
    pub last_gbps: f64,
    pub last_seen: Option<DateTime<Utc>>,
}

struct RuntimeInner {
    settings: FastNetMonSettings,
    prefix_set: IpSet,
    env_webhook_token: String,
    env_adv_pass: String,
    under_attack_until: Option<DateTime<Utc>>,
    ban_timestamps: VecDeque<Instant>,
    active_blackholes: HashSet<String>,
    events_received: u64,
    bans_applied: u64,
    unbans_applied: u64,
    skipped_prefix: u64,
    skipped_whitelist: u64,
    skipped_ratelimit: u64,
    last_action: String,
    last_ip: String,
    last_attack_type: String,
    last_direction: String,
    last_pps: u64,
    last_gbps: f64,
    last_origin_agent_id: String,
    last_seen: Option<DateTime<Utc>>,
    agent_upstream: Option<(String, String, String)>, // (server_url, agent_id, agent_token)
}

#[derive(Clone)]
pub struct FastNetMonState(Arc<RwLock<RuntimeInner>>);

fn build_prefix_set(prefixes: &[String]) -> IpSet {
    let mut set = IpSet::default();
    for p in prefixes {
        if let Some(t) = parse_target(p) {
            set.insert(t);
        }
    }
    set
}

impl FastNetMonState {
    pub fn new(
        settings: FastNetMonSettings,
        env_webhook_token: String,
        env_adv_pass: String,
    ) -> Self {
        let norm = settings.normalized();
        let prefix_set = build_prefix_set(&norm.protected_prefixes);
        Self(Arc::new(RwLock::new(RuntimeInner {
            settings: norm,
            prefix_set,
            env_webhook_token: env_webhook_token.trim().to_string(),
            env_adv_pass: env_adv_pass.trim().to_string(),
            under_attack_until: None,
            ban_timestamps: VecDeque::new(),
            active_blackholes: HashSet::new(),
            events_received: 0,
            bans_applied: 0,
            unbans_applied: 0,
            skipped_prefix: 0,
            skipped_whitelist: 0,
            skipped_ratelimit: 0,
            last_action: String::new(),
            last_ip: String::new(),
            last_attack_type: String::new(),
            last_direction: String::new(),
            last_pps: 0,
            last_gbps: 0.0,
            last_origin_agent_id: String::new(),
            last_seen: None,
            agent_upstream: None,
        })))
    }

    pub fn set_agent_upstream(&self, server_url: String, agent_id: String, agent_token: String) {
        let base = server_url.trim().trim_end_matches('/').to_string();
        if base.is_empty() || agent_id.trim().is_empty() {
            return;
        }
        self.0.write().expect("fnm lock").agent_upstream =
            Some((base, agent_id.trim().to_string(), agent_token.trim().to_string()));
    }

    pub fn agent_upstream(&self) -> Option<(String, String, String)> {
        self.0.read().expect("fnm lock").agent_upstream.clone()
    }

    pub fn settings(&self) -> FastNetMonSettings {
        self.0.read().expect("fnm lock").settings.clone()
    }

    pub fn update_settings(&self, next: FastNetMonSettings) {
        let norm = next.normalized();
        let pset = build_prefix_set(&norm.protected_prefixes);
        let mut g = self.0.write().expect("fnm lock");
        g.settings = norm;
        g.prefix_set = pset;
    }

    pub fn verify_webhook_token(&self, provided: &str, fallback_admin_token: &str) -> bool {
        let g = self.0.read().expect("fnm lock");
        let expected = if !g.settings.webhook_token_override.is_empty() {
            g.settings.webhook_token_override.as_str()
        } else if !g.env_webhook_token.is_empty() {
            g.env_webhook_token.as_str()
        } else {
            fallback_admin_token.trim()
        };
        if expected.is_empty() {
            return true;
        }
        let p = provided.trim();
        if p.is_empty() {
            return false;
        }
        p.as_bytes().ct_eq(expected.as_bytes()).into()
    }

    pub fn is_external_under_attack(&self) -> bool {
        let g = self.0.read().expect("fnm lock");
        g.under_attack_until
            .map(|u| Utc::now() < u)
            .unwrap_or(false)
    }

    pub fn matches_protected_prefix(&self, ip_str: &str) -> bool {
        let g = self.0.read().expect("fnm lock");
        if g.settings.protected_prefixes.is_empty() {
            return true;
        }
        let Some(t) = parse_target(ip_str.trim()) else {
            return false;
        };
        g.prefix_set.overlaps_target(t)
    }

    pub fn check_and_record_ban_quota(&self) -> bool {
        let mut g = self.0.write().expect("fnm lock");
        let now = Instant::now();
        while let Some(&front) = g.ban_timestamps.front() {
            if now.duration_since(front) >= Duration::from_secs(60) {
                g.ban_timestamps.pop_front();
            } else {
                break;
            }
        }
        if g.ban_timestamps.len() >= g.settings.max_bans_per_min as usize {
            g.skipped_ratelimit += 1;
            return false;
        }
        g.ban_timestamps.push_back(now);
        true
    }

    pub fn record_signal(&self, req: &FastNetMonWebhookReq) {
        let mut g = self.0.write().expect("fnm lock");
        let now = Utc::now();
        let ttl = g.settings.under_attack_ttl_secs as i64;
        g.events_received += 1;
        g.under_attack_until = Some(now + chrono::Duration::seconds(ttl));
        g.last_action = req.action.trim().to_ascii_lowercase();
        g.last_ip = req.ip.trim().to_string();
        g.last_attack_type = req.attack_type.trim().to_string();
        g.last_direction = req.direction.trim().to_string();
        g.last_pps = req.pps;
        g.last_gbps = if req.gbps > 0.0 {
            req.gbps
        } else {
            req.mbps / 1000.0
        };
        g.last_origin_agent_id = req.origin_agent_id.trim().to_string();
        g.last_seen = Some(now);
    }

    pub fn bump_ban(&self) {
        self.0.write().expect("fnm lock").bans_applied += 1;
    }
    pub fn bump_unban(&self) {
        self.0.write().expect("fnm lock").unbans_applied += 1;
    }
    pub fn bump_skipped_prefix(&self) {
        self.0.write().expect("fnm lock").skipped_prefix += 1;
    }
    pub fn bump_skipped_whitelist(&self) {
        self.0.write().expect("fnm lock").skipped_whitelist += 1;
    }

    pub fn settings_json(&self) -> Value {
        let g = self.0.read().expect("fnm lock");
        let tok_src = if !g.settings.webhook_token_override.is_empty() {
            "settings"
        } else if !g.env_webhook_token.is_empty() {
            "env"
        } else {
            "admin_fallback"
        };
        let active_tok = if !g.settings.webhook_token_override.is_empty() {
            g.settings.webhook_token_override.as_str()
        } else {
            g.env_webhook_token.as_str()
        };
        let adv_pass = if !g.settings.adv_api_pass_override.is_empty() {
            g.settings.adv_api_pass_override.as_str()
        } else {
            g.env_adv_pass.as_str()
        };
        json!({
            "enabled": g.settings.enabled,
            "mode": g.settings.mode,
            "webhook_token_configured": !active_tok.is_empty(),
            "webhook_token_masked": mask_secret(active_tok),
            "webhook_token_source": tok_src,
            "protected_prefixes": g.settings.protected_prefixes,
            "under_attack_ttl_secs": g.settings.under_attack_ttl_secs,
            "ban_ttl_secs": g.settings.ban_ttl_secs,
            "max_bans_per_min": g.settings.max_bans_per_min,
            "adv_api_url": g.settings.adv_api_url,
            "adv_api_user": g.settings.adv_api_user,
            "adv_api_pass_configured": !adv_pass.is_empty(),
            "adv_auto_blackhole": g.settings.adv_auto_blackhole,
            "adv_max_active_blackholes": g.settings.adv_max_active_blackholes,
        })
    }

    pub fn status_json(&self) -> Value {
        let g = self.0.read().expect("fnm lock");
        let active = g
            .under_attack_until
            .map(|u| Utc::now() < u)
            .unwrap_or(false);
        let mut bhs: Vec<String> = g.active_blackholes.iter().cloned().collect();
        bhs.sort();
        json!({
            "enabled": g.settings.enabled,
            "mode": g.settings.mode,
            "under_attack": active,
            "under_attack_until": g.under_attack_until.map(|t| t.to_rfc3339_opts(chrono::SecondsFormat::Millis, true)),
            "events_received": g.events_received,
            "bans_applied": g.bans_applied,
            "unbans_applied": g.unbans_applied,
            "skipped_prefix": g.skipped_prefix,
            "skipped_whitelist": g.skipped_whitelist,
            "skipped_ratelimit": g.skipped_ratelimit,
            "active_blackholes": bhs,
            "wave": {
                "last_action": g.last_action,
                "last_ip": g.last_ip,
                "last_attack_type": g.last_attack_type,
                "last_direction": g.last_direction,
                "last_pps": g.last_pps,
                "last_gbps": (g.last_gbps * 1000.0).round() / 1000.0,
                "last_origin_agent_id": g.last_origin_agent_id,
                "last_seen": g.last_seen.map(|t| t.to_rfc3339_opts(chrono::SecondsFormat::Millis, true)),
            }
        })
    }

    fn adv_creds(&self) -> (String, String, String, usize) {
        let g = self.0.read().expect("fnm lock");
        let pass = if !g.settings.adv_api_pass_override.is_empty() {
            g.settings.adv_api_pass_override.clone()
        } else {
            g.env_adv_pass.clone()
        };
        (
            g.settings.adv_api_url.clone(),
            g.settings.adv_api_user.clone(),
            pass,
            g.settings.adv_max_active_blackholes,
        )
    }

    /// Sends an outbound FastNetMon Advanced REST API blackhole (`PUT /blackhole/{ip}`).
    pub async fn adv_blackhole(
        &self,
        ip: &str,
        engine: &Engine,
        is_agent_ip: bool,
    ) -> Result<(), String> {
        let target = ip.trim();
        if parse_target(target).is_none() {
            return Err("invalid IP/CIDR target".into());
        }
        if engine.is_whitelisted_str(target) || is_agent_ip {
            return Err("refusing to blackhole whitelisted or cluster agent IP".into());
        }
        if engine.is_learning_mode_active() {
            return Err("learning mode is active; outbound blackhole suppressed".into());
        }
        let (url, user, pass, cap) = self.adv_creds();
        if url.is_empty() {
            return Err("adv_api_url is not configured".into());
        }
        {
            let g = self.0.read().expect("fnm lock");
            if !g.active_blackholes.contains(target) && g.active_blackholes.len() >= cap {
                return Err(format!("active blackhole cap reached ({cap})"));
            }
        }
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(5))
            .no_proxy()
            .build()
            .map_err(|e| format!("http client: {e}"))?;
        let mut req = client.put(format!("{url}/blackhole/{target}"));
        if !user.is_empty() {
            req = req.basic_auth(user, Some(pass));
        }
        let resp = req.send().await.map_err(|e| format!("fnm api: {e}"))?;
        if !resp.status().is_success() {
            return Err(format!("fnm api HTTP {}", resp.status()));
        }
        self.0
            .write()
            .expect("fnm lock")
            .active_blackholes
            .insert(target.to_string());
        Ok(())
    }

    /// Removes an outbound FastNetMon Advanced blackhole (`DELETE /blackhole/{ip}`).
    pub async fn adv_unblackhole(&self, ip: &str) -> Result<(), String> {
        let target = ip.trim();
        if parse_target(target).is_none() {
            return Err("invalid IP/CIDR target".into());
        }
        let (url, user, pass, _) = self.adv_creds();
        if url.is_empty() {
            return Err("adv_api_url is not configured".into());
        }
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(5))
            .no_proxy()
            .build()
            .map_err(|e| format!("http client: {e}"))?;
        let mut req = client.delete(format!("{url}/blackhole/{target}"));
        if !user.is_empty() {
            req = req.basic_auth(user, Some(pass));
        }
        let resp = req.send().await.map_err(|e| format!("fnm api: {e}"))?;
        if !resp.status().is_success() {
            return Err(format!("fnm api HTTP {}", resp.status()));
        }
        self.0.write().expect("fnm lock").active_blackholes.remove(target);
        Ok(())
    }
}
