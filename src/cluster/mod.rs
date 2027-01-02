use axum::extract::{ConnectInfo, Path, Query, State};
use axum::http::header::AUTHORIZATION;
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use chrono::{DateTime, Utc};
use clap::ValueEnum;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};
use subtle::ConstantTimeEq;
use tracing::{debug, info, warn};

use crate::analyzer::{
    canonicalize_ip, is_intrinsic_safe_ip, normalize_block_duration_seconds, parse_target, Engine,
    Event,
};
use crate::server::AppState;

const MAX_DELTA_LOG: usize = 10_000;
const AGENT_ONLINE_TTL_SECS: i64 = 30;

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RunMode {
    Standalone,
    Server,
    Agent,
}

const MAX_PPS_HISTORY: usize = 60;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PpsSample {
    pub ts: DateTime<Utc>,
    pub pps: u64,
    #[serde(default)]
    pub under_attack: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentRecord {
    pub agent_id: String,
    pub remote_ip: String,
    pub region: String,
    pub version: String,
    pub bundle_version: String,
    pub policy: String,
    pub last_seen: DateTime<Utc>,
    pub local_bans: u64,
    #[serde(default)]
    pub nft_drop_packets: u64,
    #[serde(default)]
    pub nft_drop_bytes: u64,
    #[serde(default)]
    pub local_blocked_drops: u64,
    pub events_reported: u64,
    #[serde(default)]
    pub under_attack: bool,
    #[serde(default)]
    pub current_pps: u64,
    #[serde(default)]
    pub peak_pps: u64,
    #[serde(default)]
    pub wave: Option<crate::analyzer::smokescreen::FloodWaveSummary>,
    #[serde(default)]
    pub pps_history: Vec<PpsSample>,
    pub revoked: bool,
    pub status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BanDelta {
    pub seq: u64,
    pub op: String, // "add" | "remove"
    pub target: String,
    pub reason: String,
    pub duration_seconds: u64,
    pub origin_agent_id: String,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HeartbeatReq {
    pub agent_id: String,
    #[serde(default)]
    pub region: String,
    #[serde(default)]
    pub version: String,
    #[serde(default)]
    pub bundle_version: String,
    #[serde(default)]
    pub local_bans: u64,
    #[serde(default)]
    pub nft_drop_packets: u64,
    #[serde(default)]
    pub nft_drop_bytes: u64,
    #[serde(default)]
    pub local_blocked_drops: u64,
    #[serde(default)]
    pub active_sigs: usize,
    #[serde(default)]
    pub under_attack: bool,
    #[serde(default)]
    pub current_pps: u64,
    #[serde(default)]
    pub peak_pps: u64,
    #[serde(default)]
    pub wave: Option<crate::analyzer::smokescreen::FloodWaveSummary>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReportedBan {
    pub target: String,
    pub reason: String,
    #[serde(default)]
    pub duration_seconds: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ReportReq {
    pub agent_id: String,
    #[serde(default)]
    pub events: Vec<Event>,
    #[serde(default)]
    pub bans: Vec<ReportedBan>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct DeltaQuery {
    #[serde(default)]
    pub since_seq: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeltaResp {
    pub latest_seq: u64,
    pub full_sync: bool,
    pub deltas: Vec<BanDelta>,
}

struct ClusterInner {
    agents: HashMap<String, AgentRecord>,
    deltas: Vec<BanDelta>,
    agent_ips: HashSet<String>,
    ddos_chart_state: HashMap<String, (bool, Option<Instant>)>,
}

/// Central server cluster coordinator (003-agent-server-cluster).
pub struct ClusterState {
    pub mode: RunMode,
    agent_token: RwLock<String>,
    online_ttl_secs: AtomicU64,
    bundle_version: RwLock<String>,
    canary_agents: RwLock<Vec<String>>,
    next_seq: AtomicU64,
    inner: RwLock<ClusterInner>,
}

impl ClusterState {
    pub fn new(mode: RunMode, agent_token: String, bundle_version: String) -> Self {
        Self {
            mode,
            agent_token: RwLock::new(agent_token.trim().to_string()),
            online_ttl_secs: AtomicU64::new(AGENT_ONLINE_TTL_SECS as u64),
            bundle_version: RwLock::new(bundle_version),
            canary_agents: RwLock::new(Vec::new()),
            next_seq: AtomicU64::new(0),
            inner: RwLock::new(ClusterInner {
                agents: HashMap::new(),
                deltas: Vec::new(),
                agent_ips: HashSet::new(),
                ddos_chart_state: HashMap::new(),
            }),
        }
    }

    pub fn agent_token(&self) -> String {
        self.agent_token.read().expect("agent_token").clone()
    }

    pub fn set_agent_token(&self, token: String) {
        *self.agent_token.write().expect("agent_token") = token.trim().to_string();
    }

    pub fn online_ttl_secs(&self) -> u64 {
        self.online_ttl_secs.load(Ordering::Relaxed)
    }

    pub fn set_online_ttl_secs(&self, secs: u64) {
        self.online_ttl_secs
            .store(secs.clamp(10, 300), Ordering::Relaxed);
    }

    pub fn bundle_version(&self) -> String {
        self.bundle_version.read().expect("bundle_version").clone()
    }

    pub fn set_bundle_version(&self, ver: String) {
        *self.bundle_version.write().expect("bundle_version") = ver;
    }

    pub fn set_canary_agents(&self, agents: Vec<String>) {
        *self.canary_agents.write().expect("canary_agents") = agents
            .into_iter()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
    }

    pub fn is_canary_allowed(&self, agent_id: &str) -> bool {
        let list = self.canary_agents.read().expect("canary_agents");
        list.is_empty() || list.iter().any(|a| a == agent_id)
    }

    pub fn verify_agent_token(&self, headers: &HeaderMap) -> bool {
        let tok = self.agent_token.read().expect("agent_token");
        if tok.is_empty() {
            return true;
        }
        let provided = headers
            .get(AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.strip_prefix("Bearer "))
            .map(str::trim)
            .unwrap_or("");
        if provided.is_empty() {
            return false;
        }
        provided.as_bytes().ct_eq(tok.as_bytes()).into()
    }

    pub fn latest_seq(&self) -> u64 {
        self.next_seq.load(Ordering::Relaxed)
    }

    pub fn is_registered_agent_ip(&self, ip: &str) -> bool {
        let g = self.inner.read().expect("cluster lock");
        g.agent_ips.contains(ip)
    }

    pub fn is_agent_revoked(&self, agent_id: &str) -> bool {
        let g = self.inner.read().expect("cluster lock");
        g.agents.get(agent_id).map(|a| a.revoked).unwrap_or(false)
    }

    pub fn record_ban_delta(
        &self,
        op: &str,
        target: &str,
        reason: &str,
        duration_seconds: u64,
        origin_agent_id: &str,
    ) -> BanDelta {
        let seq = self.next_seq.fetch_add(1, Ordering::Relaxed) + 1;
        let delta = BanDelta {
            seq,
            op: op.to_string(),
            target: target.to_string(),
            reason: reason.to_string(),
            duration_seconds,
            origin_agent_id: origin_agent_id.to_string(),
            created_at: Utc::now(),
        };
        let mut g = self.inner.write().expect("cluster lock");
        g.deltas.push(delta.clone());
        if g.deltas.len() > MAX_DELTA_LOG {
            let drain = g.deltas.len() - MAX_DELTA_LOG;
            g.deltas.drain(0..drain);
        }
        delta
    }

    pub fn record_heartbeat(&self, req: &HeartbeatReq, remote_ip: &str) -> AgentRecord {
        let now = Utc::now();
        let mut g = self.inner.write().expect("cluster lock");
        if !remote_ip.is_empty() {
            g.agent_ips.insert(remote_ip.to_string());
        }
        let rec = g
            .agents
            .entry(req.agent_id.clone())
            .or_insert_with(|| AgentRecord {
                agent_id: req.agent_id.clone(),
                remote_ip: remote_ip.to_string(),
                region: req.region.clone(),
                version: req.version.clone(),
                bundle_version: req.bundle_version.clone(),
                policy: "propagate_all".into(),
                last_seen: now,
                local_bans: req.local_bans,
                nft_drop_packets: req.nft_drop_packets,
                nft_drop_bytes: req.nft_drop_bytes,
                local_blocked_drops: req.local_blocked_drops,
                events_reported: 0,
                under_attack: req.under_attack,
                current_pps: req.current_pps,
                peak_pps: req.peak_pps.max(req.current_pps),
                wave: req.wave.clone(),
                pps_history: Vec::with_capacity(MAX_PPS_HISTORY),
                revoked: false,
                status: "online".into(),
            });
        rec.remote_ip = remote_ip.to_string();
        if !req.region.is_empty() {
            rec.region = req.region.clone();
        }
        if !req.version.is_empty() {
            rec.version = req.version.clone();
        }
        if !req.bundle_version.is_empty() {
            rec.bundle_version = req.bundle_version.clone();
        }
        rec.local_bans = req.local_bans;
        rec.nft_drop_packets = req.nft_drop_packets;
        rec.nft_drop_bytes = req.nft_drop_bytes;
        rec.local_blocked_drops = req.local_blocked_drops;
        rec.under_attack = req.under_attack;
        rec.current_pps = req.current_pps;
        rec.peak_pps = rec.peak_pps.max(req.peak_pps).max(req.current_pps);
        if req.wave.is_some() {
            rec.wave = req.wave.clone();
        }
        rec.pps_history.push(PpsSample {
            ts: now,
            pps: req.current_pps,
            under_attack: req.under_attack,
        });
        if rec.pps_history.len() > MAX_PPS_HISTORY {
            let drain = rec.pps_history.len() - MAX_PPS_HISTORY;
            rec.pps_history.drain(0..drain);
        }
        rec.last_seen = now;
        rec.status = if rec.revoked {
            "revoked".into()
        } else {
            "online".into()
        };
        rec.clone()
    }

    /// Returns `true` when an agent transitions into `under_attack` or stays under attack
    /// past `cooldown`, ensuring Telegram receives a PPS chart without spamming.
    pub fn should_send_ddos_chart(
        &self,
        agent_id: &str,
        under_attack: bool,
        cooldown: Duration,
    ) -> bool {
        let now = Instant::now();
        let mut g = self.inner.write().expect("cluster lock");
        let entry = g
            .ddos_chart_state
            .entry(agent_id.to_string())
            .or_insert((false, None));
        let (was_ua, last_sent) = *entry;
        if !under_attack {
            entry.0 = false;
            return false;
        }
        let elapsed_ok = last_sent
            .map(|t| now.duration_since(t) >= cooldown)
            .unwrap_or(true);
        if (!was_ua || elapsed_ok) && elapsed_ok {
            *entry = (true, Some(now));
            true
        } else {
            entry.0 = true;
            false
        }
    }

    pub fn list_agents(&self) -> Vec<AgentRecord> {
        let now = Utc::now();
        let ttl = self.online_ttl_secs.load(Ordering::Relaxed) as i64;
        let g = self.inner.read().expect("cluster lock");
        let mut out: Vec<AgentRecord> = g
            .agents
            .values()
            .cloned()
            .map(|mut a| {
                if a.revoked {
                    a.status = "revoked".into();
                } else if (now - a.last_seen).num_seconds() <= ttl {
                    a.status = "online".into();
                } else {
                    a.status = "offline".into();
                }
                a
            })
            .collect();
        out.sort_by(|a, b| a.agent_id.cmp(&b.agent_id));
        out
    }

    pub fn revoke_agent(&self, agent_id: &str) -> bool {
        let mut g = self.inner.write().expect("cluster lock");
        if let Some(a) = g.agents.get_mut(agent_id) {
            a.revoked = true;
            a.status = "revoked".into();
            return true;
        }
        false
    }

    pub fn bump_events(&self, agent_id: &str, count: u64) {
        let mut g = self.inner.write().expect("cluster lock");
        if let Some(a) = g.agents.get_mut(agent_id) {
            a.events_reported = a.events_reported.saturating_add(count);
            a.last_seen = Utc::now();
        }
    }

    pub fn deltas_since(&self, since_seq: u64) -> DeltaResp {
        let latest_seq = self.latest_seq();
        let g = self.inner.read().expect("cluster lock");
        let oldest = g.deltas.first().map(|d| d.seq).unwrap_or(latest_seq + 1);
        let full_sync = since_seq > 0 && since_seq + 1 < oldest;
        let deltas = g
            .deltas
            .iter()
            .filter(|d| d.seq > since_seq)
            .cloned()
            .collect();
        DeltaResp {
            latest_seq,
            full_sync,
            deltas,
        }
    }
}

fn peer_ip_str(headers: &HeaderMap, peer: Option<SocketAddr>) -> String {
    let remote = peer.map(|s| canonicalize_ip(s.ip()));
    if remote.map(is_intrinsic_safe_ip).unwrap_or(false) {
        if let Some(real) = headers.get("x-real-ip").and_then(|v| v.to_str().ok()) {
            if let Ok(ip) = real.trim().parse::<std::net::IpAddr>() {
                return canonicalize_ip(ip).to_string();
            }
        }
    }
    remote.map(|ip| ip.to_string()).unwrap_or_default()
}

pub async fn handle_heartbeat(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    peer: Option<axum::extract::Extension<ConnectInfo<SocketAddr>>>,
    Json(req): Json<HeartbeatReq>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    if !state.cluster.verify_agent_token(&headers) {
        return Err((
            StatusCode::UNAUTHORIZED,
            Json(json!({"error": "invalid agent token"})),
        ));
    }
    let agent_id = req.agent_id.trim();
    if agent_id.is_empty() {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "agent_id is required"})),
        ));
    }
    if state.cluster.is_agent_revoked(agent_id) {
        return Err((
            StatusCode::FORBIDDEN,
            Json(json!({"error": "agent token revoked"})),
        ));
    }

    let remote_ip = peer_ip_str(&headers, peer.map(|p| p.0 .0));
    let rec = state.cluster.record_heartbeat(&req, &remote_ip);
    // Auto-whitelist registered agent IP (Anti-Poisoning)
    if !remote_ip.is_empty() {
        let mut trusted = state.store.snapshot().trusted_ips;
        if !trusted.contains(&remote_ip) {
            trusted.push(remote_ip.clone());
            state.engine.set_trusted_ips(&trusted);
        }
    }
    state.trigger_broadcast();

    if state
        .cluster
        .should_send_ddos_chart(&rec.agent_id, rec.under_attack, Duration::from_secs(300))
        && state.engine.config().telegram_alerts
    {
        let (tok, chat) = state.telegram_creds();
        let base = state.telegram_api_base();
        if !tok.is_empty() && !chat.is_empty() {
            let rec_clone = rec.clone();
            let cluster_clone = state.cluster.clone();
            tokio::spawn(async move {
                let png = crate::server::chart::render_pps_chart_png(
                    &rec_clone.agent_id,
                    &rec_clone.region,
                    rec_clone.current_pps,
                    rec_clone.peak_pps,
                    rec_clone.under_attack,
                    &rec_clone.pps_history,
                );
                let caption = crate::server::telegram::format_ddos_chart_caption(&rec_clone);
                let client = reqwest::Client::builder()
                    .timeout(Duration::from_secs(12))
                    .build()
                    .unwrap_or_else(|_| reqwest::Client::new());
                match crate::server::telegram::send_telegram_photo_with_relay(
                    &client,
                    &cluster_clone,
                    &base,
                    &tok,
                    &chat,
                    &png,
                    &caption,
                )
                .await
                {
                    Ok(via) => tracing::info!(
                        "attack-analyzer: DDoS PPS chart sent for {} via {via}",
                        rec_clone.agent_id
                    ),
                    Err(e) => tracing::warn!(
                        "attack-analyzer: DDoS PPS chart failed for {}: {e}",
                        rec_clone.agent_id
                    ),
                }
            });
        }
    }

    let server_bv = if state.cluster.is_canary_allowed(&rec.agent_id) {
        state.cluster.bundle_version()
    } else {
        rec.bundle_version.clone()
    };
    let allow_hash = crate::sigdb::learning::allow_paths_hash(&state.allow_paths.list());
    let lm_until = state.engine.learning_mode_until();
    Ok(Json(json!({
        "ok": true,
        "agent_id": rec.agent_id,
        "remote_ip": rec.remote_ip,
        "latest_ban_seq": state.cluster.latest_seq(),
        "bundle_version": server_bv,
        "allow_paths_hash": allow_hash,
        "learning_mode_active": state.engine.is_learning_mode_active(),
        "learning_mode_until": lm_until.map(|t| t.to_rfc3339_opts(chrono::SecondsFormat::Millis, true)),
    })))
}

pub async fn handle_cluster_allow_paths(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    if !state.cluster.verify_agent_token(&headers) {
        return Err((
            StatusCode::UNAUTHORIZED,
            Json(json!({"error": "invalid agent token"})),
        ));
    }
    let rules = state.allow_paths.list();
    let hash = crate::sigdb::learning::allow_paths_hash(&rules);
    Ok(Json(json!({
        "hash": hash,
        "allow_paths": rules,
    })))
}

pub async fn handle_reports(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<ReportReq>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    if !state.cluster.verify_agent_token(&headers) {
        return Err((
            StatusCode::UNAUTHORIZED,
            Json(json!({"error": "invalid agent token"})),
        ));
    }
    if state.cluster.is_agent_revoked(req.agent_id.trim()) {
        return Err((
            StatusCode::FORBIDDEN,
            Json(json!({"error": "agent token revoked"})),
        ));
    }

    let mut accepted_bans = 0usize;
    let mut rejected_poison = 0usize;

    let learning_active = state.engine.is_learning_mode_active();
    if !learning_active {
        for ban in &req.bans {
            let target = ban.target.trim();
            if parse_target(target).is_none() {
                continue;
            }
            // Anti-Poisoning: never allow banning whitelisted or cluster agent IPs!
            if state.engine.is_whitelisted_str(target) || state.cluster.is_registered_agent_ip(target) {
                rejected_poison += 1;
                warn!(
                    "anti-poisoning rejected ban {} from agent {}",
                    target, req.agent_id
                );
                continue;
            }
            let dur = normalize_block_duration_seconds(ban.duration_seconds);
            if dur > 0 && state.engine.is_permanent_blocked_str(target) {
                accepted_bans += 1;
                continue;
            }
            let reason = format!("[{}] {}", req.agent_id, ban.reason.trim());
            state
                .engine
                .block_target_with_duration(target, &reason, 1, dur);
            state
                .cluster
                .record_ban_delta("add", target, &reason, dur, &req.agent_id);
            accepted_bans += 1;
        }
    }

    let mut accepted_events = 0u64;
    for mut ev in req.events {
        ev.details = format!("[{}] {}", req.agent_id, ev.details);
        let recorded = state.engine.record_event(ev, false);
        if recorded.action.contains("auto_blocked_ip")
            && !recorded.source_ip.is_empty()
            && !state.engine.is_whitelisted_str(&recorded.source_ip)
            && !state.cluster.is_registered_agent_ip(&recorded.source_ip)
        {
            let dur = if state.engine.is_permanent_blocked_str(&recorded.source_ip) {
                0
            } else {
                normalize_block_duration_seconds(state.engine.config().block_duration_seconds)
            };
            let reason = format!("{}: {}", recorded.category, recorded.details);
            state
                .cluster
                .record_ban_delta("add", &recorded.source_ip, &reason, dur, "server");
            accepted_bans += 1;
        }
        accepted_events += 1;
    }
    state.cluster.bump_events(&req.agent_id, accepted_events);
    if accepted_bans > 0 || accepted_events > 0 {
        state.trigger_broadcast();
    }

    Ok(Json(json!({
        "ok": true,
        "accepted_events": accepted_events,
        "accepted_bans": accepted_bans,
        "rejected_poison": rejected_poison,
        "latest_ban_seq": state.cluster.latest_seq(),
    })))
}

pub async fn handle_bans_delta(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<DeltaQuery>,
) -> Result<Json<DeltaResp>, (StatusCode, Json<Value>)> {
    if !state.cluster.verify_agent_token(&headers) {
        return Err((
            StatusCode::UNAUTHORIZED,
            Json(json!({"error": "invalid agent token"})),
        ));
    }
    Ok(Json(state.cluster.deltas_since(q.since_seq)))
}

pub async fn handle_list_agents(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    if !state.is_admin_request(&headers) {
        return Err((
            StatusCode::UNAUTHORIZED,
            Json(json!({"error": "unauthorized: valid admin Bearer token required"})),
        ));
    }
    let agents = state.cluster.list_agents();
    Ok(Json(json!({
        "mode": state.cluster.mode,
        "bundle_version": state.cluster.bundle_version(),
        "latest_ban_seq": state.cluster.latest_seq(),
        "agents": agents,
    })))
}

pub async fn handle_revoke_agent(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    if !state.is_admin_request(&headers) {
        return Err((
            StatusCode::UNAUTHORIZED,
            Json(json!({"error": "unauthorized: valid admin Bearer token required"})),
        ));
    }
    let ok = state.cluster.revoke_agent(id.trim());
    state.trigger_broadcast();
    Ok(Json(json!({ "revoked": ok, "agent_id": id })))
}

#[derive(Debug, Clone, Deserialize)]
pub struct ManifestQuery {
    #[serde(default)]
    pub agent_id: String,
}

/// Returns the active bundle manifest for cluster agents (respects canary rollout hold).
pub async fn handle_bundle_manifest(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<ManifestQuery>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    if !state.cluster.verify_agent_token(&headers) {
        return Err((
            StatusCode::UNAUTHORIZED,
            Json(json!({"error": "invalid agent token"})),
        ));
    }
    let allowed = q.agent_id.trim().is_empty() || state.cluster.is_canary_allowed(q.agent_id.trim());
    let Some(manifest) = crate::sigdb::bundle::read_manifest(&state.data_dir) else {
        return Err((
            StatusCode::NOT_FOUND,
            Json(json!({"error": "no published manifest.json on server"})),
        ));
    };
    if !allowed && !manifest.canary_promoted && !manifest.canary_agents.is_empty() {
        return Ok(Json(json!({
            "canary_hold": true,
            "version": manifest.version,
            "canary_agents": manifest.canary_agents,
        })));
    }
    Ok(Json(serde_json::to_value(manifest).unwrap_or(json!({}))))
}

/// Streams the compressed signature bundle (`zstd`, `gzip`, or `raw`) to authenticated cluster agents.
pub async fn handle_bundle_download(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<axum::response::Response, (StatusCode, Json<Value>)> {
    if !state.cluster.verify_agent_token(&headers) {
        return Err((
            StatusCode::UNAUTHORIZED,
            Json(json!({"error": "invalid agent token"})),
        ));
    }
    let manifest = crate::sigdb::bundle::read_manifest(&state.data_dir);
    let (bytes, enc) = crate::sigdb::bundle::read_compressed_bundle(&state.data_dir)
        .map_err(|e| (StatusCode::NOT_FOUND, Json(json!({"error": e}))))?;
    let mut resp = axum::response::Response::new(axum::body::Body::from(bytes));
    let hdrs = resp.headers_mut();
    if let Ok(v) = axum::http::HeaderValue::from_str(&enc) {
        hdrs.insert("x-bundle-encoding", v);
    }
    if let Some(m) = manifest {
        if let Ok(v) = axum::http::HeaderValue::from_str(&m.version) {
            hdrs.insert("x-bundle-version", v);
        }
        if let Ok(v) = axum::http::HeaderValue::from_str(&m.sha256) {
            hdrs.insert("x-bundle-sha256", v);
        }
    }
    hdrs.insert(
        axum::http::header::CONTENT_TYPE,
        axum::http::HeaderValue::from_static("application/octet-stream"),
    );
    Ok(resp)
}

/// Configuration for the autonomous Local-First Rust cluster agent.
pub struct AgentConfig {
    pub server_url: String,
    pub agent_id: String,
    pub region: String,
    pub agent_token: String,
    pub bundle_version: String,
    pub active_sigs: usize,
    pub sigdb: crate::sigdb::SignatureDbHandle,
    pub allow_paths: crate::sigdb::learning::AllowPathHandle,
    pub data_dir: std::path::PathBuf,
    pub bundle_pubkey: String,
    pub sniffer: Option<Arc<crate::analyzer::sniffer::SnifferHandle>>,
    pub fastnetmon: Option<crate::server::fastnetmon::FastNetMonState>,
}

async fn try_pull_and_hot_reload_bundle(
    client: &reqwest::Client,
    base: &str,
    cfg: &AgentConfig,
) -> Result<Option<(String, usize)>, String> {
    let man_url = format!(
        "{base}/api/v1/cluster/bundle/manifest?agent_id={}",
        cfg.agent_id
    );
    let man_resp = client
        .get(&man_url)
        .bearer_auth(&cfg.agent_token)
        .send()
        .await
        .map_err(|e| format!("manifest fetch: {e}"))?;
    if man_resp.status() == reqwest::StatusCode::NOT_FOUND {
        return Ok(None);
    }
    if !man_resp.status().is_success() {
        return Err(format!("manifest HTTP {}", man_resp.status()));
    }
    let val: Value = man_resp
        .json()
        .await
        .map_err(|e| format!("manifest json: {e}"))?;
    if val.get("canary_hold").and_then(|v| v.as_bool()).unwrap_or(false) {
        return Ok(None);
    }
    let manifest: crate::sigdb::bundle::BundleManifest =
        serde_json::from_value(val).map_err(|e| format!("manifest parse: {e}"))?;

    // Verify optional Ed25519 signature BEFORE downloading payload.
    crate::sigdb::bundle::verify_manifest_signature(&manifest, &cfg.bundle_pubkey)?;

    let dl_resp = client
        .get(format!("{base}/api/v1/cluster/bundle/download"))
        .bearer_auth(&cfg.agent_token)
        .send()
        .await
        .map_err(|e| format!("bundle download: {e}"))?;
    if !dl_resp.status().is_success() {
        return Err(format!("bundle download HTTP {}", dl_resp.status()));
    }
    let enc = dl_resp
        .headers()
        .get("x-bundle-encoding")
        .and_then(|v| v.to_str().ok())
        .unwrap_or(&manifest.encoding)
        .to_string();
    let comp_bytes = dl_resp
        .bytes()
        .await
        .map_err(|e| format!("bundle body: {e}"))?;
    let raw_bytes = crate::sigdb::bundle::decompress_bundle_bytes(&comp_bytes, &enc)?;

    let actual_sha = crate::sigdb::bundle::sha256_hex(&raw_bytes);
    if actual_sha != manifest.sha256 {
        return Err(format!(
            "SHA-256 mismatch: expected {}, got {actual_sha}",
            manifest.sha256
        ));
    }

    let ext_rules: Vec<crate::sigdb::SignatureDef> =
        serde_json::from_slice(&raw_bytes).map_err(|e| format!("bundle parse: {e}"))?;

    let _ = std::fs::create_dir_all(&cfg.data_dir);
    let cur_bundle = cfg.data_dir.join("bundle.json");
    if cur_bundle.exists() {
        let _ = std::fs::copy(&cur_bundle, cfg.data_dir.join("bundle.prev.json"));
    }
    let tmp_bundle = cfg.data_dir.join("bundle.json.tmp");
    std::fs::write(&tmp_bundle, &raw_bytes).map_err(|e| format!("write tmp: {e}"))?;
    std::fs::rename(&tmp_bundle, &cur_bundle).map_err(|e| format!("rename bundle: {e}"))?;
    if let Ok(mb) = serde_json::to_vec_pretty(&manifest) {
        let tmp_m = cfg.data_dir.join("manifest.json.tmp");
        if std::fs::write(&tmp_m, &mb).is_ok() {
            let _ = std::fs::rename(&tmp_m, cfg.data_dir.join("manifest.json"));
        }
    }

    let mut merged = crate::sigdb::builtin::builtin_signatures();
    let mut seen: HashSet<String> = merged.iter().map(|s| s.id.clone()).collect();
    for r in ext_rules {
        if seen.insert(r.id.clone()) {
            merged.push(r);
        }
    }
    let ovs = crate::sigdb::bundle::load_overrides(&cfg.data_dir);
    crate::sigdb::bundle::apply_overrides(&mut merged, &ovs);
    let count = merged.len();
    let compiled = crate::sigdb::CompiledSignatureDb::compile(&merged, crate::sigdb::StackProfile::Generic);
    cfg.sigdb.swap(compiled);
    info!(
        "hot-reloaded signature bundle {} ({count} active rules, enc={enc}, sha256={}...)",
        manifest.version,
        &actual_sha[..12.min(actual_sha.len())]
    );
    Ok(Some((manifest.version, count)))
}

/// Spawns the background Rust agent sync loop (Local-First: never blocks local inspection/banning).
pub fn spawn_agent_loop(engine: Arc<Engine>, cfg: AgentConfig) {
    let base = cfg.server_url.trim_end_matches('/').to_string();
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(15))
        .no_proxy()
        .build()
        .expect("reqwest client");

    info!(
        "starting cluster agent loop: agent_id={} server_url={} region={}",
        cfg.agent_id, base, cfg.region
    );

    tokio::spawn(async move {
        let mut since_seq = 0u64;
        let mut cur_bundle_version = cfg.bundle_version.clone();
        let mut cur_active_sigs = cfg.active_sigs;
        let mut cur_allow_hash = crate::sigdb::learning::allow_paths_hash(&cfg.allow_paths.list());
        let mut sent_event_ids: HashSet<String> = HashSet::new();
        let mut sent_bans: HashSet<String> = HashSet::new();
        let mut last_hb = Instant::now() - Duration::from_secs(60);

        loop {
            // 1. Heartbeat every 5s
            if last_hb.elapsed() >= Duration::from_secs(5) {
                last_hb = Instant::now();
                let snap = engine.snapshot();
                let (nft_pkts, nft_bytes) = engine.nft_drop_counters();
                let (sn_ua, cur_pps, pk_pps) = cfg
                    .sniffer
                    .as_ref()
                    .map(|h| h.flood_flags())
                    .unwrap_or((false, 0, 0));
                let fnm_ua = cfg
                    .fastnetmon
                    .as_ref()
                    .map(|f| f.is_external_under_attack())
                    .unwrap_or(false);
                let wave = cfg.sniffer.as_ref().map(|h| h.wave_summary());
                let hb = HeartbeatReq {
                    agent_id: cfg.agent_id.clone(),
                    region: cfg.region.clone(),
                    version: crate::VERSION.to_string(),
                    bundle_version: cur_bundle_version.clone(),
                    local_bans: snap.stats.active_bans,
                    nft_drop_packets: nft_pkts,
                    nft_drop_bytes: nft_bytes,
                    local_blocked_drops: snap.stats.blocked_drops,
                    active_sigs: cur_active_sigs,
                    under_attack: sn_ua || fnm_ua,
                    current_pps: cur_pps,
                    peak_pps: pk_pps,
                    wave,
                };
                match client
                    .post(format!("{base}/api/v1/cluster/heartbeat"))
                    .bearer_auth(&cfg.agent_token)
                    .json(&hb)
                    .send()
                    .await
                {
                    Ok(resp) if resp.status().is_success() => {
                        if let Ok(val) = resp.json::<Value>().await {
                            if let Some(srv_bv) = val.get("bundle_version").and_then(|v| v.as_str()) {
                                if !srv_bv.is_empty() && srv_bv != cur_bundle_version {
                                    match try_pull_and_hot_reload_bundle(&client, &base, &cfg).await {
                                        Ok(Some((new_ver, new_cnt))) => {
                                            cur_bundle_version = new_ver;
                                            cur_active_sigs = new_cnt;
                                        }
                                        Ok(None) => {}
                                        Err(e) => {
                                            warn!("bundle hot-reload failed (keeping active DB): {e}");
                                        }
                                    }
                                }
                            }
                            // Sync cluster-wide Learning Mode flag onto agent
                            let lm_until = val
                                .get("learning_mode_until")
                                .and_then(|v| v.as_str())
                                .and_then(|s| chrono::DateTime::parse_from_rfc3339(s).ok())
                                .map(|dt| dt.with_timezone(&Utc));
                            engine.set_learning_mode_until(lm_until);
                            // Sync cluster-wide allow_paths.json when hash changes
                            if let Some(srv_ah) = val.get("allow_paths_hash").and_then(|v| v.as_str()) {
                                if !srv_ah.is_empty() && srv_ah != cur_allow_hash {
                                    if let Ok(ap_resp) = client
                                        .get(format!("{base}/api/v1/cluster/allow-paths"))
                                        .bearer_auth(&cfg.agent_token)
                                        .send()
                                        .await
                                    {
                                        if ap_resp.status().is_success() {
                                            if let Ok(ap_val) = ap_resp.json::<Value>().await {
                                                if let Some(rules_val) = ap_val.get("allow_paths") {
                                                    if let Ok(rules) = serde_json::from_value::<Vec<crate::sigdb::learning::AllowPathRule>>(rules_val.clone()) {
                                                        let _ = crate::sigdb::learning::save_allow_paths(&cfg.data_dir, &rules);
                                                        cfg.allow_paths.replace(rules);
                                                        cur_allow_hash = srv_ah.to_string();
                                                        info!("synced cluster allow_paths.json (hash={}...)", &srv_ah[..12.min(srv_ah.len())]);
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        debug!("cluster heartbeat ok for {}", cfg.agent_id);
                    }
                    Ok(resp) => {
                        warn!("cluster heartbeat rejected: HTTP {}", resp.status());
                    }
                    Err(e) => {
                        debug!("cluster server unreachable (local-first autonomous): {e}");
                    }
                }
            }

            // 2. Push new local events & bans
            let snap = engine.snapshot();
            let mut new_events = Vec::new();
            for ev in snap.events.iter().rev() {
                if sent_event_ids.insert(ev.id.clone()) {
                    new_events.push(ev.clone());
                }
            }
            let mut new_bans = Vec::new();
            for b in &snap.blocked_ips {
                if b.reason.starts_with("[cluster]") {
                    continue;
                }
                let key = format!("{}|{}", b.ip, b.blocked_at.timestamp());
                if sent_bans.insert(key) {
                    new_bans.push(ReportedBan {
                        target: b.ip.clone(),
                        reason: b.reason.clone(),
                        duration_seconds: if b.permanent {
                            0
                        } else {
                            b.expires_at
                                .map(|ex| (ex - Utc::now()).num_seconds().max(60) as u64)
                                .unwrap_or(86_400)
                        },
                    });
                }
            }
            if sent_event_ids.len() > 4096 {
                sent_event_ids.clear();
            }
            if sent_bans.len() > 4096 {
                sent_bans.clear();
            }

            if !new_events.is_empty() || !new_bans.is_empty() {
                let rep = ReportReq {
                    agent_id: cfg.agent_id.clone(),
                    events: new_events,
                    bans: new_bans,
                };
                if let Err(e) = client
                    .post(format!("{base}/api/v1/cluster/reports"))
                    .bearer_auth(&cfg.agent_token)
                    .json(&rep)
                    .send()
                    .await
                {
                    debug!("cluster report deferred (server unreachable): {e}");
                }
            }

            // 3. Pull global ban deltas
            match client
                .get(format!(
                    "{base}/api/v1/cluster/bans/delta?since_seq={since_seq}"
                ))
                .bearer_auth(&cfg.agent_token)
                .send()
                .await
            {
                Ok(resp) if resp.status().is_success() => {
                    if let Ok(dr) = resp.json::<DeltaResp>().await {
                        for d in dr.deltas {
                            if d.origin_agent_id == cfg.agent_id {
                                continue;
                            }
                            if d.op == "add" && !engine.is_whitelisted_str(&d.target) {
                                let reason = format!("[cluster] {}", d.reason);
                                engine.block_target_with_duration(
                                    &d.target,
                                    &reason,
                                    1,
                                    d.duration_seconds,
                                );
                            } else if d.op == "remove" {
                                engine.unblock_target(&d.target);
                            }
                        }
                        since_seq = dr.latest_seq;
                    }
                }
                _ => {}
            }

            tokio::time::sleep(Duration::from_secs(3)).await;
        }
    });
}
