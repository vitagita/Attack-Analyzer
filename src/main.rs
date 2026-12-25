use clap::Parser;
use rand::RngCore;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::net::TcpListener;
use tracing::{error, info, warn};

use obwg_attack_analyzer::analyzer::{start_udp_sensor, Engine, EngineOptions};
use obwg_attack_analyzer::cluster::{spawn_agent_loop, AgentConfig, RunMode};
use obwg_attack_analyzer::server::{build_router, ServerOptions};
use obwg_attack_analyzer::store::StateStore;
use obwg_attack_analyzer::VERSION;

#[derive(Parser, Debug)]
#[command(
    name = "attack-analyzer",
    version = VERSION,
    about = "OBWG Standalone / Cluster Attack Analyzer (Pure Rust)"
)]
struct Cli {
    /// Operation mode: standalone, server (central control plane), or agent (edge node)
    #[arg(long, env = "ATTACK_ANALYZER_MODE", value_enum, default_value_t = RunMode::Standalone)]
    mode: RunMode,

    /// Central server URL for --mode agent (e.g. http://10.0.0.1:777)
    #[arg(long, env = "ATTACK_ANALYZER_SERVER_URL", default_value = "")]
    server_url: String,

    /// Unique node ID for --mode agent (e.g. edge-01, edge-02, edge-03)
    #[arg(long, env = "ATTACK_ANALYZER_AGENT_ID", default_value = "")]
    agent_id: String,

    /// Optional region label for --mode agent (e.g. US, DE, FI)
    #[arg(long, env = "ATTACK_ANALYZER_REGION", default_value = "")]
    region: String,

    /// Shared cluster authentication token (server & agent)
    #[arg(long, env = "ATTACK_ANALYZER_AGENT_TOKEN", default_value = "")]
    agent_token: String,

    /// HTTP listen address (traps, REST API, SSE, Web UI)
    #[arg(long, env = "ATTACK_ANALYZER_HTTP", default_value = "127.0.0.1:9095")]
    http: String,

    /// Optional standalone UDP probe sensor address (e.g. 0.0.0.0:51821)
    #[arg(long, env = "ATTACK_ANALYZER_UDP", default_value = "")]
    udp: String,

    /// Path to atomic JSON persistence file (empty disables disk storage)
    #[arg(long, env = "ATTACK_ANALYZER_STATE", default_value = "./data/state.json")]
    state: String,

    /// Admin Bearer token (auto-generated if empty and --no-auth is false)
    #[arg(long, env = "ATTACK_ANALYZER_TOKEN", default_value = "")]
    token: String,

    /// Disable Bearer auth on /api/v1/* (only for local development)
    #[arg(long, default_value_t = false)]
    no_auth: bool,

    /// Enable passive Linux AF_PACKET kernel capture on ALL network interfaces (requires root/CAP_NET_RAW)
    #[arg(long, env = "ATTACK_ANALYZER_SNIFF", default_value_t = false)]
    sniff: bool,

    /// Auto-ban confirmed high-confidence scanners detected by AF_PACKET (24h TTL, respects Whitelist)
    #[arg(long, env = "ATTACK_ANALYZER_SNIFF_AUTOBAN", default_value_t = false)]
    sniff_autoban: bool,

    /// Sync banned IP/CIDR sets with Linux nftables/iptables (requires root on Linux)
    #[arg(long, env = "ATTACK_ANALYZER_FIREWALL", default_value_t = false)]
    firewall: bool,

    /// Linux iptables/ip6tables fallback chain name
    #[arg(long, env = "ATTACK_ANALYZER_FW_CHAIN", default_value = "ATTACK_ANALYZER")]
    fw_chain: String,

    /// Linux nftables inet table name
    #[arg(long, env = "ATTACK_ANALYZER_FW_TABLE", default_value = "attack_analyzer")]
    fw_table: String,

    /// Extra comma-separated CIDRs/IPs excluded from banning
    #[arg(long, env = "ATTACK_ANALYZER_WHITELIST", default_value = "")]
    whitelist: String,

    /// Comma-separated trusted infrastructure IPs/CIDRs
    #[arg(long, env = "ATTACK_ANALYZER_TRUSTED_IPS", default_value = "")]
    trusted_ips: String,

    /// Optional one-shot Pure Rust feed importer directory (CISA KEV, Nuclei, ET Open)
    #[arg(long, default_value = "")]
    import_feeds: String,

    /// Output path for compiled JSON signature bundle when using --import-feeds
    #[arg(long, default_value = "/var/lib/attack-analyzer/bundle.json")]
    bundle_out: String,

    /// Fetch latest CISA KEV + Nuclei + ET Open feeds, run FP safety gate, publish signed bundle, and exit
    #[arg(long, default_value_t = false)]
    fetch_feeds: bool,

    /// Directory for downloaded raw feeds & ETag cache
    #[arg(long, env = "ATTACK_ANALYZER_FEEDS_DIR", default_value = "/var/lib/attack-analyzer/feeds")]
    feeds_dir: String,

    /// Directory storing bundle.json, manifest.json, bundle.prev.json, and overrides.json
    #[arg(long, env = "ATTACK_ANALYZER_BUNDLE_DIR", default_value = "")]
    bundle_dir: String,

    /// Hex-encoded Ed25519 PKCS#8 private key for signing published signature bundles
    #[arg(long, env = "ATTACK_ANALYZER_BUNDLE_SIGNING_KEY", default_value = "")]
    bundle_sign_key: String,

    /// Hex-encoded 32-byte Ed25519 public key for verifying signature bundles on agents
    #[arg(long, env = "ATTACK_ANALYZER_BUNDLE_PUBKEY", default_value = "")]
    bundle_pubkey: String,

    /// Optional comma-separated canary agent IDs for staged bundle rollout
    #[arg(long, env = "ATTACK_ANALYZER_CANARY_AGENTS", default_value = "")]
    canary_agents: String,

    /// Override >20% rule drop safety gate when publishing a bundle
    #[arg(long, default_value_t = false)]
    force_bundle: bool,

    /// Generate a fresh Ed25519 keypair (JSON) for bundle signing and exit
    #[arg(long, default_value_t = false)]
    gen_bundle_key: bool,

    /// Run read-only dry-run log calibration on the specified log file and exit
    #[arg(long, default_value = "")]
    learn_log: String,

    /// Log format for --learn-log: auto | nginx | sshd_sftp | freepbx | freeswitch | voip | custom
    #[arg(long, default_value = "auto")]
    learn_format: String,

    /// Custom linear regex-automata pattern for --learn-log --learn-format custom
    #[arg(long, default_value = "")]
    learn_regex: String,

    /// Maximum lines to scan during --learn-log
    #[arg(long, default_value_t = 100_000)]
    learn_max_lines: usize,

    /// Telegram Bot API token for high/critical alerts
    #[arg(long, env = "ATTACK_ANALYZER_TG_TOKEN", default_value = "")]
    tg_token: String,

    /// Telegram admin chat ID for alerts
    #[arg(long, env = "ATTACK_ANALYZER_TG_CHAT", default_value = "")]
    tg_chat: String,

    /// Network interface for AF_PACKET sniffer (empty or "all" = ALL interfaces)
    #[arg(long, env = "ATTACK_ANALYZER_IFACE", default_value = "")]
    iface: String,

    /// Active TCP decoy ports (comma-separated, e.g. 23,2375,6379,3306)
    #[arg(long, env = "ATTACK_ANALYZER_DECOY_TCP", default_value = "")]
    decoy_tcp: String,

    /// Active UDP decoy ports (comma-separated, e.g. 161,5060,11211)
    #[arg(long, env = "ATTACK_ANALYZER_DECOY_UDP", default_value = "")]
    decoy_udp: String,

    /// NetFlow v5/v9 collector UDP listen address (e.g. 0.0.0.0:2055)
    #[arg(long, env = "ATTACK_ANALYZER_NETFLOW_ADDR", default_value = "")]
    netflow_addr: String,

    /// IPFIX (RFC 7011) collector UDP listen address (e.g. 0.0.0.0:4739)
    #[arg(long, env = "ATTACK_ANALYZER_IPFIX_ADDR", default_value = "")]
    ipfix_addr: String,

    /// PPS threshold that activates Smokescreen UNDER_ATTACK mode
    #[arg(long, env = "ATTACK_ANALYZER_UNDER_ATTACK_PPS", default_value_t = 5000)]
    under_attack_pps: u64,

    /// Optional IPv4 /24 auto-aggregation threshold (unique attackers in 60s; 0 = disabled)
    #[arg(long, env = "ATTACK_ANALYZER_AUTO_AGG_24", default_value_t = 0)]
    auto_agg_24_threshold: usize,

    /// Custom Telegram Bot API base URL / reverse-proxy (default https://api.telegram.org)
    #[arg(long, env = "ATTACK_ANALYZER_TG_API_BASE", default_value = "")]
    tg_api_base: String,
}

fn generate_random_token() -> String {
    let mut buf = [0u8; 24];
    rand::rngs::OsRng.fill_bytes(&mut buf);
    hex::encode(buf)
}

fn split_csv(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
        .collect()
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();

    let cli = Cli::parse();

    if cli.gen_bundle_key {
        match obwg_attack_analyzer::sigdb::bundle::generate_ed25519_keypair() {
            Ok((priv_hex, pub_hex)) => {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "ATTACK_ANALYZER_BUNDLE_SIGNING_KEY": priv_hex,
                        "ATTACK_ANALYZER_BUNDLE_PUBKEY": pub_hex,
                    }))
                    .unwrap_or_default()
                );
                return;
            }
            Err(e) => {
                error!("ed25519 keygen failed: {e}");
                std::process::exit(1);
            }
        }
    }

    let data_dir = if !cli.bundle_dir.trim().is_empty() {
        std::path::PathBuf::from(cli.bundle_dir.trim())
    } else {
        obwg_attack_analyzer::sigdb::bundle::resolve_data_dir(&cli.state)
    };
    let feeds_dir = std::path::PathBuf::from(cli.feeds_dir.trim());
    let canary_agents = split_csv(&cli.canary_agents);

    if !cli.learn_log.trim().is_empty() {
        let (merged_defs, _ver) = obwg_attack_analyzer::sigdb::bundle::load_merged_from_dir(&data_dir);
        let db = obwg_attack_analyzer::sigdb::CompiledSignatureDb::compile(
            &merged_defs,
            obwg_attack_analyzer::sigdb::StackProfile::Generic,
        );
        let allow = obwg_attack_analyzer::sigdb::learning::AllowPathHandle::new(
            obwg_attack_analyzer::sigdb::learning::load_allow_paths(&data_dir),
        );
        match obwg_attack_analyzer::sigdb::learning::analyze_log_dry_run(
            std::path::Path::new(cli.learn_log.trim()),
            &cli.learn_format,
            cli.learn_max_lines,
            &db,
            &allow,
            if cli.learn_regex.trim().is_empty() {
                None
            } else {
                Some(cli.learn_regex.trim())
            },
        ) {
            Ok(rep) => {
                println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default());
                return;
            }
            Err(e) => {
                error!("dry-run log calibration failed: {e}");
                std::process::exit(1);
            }
        }
    }

    if cli.fetch_feeds {
        match obwg_attack_analyzer::sigdb::bundle::fetch_and_publish_feeds(
            &feeds_dir,
            &data_dir,
            &cli.bundle_sign_key,
            canary_agents,
            cli.force_bundle,
        )
        .await
        {
            Ok(manifest) => {
                println!("{}", serde_json::to_string_pretty(&manifest).unwrap_or_default());
                return;
            }
            Err(e) => {
                error!("feed fetch & publish failed: {e}");
                std::process::exit(1);
            }
        }
    }

    if !cli.import_feeds.trim().is_empty() {
        let feeds_dir = std::path::Path::new(cli.import_feeds.trim());
        let bundle_out = std::path::Path::new(cli.bundle_out.trim());
        match obwg_attack_analyzer::sigdb::importer::import_feeds_to_bundle(feeds_dir, bundle_out) {
            Ok(rep) => {
                println!("{}", serde_json::to_string_pretty(&rep).unwrap_or_default());
                return;
            }
            Err(e) => {
                error!("feed import failed: {e}");
                std::process::exit(1);
            }
        }
    }

    let admin_token = if cli.no_auth {
        warn!("running with --no-auth (management API is open)");
        String::new()
    } else if cli.token.trim().is_empty() {
        let tok = generate_random_token();
        info!("generated ephemeral admin Bearer token: {tok}");
        info!("pass --token or set ATTACK_ANALYZER_TOKEN for a persistent token");
        tok
    } else {
        cli.token.trim().to_string()
    };

    let store = match StateStore::open(&cli.state) {
        Ok(s) => Arc::new(s),
        Err(e) => {
            error!("failed to open state store {:?}: {e}", cli.state);
            std::process::exit(1);
        }
    };

    let engine = Engine::new(EngineOptions {
        enable_kernel_firewall: cli.firewall,
        firewall_chain: cli.fw_chain,
        firewall_table: cli.fw_table,
        whitelist_cidrs: split_csv(&cli.whitelist),
    });

    let trusted = split_csv(&cli.trusted_ips);
    if !trusted.is_empty() {
        engine.set_trusted_ips(&trusted);
    }

    let mut bound_udp = cli.udp.trim().to_string();
    let _udp_sensor = if !bound_udp.is_empty() {
        match start_udp_sensor(&bound_udp, Arc::clone(&engine)).await {
            Ok(sensor) => {
                bound_udp = sensor.local_addr().to_string();
                info!("UDP probe sensor listening on {bound_udp}");
                Some(sensor)
            }
            Err(e) => {
                error!("failed to start UDP sensor on {bound_udp}: {e}");
                std::process::exit(1);
            }
        }
    } else {
        None
    };

    let (app, state) = build_router(ServerOptions {
        engine: Arc::clone(&engine),
        store,
        admin_token,
        telegram_bot_token: cli.tg_token,
        telegram_chat_id: cli.tg_chat,
        telegram_api_base: cli.tg_api_base,
        http_addr: cli.http.clone(),
        udp_addr: bound_udp,
        firewall_enabled: engine.firewall_enabled(),
        mode: cli.mode,
        agent_token: cli.agent_token.clone(),
        data_dir: data_dir.clone(),
        feeds_dir,
        bundle_sign_key: cli.bundle_sign_key.clone(),
        bundle_pubkey: cli.bundle_pubkey.clone(),
        canary_agents,
    });

    let _sniffer = if cli.sniff {
        let scfg = obwg_attack_analyzer::analyzer::sniffer::SnifferConfig {
            iface: cli.iface.clone(),
            auto_ban: cli.sniff_autoban,
            under_attack_pps: cli.under_attack_pps,
            auto_agg_24_threshold: cli.auto_agg_24_threshold,
        };
        match obwg_attack_analyzer::analyzer::sniffer::start_kernel_sniffer_with_config(
            Arc::clone(&engine),
            state.sigdb.clone(),
            scfg,
        ) {
            Ok(h) => {
                let ah = Arc::new(h);
                *state.sniffer.write().expect("sniffer lock") = Some(Arc::clone(&ah));
                Some(ah)
            }
            Err(e) => {
                warn!("kernel sniffer unavailable: {e}");
                None
            }
        }
    } else {
        None
    };

    let mut _netflow_collectors = Vec::new();
    for addr in [cli.netflow_addr.trim(), cli.ipfix_addr.trim()] {
        if !addr.is_empty() {
            match obwg_attack_analyzer::analyzer::netflow::start_netflow_collector(
                addr,
                Arc::clone(&engine),
                Some(state.netflow.clone()),
            )
            .await
            {
                Ok(c) => _netflow_collectors.push(c),
                Err(e) => warn!("netflow collector failed on {addr}: {e}"),
            }
        }
    }

    let decoy_tcp = obwg_attack_analyzer::analyzer::decoy::parse_port_list(&cli.decoy_tcp);
    let decoy_udp = obwg_attack_analyzer::analyzer::decoy::parse_port_list(&cli.decoy_udp);
    if !decoy_tcp.is_empty() || !decoy_udp.is_empty() {
        let dh = obwg_attack_analyzer::analyzer::decoy::start_decoy_listeners(
            "0.0.0.0",
            &decoy_tcp,
            &decoy_udp,
            Arc::clone(&engine),
        )
        .await;
        *state.decoys.write().expect("decoys lock") = dh;
    }

    if cli.mode == RunMode::Agent {
        if cli.server_url.trim().is_empty() || cli.agent_id.trim().is_empty() {
            error!("--mode agent requires --server-url and --agent-id");
            std::process::exit(1);
        }
        let active_sigs = state.sigdb.load().active_count();
        let bundle_version = state.cluster.bundle_version();
        state.fastnetmon.set_agent_upstream(
            cli.server_url.clone(),
            cli.agent_id.clone(),
            cli.agent_token.clone(),
        );
        spawn_agent_loop(
            Arc::clone(&engine),
            AgentConfig {
                server_url: cli.server_url.clone(),
                agent_id: cli.agent_id.clone(),
                region: cli.region.clone(),
                agent_token: cli.agent_token.clone(),
                bundle_version,
                active_sigs,
                sigdb: state.sigdb.clone(),
                allow_paths: state.allow_paths.clone(),
                data_dir,
                bundle_pubkey: cli.bundle_pubkey.clone(),
                sniffer: _sniffer.clone(),
                fastnetmon: Some(state.fastnetmon.clone()),
            },
        );
    }

    let listener = match TcpListener::bind(&cli.http).await {
        Ok(l) => l,
        Err(e) => {
            error!("failed to bind HTTP {}: {e}", cli.http);
            std::process::exit(1);
        }
    };

    info!(
        "obwg-attack-analyzer {VERSION} mode={:?} listening on http://{} (state={:?}, firewall={})",
        cli.mode,
        cli.http,
        cli.state,
        engine.firewall_enabled()
    );

    let server = axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
    .with_graceful_shutdown(shutdown_signal());

    if let Err(e) = server.await {
        error!("HTTP server error: {e}");
        std::process::exit(1);
    }
    info!("shutdown complete");
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
    info!("shutdown signal received...");
}
