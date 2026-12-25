use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use std::sync::Arc;
use tower::ServiceExt;

use obwg_attack_analyzer::analyzer::{Engine, EngineOptions};
use obwg_attack_analyzer::cluster::RunMode;
use obwg_attack_analyzer::server::{build_router, ServerOptions};
use obwg_attack_analyzer::store::StateStore;

async fn body_json(resp: axum::response::Response) -> Value {
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&bytes).unwrap_or(Value::Null)
}

#[tokio::test]
async fn test_cluster_heartbeat_antipoison_delta_and_revoke() {
    let store = Arc::new(StateStore::open("").expect("store"));
    let eng = Engine::new(EngineOptions {
        whitelist_cidrs: vec!["203.0.113.0/24".into()],
        ..Default::default()
    });
    let (app, _st) = build_router(ServerOptions {
        engine: Arc::clone(&eng),
        store,
        admin_token: "adm-tok".into(),
        telegram_bot_token: String::new(),
        telegram_chat_id: String::new(),
        telegram_api_base: String::new(),
        http_addr: "127.0.0.1:777".into(),
        udp_addr: String::new(),
        firewall_enabled: false,
        mode: RunMode::Server,
        agent_token: "agt-tok".into(),
        data_dir: std::path::PathBuf::new(),
        feeds_dir: std::path::PathBuf::new(),
        bundle_sign_key: String::new(),
        bundle_pubkey: String::new(),
        canary_agents: Vec::new(),
    });

    // 1. Heartbeat from edge-02 with agent token
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/cluster/heartbeat")
                .header("Authorization", "Bearer agt-tok")
                .header("Content-Type", "application/json")
                .body(Body::from(
                    json!({
                        "agent_id": "edge-02",
                        "region": "US",
                        "version": "2.0.0",
                        "bundle_version": "v2026.12.23-builtin",
                        "local_bans": 2,
                        "active_sigs": 18,
                        "under_attack": true,
                        "current_pps": 12400,
                        "peak_pps": 25000
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // 2. Report containing 1 real attacker + 1 whitelisted 203.0.113.40 (poison attempt)
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/cluster/reports")
                .header("Authorization", "Bearer agt-tok")
                .header("Content-Type", "application/json")
                .body(Body::from(
                    json!({
                        "agent_id": "edge-02",
                        "bans": [
                            {"target": "198.51.100.77", "reason": "CVE-2023-34409", "duration_seconds": 3600},
                            {"target": "203.0.113.40", "reason": "poison attempt", "duration_seconds": 3600}
                        ],
                        "events": []
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let rep = body_json(resp).await;
    assert_eq!(rep["accepted_bans"], 1);
    assert_eq!(rep["rejected_poison"], 1);
    assert!(eng.is_blocked_str("198.51.100.77"));
    assert!(!eng.is_blocked_str("203.0.113.40"));

    // 3. Delta pull returns the accepted ban
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/cluster/bans/delta?since_seq=0")
                .header("Authorization", "Bearer agt-tok")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let d = body_json(resp).await;
    assert_eq!(d["latest_seq"], 1);
    assert_eq!(d["deltas"][0]["target"], "198.51.100.77");

    // 4. Admin lists agents + sigdb stats
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/cluster/agents")
                .header("Authorization", "Bearer adm-tok")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let ag = body_json(resp).await;
    assert_eq!(ag["agents"].as_array().unwrap().len(), 1);
    assert_eq!(ag["agents"][0]["under_attack"], true);
    assert_eq!(ag["agents"][0]["current_pps"], 12400);
    assert_eq!(ag["agents"][0]["peak_pps"], 25000);

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/honeypot")
                .header("Authorization", "Bearer adm-tok")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let hp = body_json(resp).await;
    assert_eq!(hp["cluster"]["under_attack_nodes"], json!(["edge-02"]));
    assert!(hp.get("fastnetmon").is_some());

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/sigdb/stats")
                .header("Authorization", "Bearer adm-tok")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // 5. Revoke agent -> subsequent heartbeat returns 403 Forbidden
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::DELETE)
                .uri("/api/v1/cluster/agents/edge-02")
                .header("Authorization", "Bearer adm-tok")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/cluster/heartbeat")
                .header("Authorization", "Bearer agt-tok")
                .header("Content-Type", "application/json")
                .body(Body::from(json!({"agent_id": "edge-02"}).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn test_cluster_learning_mode_allow_paths_and_log_endpoints() {
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(StateStore::open("").expect("store"));
    let eng = Engine::new(EngineOptions {
        whitelist_cidrs: vec!["203.0.113.0/24".into()],
        ..Default::default()
    });
    let (app, _st) = build_router(ServerOptions {
        engine: Arc::clone(&eng),
        store,
        admin_token: "adm-tok".into(),
        telegram_bot_token: String::new(),
        telegram_chat_id: String::new(),
        telegram_api_base: String::new(),
        http_addr: "127.0.0.1:777".into(),
        udp_addr: String::new(),
        firewall_enabled: false,
        mode: RunMode::Server,
        agent_token: "agt-tok".into(),
        data_dir: dir.path().to_path_buf(),
        feeds_dir: dir.path().to_path_buf(),
        bundle_sign_key: String::new(),
        bundle_pubkey: String::new(),
        canary_agents: Vec::new(),
    });

    // 1. Unauthorized allow-paths fetch rejected
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/cluster/allow-paths")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // 2. Heartbeat includes initial allow_paths_hash and learning_mode_active=false
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/cluster/heartbeat")
                .header("Authorization", "Bearer agt-tok")
                .header("Content-Type", "application/json")
                .body(Body::from(json!({"agent_id": "edge-03", "region": "DE"}).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let hb1 = body_json(resp).await;
    let hash1 = hb1["allow_paths_hash"].as_str().unwrap().to_string();
    assert!(!hash1.is_empty());
    assert_eq!(hb1["learning_mode_active"], false);
    assert!(hb1["learning_mode_until"].is_null());

    // 3. Admin updates allow_paths -> hash changes and /cluster/allow-paths serves new rule
    let rules = json!([
        {
            "id": "allow-test-1",
            "method": "GET",
            "path_prefix": "/api/v1/healthcheck",
            "exact": true,
            "user_agent_contains": "",
            "host_contains": "",
            "note": "custom app"
        }
    ]);
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri("/api/v1/learning/allow-paths")
                .header("Authorization", "Bearer adm-tok")
                .header("Content-Type", "application/json")
                .body(Body::from(rules.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/cluster/allow-paths")
                .header("Authorization", "Bearer agt-tok")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let ap = body_json(resp).await;
    let hash2 = ap["hash"].as_str().unwrap().to_string();
    assert_ne!(hash1, hash2);
    assert_eq!(ap["allow_paths"][0]["path_prefix"], "/api/v1/healthcheck");

    // 4. Enable Learning Mode -> heartbeat propagates it and /reports skips agent bans
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/learning/mode")
                .header("Authorization", "Bearer adm-tok")
                .header("Content-Type", "application/json")
                .body(Body::from(json!({"enabled": true, "duration_hours": 24}).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/cluster/heartbeat")
                .header("Authorization", "Bearer agt-tok")
                .header("Content-Type", "application/json")
                .body(Body::from(json!({"agent_id": "edge-03"}).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let hb2 = body_json(resp).await;
    assert_eq!(hb2["learning_mode_active"], true);
    assert!(hb2["learning_mode_until"].as_str().is_some());
    assert_eq!(hb2["allow_paths_hash"], hash2);

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/cluster/reports")
                .header("Authorization", "Bearer agt-tok")
                .header("Content-Type", "application/json")
                .body(Body::from(
                    json!({
                        "agent_id": "edge-03",
                        "bans": [{"target": "203.0.113.55", "reason": "test ban", "duration_seconds": 3600}],
                        "events": []
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let rep = body_json(resp).await;
    assert_eq!(rep["accepted_bans"], 0);
    assert!(!eng.is_blocked_str("203.0.113.55"));

    // 5. Cluster agent learning endpoints: discover-logs and log-watches roundtrip
    let log_dir = dir.path().join("nginx");
    std::fs::create_dir_all(&log_dir).unwrap();
    std::fs::write(
        log_dir.join("access.log"),
        "198.51.100.1 - - [25/Dec/2026:03:00:00 +0000] \"GET / HTTP/1.1\" 200 123 \"-\" \"curl/8\"\n",
    )
    .unwrap();

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/cluster/learning/discover-logs")
                .header("Authorization", "Bearer agt-tok")
                .header("Content-Type", "application/json")
                .body(Body::from(json!({"path": dir.path().to_str().unwrap()}).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let disc = body_json(resp).await;
    assert!(disc["count"].as_u64().unwrap() >= 1);

    let watches = json!([
        {"name": "nginx-main", "path": log_dir.join("access.log").to_str().unwrap(), "format": "nginx", "enabled": true, "custom_regex": ""}
    ]);
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri("/api/v1/cluster/learning/log-watches")
                .header("Authorization", "Bearer agt-tok")
                .header("Content-Type", "application/json")
                .body(Body::from(watches.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/cluster/learning/log-watches")
                .header("Authorization", "Bearer agt-tok")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let got = body_json(resp).await;
    assert_eq!(got["log_watches"].as_array().unwrap().len(), 1);
    assert_eq!(got["log_watches"][0]["format"], "nginx");

    // 6. Learning stats tracks origin nodes from [agent_id] prefix
    eng.record_event(
        obwg_attack_analyzer::analyzer::Event {
            id: String::new(),
            timestamp: chrono::Utc::now(),
            layer: "http".into(),
            category: "sqli".into(),
            severity: "high".into(),
            source_ip: "198.51.100.88".into(),
            source_port: 443,
            target: "GET /test".into(),
            action: "audit_only".into(),
            details: "[edge-03] SIG-TEST-001 matched".into(),
            payload_hex: String::new(),
            user_agent: String::new(),
        },
        false,
    );
    eng.record_event(
        obwg_attack_analyzer::analyzer::Event {
            id: String::new(),
            timestamp: chrono::Utc::now(),
            layer: "http".into(),
            category: "sqli".into(),
            severity: "high".into(),
            source_ip: "198.51.100.89".into(),
            source_port: 443,
            target: "GET /test".into(),
            action: "audit_only".into(),
            details: "SIG-TEST-001 matched locally".into(),
            payload_hex: String::new(),
            user_agent: String::new(),
        },
        false,
    );
    let ls = eng.learning_stats_snapshot();
    let st = ls.iter().find(|s| s.key == "SIG-TEST-001").expect("SIG-TEST-001");
    assert_eq!(st.hits, 2);
    assert_eq!(st.nodes, vec!["edge-03".to_string(), "server".to_string()]);

    // 7. Cluster-wide agent_id="all" aggregation for log-watches, discover-logs & calibrate
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/learning/log-watches?agent_id=all")
                .header("Authorization", "Bearer adm-tok")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let all_lw = body_json(resp).await;
    assert_eq!(all_lw["mode"], "all");
    assert_eq!(all_lw["log_watches"][0]["agent_id"], "server");
    assert!(all_lw["nodes"].as_array().unwrap().iter().any(|n| n["agent_id"] == "server" && n["ok"] == true));

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/learning/discover-logs")
                .header("Authorization", "Bearer adm-tok")
                .header("Content-Type", "application/json")
                .body(Body::from(
                    json!({"path": dir.path().to_str().unwrap(), "agent_id": "all"}).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let all_disc = body_json(resp).await;
    assert_eq!(all_disc["mode"], "all");
    assert!(all_disc["count"].as_u64().unwrap() >= 1);
    assert_eq!(all_disc["files"][0]["agent_id"], "server");

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/learning/calibrate")
                .header("Authorization", "Bearer adm-tok")
                .header("Content-Type", "application/json")
                .body(Body::from(
                    json!({"path": log_dir.join("access.log").to_str().unwrap(), "format": "nginx", "agent_id": "all"}).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let all_cal = body_json(resp).await;
    assert_eq!(all_cal["mode"], "all");
    assert_eq!(all_cal["total_lines"], 1);
    assert_eq!(all_cal["benign_2xx_lines"], 1);
    assert!(all_cal["nodes"].as_array().unwrap().iter().any(|n| n["agent_id"] == "server" && n["ok"] == true));

    // 8. Bruteforce candidates grouping + block-batch anti-poisoning
    for _ in 0..3 {
        eng.record_passive_event(obwg_attack_analyzer::analyzer::Event {
            id: String::new(),
            timestamp: chrono::Utc::now(),
            layer: "log_watch".into(),
            category: "ssh_failed_password".into(),
            severity: "high".into(),
            source_ip: "198.51.100.61".into(),
            source_port: 37429,
            target: "journald://ssh".into(),
            action: "learning_audit".into(),
            details: "[edge-03] Dec 25 06:33:53 node-01.example.com sshd-session[2449945]: Failed password for root from 198.51.100.61 port 37429 ssh2".into(),
            payload_hex: String::new(),
            user_agent: String::new(),
        });
    }
    eng.record_passive_event(obwg_attack_analyzer::analyzer::Event {
        id: String::new(),
        timestamp: chrono::Utc::now(),
        layer: "log_watch".into(),
        category: "ssh_failed_password".into(),
        severity: "high".into(),
        source_ip: "198.51.100.99".into(),
        source_port: 2222,
        target: "journald://ssh".into(),
        action: "learning_audit".into(),
        details: "[edge-02] Failed password for admin from 198.51.100.99".into(),
        payload_hex: String::new(),
        user_agent: String::new(),
    });

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/learning/bruteforce-candidates?min_hits=2")
                .header("Authorization", "Bearer adm-tok")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let bf = body_json(resp).await;
    assert_eq!(bf["count"], 1);
    assert_eq!(bf["candidates"][0]["ip"], "198.51.100.61");
    assert_eq!(bf["candidates"][0]["hits"], 3);
    assert_eq!(bf["candidates"][0]["nodes"], json!(["edge-03"]));
    assert_eq!(bf["candidates"][0]["already_blocked"], false);

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/honeypot/block-batch")
                .header("Authorization", "Bearer adm-tok")
                .header("Content-Type", "application/json")
                .body(Body::from(
                    json!({
                        "targets": ["198.51.100.61", "203.0.113.40"],
                        "reason": "confirmed_mass_bruteforce",
                        "duration_seconds": 86400
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let bb = body_json(resp).await;
    assert_eq!(bb["blocked"], json!(["198.51.100.61"]));
    assert_eq!(bb["skipped_whitelisted"], json!(["203.0.113.40"]));
    assert!(eng.is_blocked_str("198.51.100.61"));
}

#[tokio::test]
async fn test_cluster_settings_token_rotation_and_ssh_validation() {
    use obwg_attack_analyzer::server::deploy::{
        is_valid_agent_id, is_valid_host, is_valid_server_url, is_valid_user,
    };
    assert!(is_valid_host("10.0.0.55"));
    assert!(is_valid_host("nl01.example.com"));
    assert!(!is_valid_host("10.0.0.55; rm -rf /"));
    assert!(!is_valid_host("-oProxyCommand=bad"));
    assert!(is_valid_user("root"));
    assert!(!is_valid_user("root;id"));
    assert!(is_valid_agent_id("nl01_edge-1"));
    assert!(!is_valid_agent_id("nl01$(whoami)"));
    assert!(is_valid_server_url("http://10.0.0.1:777"));
    assert!(is_valid_server_url("https://sec.example.com"));
    assert!(!is_valid_server_url("http://x.com;id"));
    assert!(!is_valid_server_url("ftp://x.com"));

    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(StateStore::open("").expect("store"));
    let eng = Engine::new(EngineOptions {
        whitelist_cidrs: vec!["203.0.113.0/24".into()],
        ..Default::default()
    });
    let (app, _st) = build_router(ServerOptions {
        engine: Arc::clone(&eng),
        store,
        admin_token: "adm-tok".into(),
        telegram_bot_token: String::new(),
        telegram_chat_id: String::new(),
        telegram_api_base: String::new(),
        http_addr: "127.0.0.1:777".into(),
        udp_addr: String::new(),
        firewall_enabled: false,
        mode: RunMode::Server,
        agent_token: "old-agt-token-123456".into(),
        data_dir: dir.path().to_path_buf(),
        feeds_dir: dir.path().to_path_buf(),
        bundle_sign_key: String::new(),
        bundle_pubkey: String::new(),
        canary_agents: Vec::new(),
    });

    // 1. GET settings masks token and returns install snippet
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/cluster/settings")
                .header("Authorization", "Bearer adm-tok")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let s = body_json(resp).await;
    assert_eq!(s["agent_token_configured"], true);
    assert_eq!(s["agent_token_source"], "env");
    let masked = s["agent_token_masked"].as_str().unwrap();
    assert!(masked.contains("••••"));
    assert!(!masked.contains("old-agt-token-123456"));
    assert_eq!(s["agent_listen_port"], 9095);

    // 2. PUT settings updates url, port, timeout, and token
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri("/api/v1/cluster/settings")
                .header("Authorization", "Bearer adm-tok")
                .header("Content-Type", "application/json")
                .body(Body::from(
                    json!({
                        "advertised_server_url": "http://10.0.0.1:777",
                        "agent_listen_port": 9195,
                        "heartbeat_timeout_secs": 45,
                        "default_udp_port": 51822,
                        "agent_token": "new-super-secret-token-999"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let saved = body_json(resp).await;
    assert_eq!(saved["agent_listen_port"], 9195);
    assert_eq!(saved["heartbeat_timeout_secs"], 45);
    assert!(saved["manual_install_snippet"].as_str().unwrap().contains("http://10.0.0.1:777"));
    assert!(saved["manual_install_snippet"].as_str().unwrap().contains("9195"));

    // Old token must be rejected, new token must succeed immediately
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/cluster/heartbeat")
                .header("Authorization", "Bearer old-agt-token-123456")
                .header("Content-Type", "application/json")
                .body(Body::from(json!({"agent_id": "nl01"}).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/cluster/heartbeat")
                .header("Authorization", "Bearer new-super-secret-token-999")
                .header("Content-Type", "application/json")
                .body(Body::from(json!({"agent_id": "nl01"}).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // 3. Generate token returns 64-char hex
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/cluster/settings/generate-token")
                .header("Authorization", "Bearer adm-tok")
                .header("Content-Type", "application/json")
                .body(Body::from(json!({"apply_immediately": false}).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let gt = body_json(resp).await;
    assert_eq!(gt["token"].as_str().unwrap().len(), 64);

    // 4. SSH deploy rejects shell-injected host cleanly
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/cluster/deploy-ssh")
                .header("Authorization", "Bearer adm-tok")
                .header("Content-Type", "application/json")
                .body(Body::from(
                    json!({
                        "host": "10.0.0.55;id",
                        "agent_id": "nl01",
                        "server_url": "http://10.0.0.1:777"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_GATEWAY);
    let err = body_json(resp).await;
    assert_eq!(err["ok"], false);
}
