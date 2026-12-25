use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use axum::routing::{delete, put};
use axum::Router;
use chrono::{Duration as ChronoDuration, Utc};
use http_body_util::BodyExt;
use obwg_attack_analyzer::analyzer::{Engine, EngineOptions};
use obwg_attack_analyzer::cluster::RunMode;
use obwg_attack_analyzer::server::{build_router, ServerOptions};
use obwg_attack_analyzer::store::StateStore;
use serde_json::{json, Value};
use std::sync::Arc;
use tokio::net::TcpListener;
use tower::ServiceExt;

async fn body_json(resp: axum::response::Response) -> Value {
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&bytes).unwrap_or(Value::Null)
}

fn make_app(dir: &std::path::Path) -> (axum::Router, Arc<Engine>) {
    let store = Arc::new(StateStore::open("").expect("store"));
    let eng = Engine::new(EngineOptions {
        whitelist_cidrs: vec!["203.0.113.0/24".into()],
        ..Default::default()
    });
    let (router, _st) = build_router(ServerOptions {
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
        data_dir: dir.to_path_buf(),
        feeds_dir: dir.to_path_buf(),
        bundle_sign_key: String::new(),
        bundle_pubkey: String::new(),
        canary_agents: Vec::new(),
    });
    (router, eng)
}

#[tokio::test]
async fn test_fastnetmon_signal_only_sync_bans_prefix_and_ownership() {
    let dir = tempfile::tempdir().unwrap();
    let (app, eng) = make_app(dir.path());

    // 1. Unauthorized webhook rejected
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/integrations/fastnetmon/webhook")
                .header("Content-Type", "application/json")
                .body(Body::from(json!({"action":"ban","ip":"198.51.100.10"}).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    // 2. Configure webhook token + protected_prefixes, start in signal_only mode
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri("/api/v1/integrations/fastnetmon/settings")
                .header("Authorization", "Bearer adm-tok")
                .header("Content-Type", "application/json")
                .body(Body::from(
                    json!({
                        "mode": "signal_only",
                        "webhook_token": "fnm-secret-tok-1234",
                        "protected_prefixes": ["192.0.2.0/24"],
                        "under_attack_ttl_secs": 120,
                        "ban_ttl_secs": 3600,
                        "max_bans_per_min": 2
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let s = body_json(resp).await;
    assert_eq!(s["mode"], "signal_only");
    assert!(!s["webhook_token_masked"].as_str().unwrap().contains("fnm-secret-tok-1234"));

    // 3. Outside protected_prefixes -> ignored cleanly
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/integrations/fastnetmon/webhook")
                .header("Authorization", "Bearer fnm-secret-tok-1234")
                .header("Content-Type", "application/json")
                .body(Body::from(
                    json!({"action":"attack_details","ip":"198.51.100.1","target_ip":"198.51.100.2","pps":90000})
                        .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let ig = body_json(resp).await;
    assert_eq!(ig["ignored"], "outside_protected_prefixes");

    // 4. Inside protected_prefixes in signal_only -> sets under_attack, does NOT ban
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/integrations/fastnetmon/webhook")
                .header("Authorization", "Bearer fnm-secret-tok-1234")
                .header("Content-Type", "application/json")
                .body(Body::from(
                    json!({"action":"ban","ip":"198.51.100.10","target_ip":"192.0.2.10","attack_type":"syn_flood","pps":550000,"gbps":12.5})
                        .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let sig = body_json(resp).await;
    assert_eq!(sig["under_attack"], true);
    assert_eq!(sig["banned"], false);
    assert_eq!(sig["skipped"], "signal_only_mode");
    assert!(!eng.is_blocked_str("198.51.100.10"));

    // 5. Switch to sync_bans -> bans up to max_bans_per_min=2, skips whitelist & learning_mode
    let _ = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri("/api/v1/integrations/fastnetmon/settings")
                .header("Authorization", "Bearer adm-tok")
                .header("Content-Type", "application/json")
                .body(Body::from(json!({"mode": "sync_bans"}).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();

    // Whitelisted IP refused
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/integrations/fastnetmon/webhook")
                .header("Authorization", "Bearer fnm-secret-tok-1234")
                .header("Content-Type", "application/json")
                .body(Body::from(
                    json!({"action":"ban","ip":"203.0.113.40","target_ip":"192.0.2.10"}).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(body_json(resp).await["skipped"], "whitelisted_or_agent");
    assert!(!eng.is_blocked_str("203.0.113.40"));

    // 1st and 2nd ban succeed; 3rd is rate-limited
    for (ip, want_banned) in [
        ("198.51.100.11", true),
        ("198.51.100.12", true),
        ("198.51.100.13", false),
    ] {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(Method::POST)
                    .uri("/api/v1/integrations/fastnetmon/webhook")
                    .header("Authorization", "Bearer fnm-secret-tok-1234")
                    .header("Content-Type", "application/json")
                    .body(Body::from(
                        json!({"action":"ban","ip":ip,"target_ip":"192.0.2.10","attack_type":"udp_amp"}).to_string(),
                    ))
                    .unwrap(),
            )
            .await
            .unwrap();
        let v = body_json(resp).await;
        assert_eq!(v["banned"], want_banned, "ip={ip}");
    }

    // Manual ban must NOT be unbanned by FastNetMon!
    assert!(eng.block_target_with_duration("198.51.100.99", "manual_admin_ban", 1, 3600));
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/integrations/fastnetmon/webhook")
                .header("Authorization", "Bearer fnm-secret-tok-1234")
                .header("Content-Type", "application/json")
                .body(Body::from(
                    json!({"action":"unban","ip":"198.51.100.99","target_ip":"192.0.2.10"}).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(body_json(resp).await["unbanned"], false);
    assert!(eng.is_blocked_str("198.51.100.99"));

    // FastNetMon-owned ban MUST be unbanned cleanly
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/integrations/fastnetmon/webhook")
                .header("Authorization", "Bearer fnm-secret-tok-1234")
                .header("Content-Type", "application/json")
                .body(Body::from(
                    json!({"action":"unban","ip":"198.51.100.11","target_ip":"192.0.2.10"}).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(body_json(resp).await["unbanned"], true);
    assert!(!eng.is_blocked_str("198.51.100.11"));

    // Learning Mode suppresses FastNetMon bans
    eng.set_learning_mode_until(Some(Utc::now() + ChronoDuration::hours(1)));
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/integrations/fastnetmon/webhook")
                .header("Authorization", "Bearer fnm-secret-tok-1234")
                .header("Content-Type", "application/json")
                .body(Body::from(
                    json!({"action":"ban","ip":"198.51.100.14","target_ip":"192.0.2.10"}).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(body_json(resp).await["skipped"], "learning_mode");
}

#[tokio::test]
async fn test_fastnetmon_advanced_outbound_blackhole_and_cap() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_addr = listener.local_addr().unwrap();
    let mock_app = Router::new()
        .route("/blackhole/{ip}", put(|| async { StatusCode::OK }))
        .route("/blackhole/{ip}", delete(|| async { StatusCode::OK }));
    tokio::spawn(async move {
        let _ = axum::serve(listener, mock_app).await;
    });

    let dir = tempfile::tempdir().unwrap();
    let (app, _eng) = make_app(dir.path());

    let _ = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri("/api/v1/integrations/fastnetmon/settings")
                .header("Authorization", "Bearer adm-tok")
                .header("Content-Type", "application/json")
                .body(Body::from(
                    json!({
                        "adv_api_url": format!("http://{mock_addr}"),
                        "adv_api_user": "admin",
                        "adv_api_pass": "test-pass",
                        "adv_max_active_blackholes": 1
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();

    // Whitelisted IP refused
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/integrations/fastnetmon/blackhole")
                .header("Authorization", "Bearer adm-tok")
                .header("Content-Type", "application/json")
                .body(Body::from(json!({"ip":"203.0.113.40"}).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

    // 1st blackhole succeeds
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/integrations/fastnetmon/blackhole")
                .header("Authorization", "Bearer adm-tok")
                .header("Content-Type", "application/json")
                .body(Body::from(json!({"ip":"198.51.100.77"}).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // 2nd hits active cap=1
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/integrations/fastnetmon/blackhole")
                .header("Authorization", "Bearer adm-tok")
                .header("Content-Type", "application/json")
                .body(Body::from(json!({"ip":"198.51.100.78"}).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

    // Delete frees the slot
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::DELETE)
                .uri("/api/v1/integrations/fastnetmon/blackhole/198.51.100.77")
                .header("Authorization", "Bearer adm-tok")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
}

#[tokio::test]
async fn test_fastnetmon_agent_relay_and_central_handler() {
    use axum::extract::State as AxState;
    use axum::http::HeaderMap;
    use axum::routing::post;
    use tokio::sync::Notify;

    let got_payload: Arc<std::sync::Mutex<Option<(String, Value)>>> =
        Arc::new(std::sync::Mutex::new(None));
    let notified = Arc::new(Notify::new());
    let gp = Arc::clone(&got_payload);
    let nf = Arc::clone(&notified);

    let mock_center = Router::new()
        .route(
            "/api/v1/cluster/fastnetmon/relay",
            post(
                |AxState((gp, nf)): AxState<(Arc<std::sync::Mutex<Option<(String, Value)>>>, Arc<Notify>)>,
                 headers: HeaderMap,
                 axum::Json(body): axum::Json<Value>| async move {
                    let auth = headers
                        .get("authorization")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("")
                        .to_string();
                    *gp.lock().unwrap() = Some((auth, body));
                    nf.notify_one();
                    StatusCode::OK
                },
            ),
        )
        .with_state((gp, nf));

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let mock_addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let _ = axum::serve(listener, mock_center).await;
    });

    // 1. Agent side receives webhook and relays non-blockingly to mock central server
    let dir = tempfile::tempdir().unwrap();
    let store = Arc::new(StateStore::open("").expect("store"));
    let eng = Engine::new(EngineOptions::default());
    let (agent_app, agent_st) = build_router(ServerOptions {
        engine: Arc::clone(&eng),
        store,
        admin_token: "adm-tok".into(),
        telegram_bot_token: String::new(),
        telegram_chat_id: String::new(),
        telegram_api_base: String::new(),
        http_addr: "127.0.0.1:9095".into(),
        udp_addr: String::new(),
        firewall_enabled: false,
        mode: RunMode::Agent,
        agent_token: "agt-tok".into(),
        data_dir: dir.path().to_path_buf(),
        feeds_dir: dir.path().to_path_buf(),
        bundle_sign_key: String::new(),
        bundle_pubkey: String::new(),
        canary_agents: Vec::new(),
    });
    agent_st.fastnetmon.set_agent_upstream(
        format!("http://{mock_addr}"),
        "edge-03".into(),
        "agt-tok".into(),
    );

    let resp = agent_app
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/integrations/fastnetmon/webhook")
                .header("Authorization", "Bearer adm-tok")
                .header("Content-Type", "application/json")
                .body(Body::from(
                    json!({"action":"attack_details","ip":"198.51.100.50","pps":250000,"gbps":4.2,"attack_type":"udp_amp"})
                        .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let r = body_json(resp).await;
    assert_eq!(r["relayed"], true);
    assert_eq!(r["under_attack"], true);

    tokio::time::timeout(std::time::Duration::from_secs(3), notified.notified())
        .await
        .expect("relay must arrive");
    let (auth, body) = got_payload.lock().unwrap().clone().unwrap();
    assert_eq!(auth, "Bearer agt-tok");
    assert_eq!(body["origin_agent_id"], "edge-03");
    assert_eq!(body["pps"], 250000);

    // 2. Central server relay endpoint rejects bad token, accepts valid token, records origin_agent_id
    let dir2 = tempfile::tempdir().unwrap();
    let (srv_app, srv_eng) = make_app(dir2.path());
    let resp = srv_app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/cluster/fastnetmon/relay")
                .header("Authorization", "Bearer bad-tok")
                .header("Content-Type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

    let resp = srv_app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/cluster/fastnetmon/relay")
                .header("Authorization", "Bearer agt-tok")
                .header("Content-Type", "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(body_json(resp).await["under_attack"], true);

    let resp = srv_app
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/integrations/fastnetmon/status")
                .header("Authorization", "Bearer adm-tok")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let st = body_json(resp).await;
    assert_eq!(st["under_attack"], true);
    assert_eq!(st["wave"]["last_origin_agent_id"], "edge-03");
    assert!(!srv_eng.is_blocked_str("198.51.100.50"));
}
