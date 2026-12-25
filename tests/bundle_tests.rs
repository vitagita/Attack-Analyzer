use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use http_body_util::BodyExt;
use obwg_attack_analyzer::analyzer::{Engine, EngineOptions};
use obwg_attack_analyzer::cluster::RunMode;
use obwg_attack_analyzer::server::{build_router, ServerOptions};
use obwg_attack_analyzer::sigdb::bundle::{
    apply_overrides, decompress_bundle_bytes, generate_ed25519_keypair, load_overrides,
    publish_bundle, rollback_bundle, run_fp_safety_gate, save_overrides, sha256_hex,
    verify_manifest_signature, SignatureOverride,
};
use obwg_attack_analyzer::sigdb::{Severity, SigMode, SignatureDef};
use obwg_attack_analyzer::store::StateStore;
use serde_json::Value;
use std::sync::Arc;
use tower::ServiceExt;

fn dummy_rule(id: &str, uri: &str, mode: SigMode) -> SignatureDef {
    SignatureDef {
        id: id.into(),
        name: format!("Test rule {id}"),
        category: "test_cve".into(),
        source: "nuclei".into(),
        cve_ids: vec!["CVE-2026-0001".into()],
        in_cisa_kev: false,
        severity: Severity::High,
        confidence: obwg_attack_analyzer::sigdb::Confidence::High,
        weight: 50,
        mode,
        stack_profiles: vec![],
        methods: vec![],
        exact_methods: vec![],
        headers_present: vec![],
        path_exact: vec![],
        backup_ext: vec![],
        path_prefix: vec![],
        uri_anchors: vec![uri.into()],
        query_anchors: vec![],
        header_anchors: vec![],
        body_anchors: vec![],
        regex_verify: None,
        require_also: None,
        path_exclusions: vec!["/src/".into()],
        status_code: 403,
        content_type: "text/plain".into(),
        decoy_body: "Forbidden".into(),
    }
}

#[test]
fn test_bundle_sign_verify_fp_gate_overrides_and_rollback() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (priv_hex, pub_hex) = generate_ed25519_keypair().expect("keygen");

    // 1. FP Safety Gate quarantines an external rule matching benign `/api/v1/users`
    let mut rules = vec![
        dummy_rule("SIG-BAD-FP", "/api/v1/users", SigMode::InstantBan),
        dummy_rule("SIG-GOOD-1", "/exploit-unique-path-xyz", SigMode::Audit),
    ];
    let quarantined = run_fp_safety_gate(&mut rules);
    assert_eq!(quarantined, vec!["SIG-BAD-FP"]);
    assert_eq!(rules[0].mode, SigMode::Audit);

    // 2. Overrides win over external rules
    let ovs = vec![SignatureOverride {
        id: "SIG-GOOD-1".into(),
        mode: Some(SigMode::InstantBan),
        disabled: None,
        severity: Some(Severity::Critical),
        note: Some("promoted".into()),
    }];
    save_overrides(dir.path(), &ovs).expect("save overrides");
    let loaded_ovs = load_overrides(dir.path());
    apply_overrides(&mut rules, &loaded_ovs);
    assert_eq!(rules[1].mode, SigMode::InstantBan);
    assert_eq!(rules[1].severity, Severity::Critical);

    // 3. Publish signed v1 bundle, verify SHA-256 & Ed25519, reject tampering
    let (m1, _db1) = publish_bundle(
        dir.path(),
        vec![
            dummy_rule("SIG-GOOD-1", "/exploit-unique-path-xyz", SigMode::Audit),
            dummy_rule("SIG-BAD-FP", "/api/v1/users", SigMode::InstantBan),
        ],
        &priv_hex,
        vec![],
        true,
    )
    .expect("publish v1");
    assert_eq!(m1.quarantined_count, 1);
    assert!(m1.ed25519_sig.is_some());
    verify_manifest_signature(&m1, &pub_hex).expect("valid sig");

    let mut tampered = m1.clone();
    tampered.rule_count += 1;
    assert!(verify_manifest_signature(&tampered, &pub_hex).is_err());

    // 4. Publish v2 with extra rule, verify decompress roundtrip, then rollback to v1
    std::thread::sleep(std::time::Duration::from_millis(20));
    let (m2, _db2) = publish_bundle(
        dir.path(),
        vec![
            dummy_rule("SIG-GOOD-1", "/exploit-unique-path-xyz", SigMode::Audit),
            dummy_rule("SIG-GOOD-2", "/another-exploit-path-abc", SigMode::Audit),
        ],
        &priv_hex,
        vec![],
        true,
    )
    .expect("publish v2");
    assert_eq!(m2.delta_added, 1);
    assert_eq!(m2.delta_removed, 1);

    let comp_name = match m2.encoding.as_str() {
        "zstd" => "bundle.json.zst",
        "gzip" => "bundle.json.gz",
        _ => "bundle.json",
    };
    let comp_bytes = std::fs::read(dir.path().join(comp_name)).unwrap();
    let decomp = decompress_bundle_bytes(&comp_bytes, &m2.encoding).expect("decompress");
    assert_eq!(sha256_hex(&decomp), m2.sha256);

    // 5. Rollback restores v1
    let (rb_manifest, _rb_db) = rollback_bundle(dir.path()).expect("rollback");
    assert!(rb_manifest.version.contains("-rb"));
    let raw = std::fs::read(dir.path().join("bundle.json")).unwrap();
    assert_eq!(sha256_hex(&raw), m1.sha256);
}

#[tokio::test]
async fn test_bundle_canary_distribution_and_reload_api() {
    let dir = tempfile::tempdir().expect("tempdir");
    let (priv_hex, pub_hex) = generate_ed25519_keypair().expect("keygen");
    publish_bundle(
        dir.path(),
        vec![dummy_rule("SIG-C1", "/unique-canary-probe", SigMode::Audit)],
        &priv_hex,
        vec!["edge-01".into()],
        true,
    )
    .expect("publish canary");

    let store = Arc::new(StateStore::open("").unwrap());
    let eng = Engine::new(EngineOptions::default());
    let (app, _st) = build_router(ServerOptions {
        engine: eng,
        store,
        admin_token: "adm".into(),
        telegram_bot_token: String::new(),
        telegram_chat_id: String::new(),
        telegram_api_base: String::new(),
        http_addr: "127.0.0.1:777".into(),
        udp_addr: String::new(),
        firewall_enabled: false,
        mode: RunMode::Server,
        agent_token: "agt".into(),
        data_dir: dir.path().to_path_buf(),
        feeds_dir: dir.path().join("feeds"),
        bundle_sign_key: priv_hex,
        bundle_pubkey: pub_hex,
        canary_agents: vec!["edge-01".into()],
    });

    // Non-canary agent held back
    let r_hold = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/cluster/bundle/manifest?agent_id=edge-02")
                .header("Authorization", "Bearer agt")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_hold.status(), StatusCode::OK);
    let b_hold: Value = serde_json::from_slice(&r_hold.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert_eq!(b_hold["canary_hold"], true);

    // Canary agent allowed
    let r_ok = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/cluster/bundle/manifest?agent_id=edge-01")
                .header("Authorization", "Bearer agt")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let b_ok: Value = serde_json::from_slice(&r_ok.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert!(b_ok.get("sha256").is_some());

    // Promote to all nodes
    let r_prom = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/api/v1/sigdb/promote")
                .header("Authorization", "Bearer adm")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r_prom.status(), StatusCode::OK);

    // Now edge-02 receives full manifest
    let r_all = app
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/cluster/bundle/manifest?agent_id=edge-02")
                .header("Authorization", "Bearer agt")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let b_all: Value = serde_json::from_slice(&r_all.into_body().collect().await.unwrap().to_bytes()).unwrap();
    assert!(b_all.get("sha256").is_some());
}

#[test]
fn test_extra_feeds_parsers_feodo_spamhaus_owasp_neo23x0() {
    use obwg_attack_analyzer::sigdb::extra_feeds::*;

    let feodo = "# comment\n198.51.100.10\n203.0.113.5\nnot-an-ip\n198.51.100.10\n";
    assert_eq!(parse_feodo_ip_list(feodo), vec!["198.51.100.10", "203.0.113.5"]);

    let drop_txt = "; Spamhaus DROP\n192.0.2.0/24 ; SBL12345\n198.51.100.0/24 ; SBL67890\n";
    assert_eq!(parse_spamhaus_drop(drop_txt), vec!["192.0.2.0/24", "198.51.100.0/24"]);

    let c2_txt = "# LOKI C2\nevil-c2-domain.example\n58.64.143.244\n";
    let (audit_ips, dom_rules) = parse_neo23x0_c2_iocs(c2_txt);
    assert_eq!(audit_ips, vec!["58.64.143.244"]);
    assert_eq!(dom_rules.len(), 1);
    assert_eq!(dom_rules[0].mode, SigMode::Audit);
    assert_eq!(dom_rules[0].source, "neo23x0_drl11");

    let yar = r#"
rule WEBSHELL_Test_PHP {
  strings:
    $s1 = "shell_exec(base64_decode($_REQUEST['cmd']))"
    $s2 = "<html>"
  condition:
    any of them
}
"#;
    let ws = parse_neo23x0_webshell_yara(yar);
    assert_eq!(ws.len(), 1);
    assert_eq!(ws[0].mode, SigMode::Audit);
    assert_eq!(ws[0].body_anchors.len(), 1);

    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("scanners-user-agents.data"),
        "# CRS\ncurl\nsqlmap\nnikto\n",
    )
    .unwrap();
    let crs = parse_owasp_crs_dir(dir.path());
    assert_eq!(crs.len(), 1);
    assert_eq!(crs[0].mode, SigMode::Audit);
    assert!(crs[0].header_anchors.contains(&"sqlmap".to_string()));
    assert!(!crs[0].header_anchors.contains(&"curl".to_string()));
}

#[test]
fn test_audit_only_never_autobans_and_benign_client_endpoint_excluded() {
    use axum::http::Method;
    use obwg_attack_analyzer::analyzer::{Engine, EngineOptions, Event};
    use obwg_attack_analyzer::server::is_benign_client_endpoint;
    use obwg_attack_analyzer::sigdb::bundle::default_overrides;

    let ovs = default_overrides();
    assert!(ovs.iter().any(|o| o.id == "SIG-NUC-CVE-2026-123270" && o.disabled == Some(true)));
    assert!(ovs.iter().any(|o| o.id == "SIG-NUC-CVE-2023-35843" && o.disabled == Some(true)));

    assert!(is_benign_client_endpoint(
        &Method::GET,
        b"/api/v1/client/version",
        b"platform=android"
    ));
    assert!(is_benign_client_endpoint(
        &Method::GET,
        b"/api/v1/client/download/android-apk",
        b""
    ));
    assert!(!is_benign_client_endpoint(
        &Method::GET,
        b"/api/v1/client/version",
        b"platform=../../etc/passwd"
    ));
    assert!(!is_benign_client_endpoint(
        &Method::GET,
        b"/api/v1/client/download/%2e%2e/secret",
        b""
    ));

    let eng = Engine::new(EngineOptions::default());
    let mut cfg = eng.config();
    cfg.auto_block = true;
    cfg.block_threshold = 1;
    cfg.block_duration_seconds = 0;
    eng.update_config(cfg);

    let ev = Event {
        id: "ev-audit".into(),
        timestamp: chrono::Utc::now(),
        layer: "https_mirror".into(),
        category: "nuclei_cve".into(),
        severity: "critical".into(),
        source_ip: "198.51.100.168".into(),
        source_port: 443,
        target: "GET /api/v1/client/version?platform=android".into(),
        action: "audit_only".into(),
        details: "SIG-NUC-CVE-2026-123270".into(),
        payload_hex: String::new(),
        user_agent: "Dalvik/2.1.0".into(),
    };
    let rec = eng.record_event(ev, false);
    assert_eq!(rec.action, "audit_only");
    assert!(!eng.is_blocked_str("198.51.100.168"));
}
