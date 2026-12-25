use axum::http::Method;
use chrono::{Duration as ChronoDuration, Utc};
use obwg_attack_analyzer::analyzer::log_watch::{process_log_line, LogWatchConfig};
use obwg_attack_analyzer::analyzer::{Engine, EngineOptions, Event};
use obwg_attack_analyzer::sigdb::bundle::run_fp_safety_gate_with_corpus;
use obwg_attack_analyzer::sigdb::learning::{
    analyze_log_dry_run, append_clean_corpus_sample, load_allow_paths, load_clean_corpus,
    parse_nginx_access_line, parse_sshd_sftp_line, parse_target_method_path_query,
    save_allow_paths, AllowPathHandle, AllowPathRule, CleanCorpusSample, SshAuthEvent,
};
use obwg_attack_analyzer::sigdb::{
    CompiledSignatureDb, Severity, SigMode, SignatureDef, SignatureDbHandle, StackProfile,
};

fn dummy_external_rule(id: &str, uri_anchor: &str) -> SignatureDef {
    SignatureDef {
        id: id.into(),
        name: format!("Test {id}"),
        category: "test_cve".into(),
        source: "nuclei".into(),
        cve_ids: vec![],
        in_cisa_kev: false,
        severity: Severity::Critical,
        confidence: obwg_attack_analyzer::sigdb::Confidence::High,
        weight: 10,
        mode: SigMode::InstantBan,
        stack_profiles: vec![StackProfile::Generic],
        methods: vec![],
        exact_methods: vec![],
        headers_present: vec![],
        path_exact: vec![],
        backup_ext: vec![],
        path_prefix: vec![],
        uri_anchors: vec![uri_anchor.into()],
        query_anchors: vec![],
        header_anchors: vec![],
        body_anchors: vec![],
        regex_verify: None,
        require_also: None,
        path_exclusions: vec![],
        status_code: 403,
        content_type: "text/plain".into(),
        decoy_body: String::new(),
    }
}

#[test]
fn test_allow_paths_matching_antievasi_and_persistence() {
    let dir = tempfile::tempdir().unwrap();
    let rule = AllowPathRule {
        id: "r1".into(),
        method: "GET".into(),
        path_prefix: "/api/v1/my-app/ping".into(),
        exact: true,
        user_agent_contains: "MyApp".into(),
        host_contains: String::new(),
        note: "test".into(),
        created_at: Utc::now(),
    };
    save_allow_paths(dir.path(), &[rule]).unwrap();
    let loaded = load_allow_paths(dir.path());
    assert_eq!(loaded.len(), 1);
    assert!(loaded[0].matches(&Method::GET, b"/api/v1/my-app/ping", b"v=1", "api.ex", "MyApp/2.0"));
    assert!(!loaded[0].matches(&Method::GET, b"/api/v1/my-app/ping", b"v=1", "api.ex", "curl/8.0"));
    // Anti-evasion: traversal & injection always rejected!
    assert!(!loaded[0].matches(&Method::GET, b"/api/v1/my-app/ping", b"v=../../etc/passwd", "api.ex", "MyApp/2.0"));
    assert!(!loaded[0].matches(&Method::GET, b"/api/v1/my-app/ping", b"x=${jndi:ldap://a}", "api.ex", "MyApp/2.0"));

    assert_eq!(
        parse_target_method_path_query("GET /api/v1/client/version?platform=android"),
        ("GET".into(), "/api/v1/client/version".into(), "platform=android".into())
    );
}

#[test]
fn test_clean_corpus_quarantines_fp_external_rule() {
    let dir = tempfile::tempdir().unwrap();
    let sample = CleanCorpusSample {
        method: "GET".into(),
        path: "/custom/healthcheck".into(),
        query: "ok=1".into(),
        user_agent: "HealthBot/1.0".into(),
        host: String::new(),
        note: "benign".into(),
        created_at: Utc::now(),
    };
    assert!(append_clean_corpus_sample(dir.path(), sample.clone()).unwrap());
    assert!(!append_clean_corpus_sample(dir.path(), sample).unwrap()); // dedup
    let corpus = load_clean_corpus(dir.path());

    let mut rules = vec![dummy_external_rule("SIG-FP-TEST", "/custom/healthcheck")];
    let q = run_fp_safety_gate_with_corpus(&mut rules, &corpus);
    assert_eq!(q, vec!["SIG-FP-TEST"]);
    assert_eq!(rules[0].mode, SigMode::Audit);
}

#[test]
fn test_log_parsers_nginx_and_sshd_sftp() {
    let combined = r#"203.0.113.10 - - [25/Dec/2026:02:00:00 +0300] "GET /.env HTTP/1.1" 404 153 "-" "Mozilla/5.0""#;
    let p = parse_nginx_access_line(combined).unwrap();
    assert_eq!(p.ip, "203.0.113.10");
    assert_eq!(p.method, "GET");
    assert_eq!(p.uri, "/.env");
    assert_eq!(p.status, 404);
    assert_eq!(p.user_agent, "Mozilla/5.0");

    let json_ln = r#"{"remote_addr":"198.51.100.7","request":"POST /login HTTP/2.0","status":401,"http_user_agent":"Bot"}"#;
    let p2 = parse_nginx_access_line(json_ln).unwrap();
    assert_eq!(p2.ip, "198.51.100.7");
    assert_eq!(p2.status, 401);

    let ssh_fail = "Dec 25 02:10:01 srv sshd[1234]: Failed password for invalid user admin from 198.51.100.42 port 54321 ssh2";
    assert!(matches!(
        parse_sshd_sftp_line(ssh_fail),
        Some(SshAuthEvent::Failed { ip, category: "ssh_sftp_bruteforce", .. }) if ip == "198.51.100.42"
    ));

    let sftp_ok = "Dec 25 02:11:00 srv sshd[5678]: Accepted publickey for deployer from 203.0.113.77 port 2222 ssh2";
    assert!(matches!(
        parse_sshd_sftp_line(sftp_ok),
        Some(SshAuthEvent::Accepted { ip, .. }) if ip == "203.0.113.77"
    ));
}

#[test]
fn test_log_watch_nginx_sshd_and_dry_run_calibration() {
    let eng = Engine::new(EngineOptions::default());
    let db = CompiledSignatureDb::compile(
        &[dummy_external_rule("SIG-CUSTOM-BAD", "/evil/fp-path")],
        StackProfile::Generic,
    );
    let handle = SignatureDbHandle::new(db);
    let allow = AllowPathHandle::new(vec![]);

    // SSH/SFTP accepted user gets grace window and isn't falsely banned
    let ssh_cfg = LogWatchConfig {
        enabled: true,
        name: "auth".into(),
        path: "/var/log/auth.log".into(),
        format: "sshd_sftp".into(),
        custom_regex: String::new(),
        category: String::new(),
        severity: "high".into(),
        strike_threshold: 1,
        ban_duration_seconds: 3600,
    };
    let mut ok_ip = String::new();
    let ev_ok = process_log_line(
        &ssh_cfg,
        "Dec 25 02:11:00 srv sshd[1]: Accepted publickey for bob from 203.0.113.99 port 22 ssh2",
        &eng,
        &handle,
        &allow,
        None,
        &mut |_| true,
        &mut |ip| ok_ip = ip.to_string(),
        &|_| false,
    );
    assert!(ev_ok.is_none());
    assert_eq!(ok_ip, "203.0.113.99");

    // Failed password from untrusted IP triggers ban
    let ev_fail = process_log_line(
        &ssh_cfg,
        "Dec 25 02:12:00 srv sshd[2]: Failed password for root from 198.51.100.88 port 22 ssh2",
        &eng,
        &handle,
        &allow,
        None,
        &mut |_| true,
        &mut |_| {},
        &|ip| ip == "203.0.113.99",
    );
    assert!(ev_fail.is_some());
    assert!(eng.is_blocked_str("198.51.100.88"));

    // Dry-run calibration detects FP rule hitting 200 OK AND detects real 404 attack
    let dir = tempfile::tempdir().unwrap();
    let log_file = dir.path().join("access.log");
    std::fs::write(
        &log_file,
        concat!(
            "203.0.113.1 - - [25/Dec/2026:02:00:00 +0000] \"GET /evil/fp-path HTTP/1.1\" 200 500 \"-\" \"Chrome\"\n",
            "203.0.113.2 - - [25/Dec/2026:02:00:01 +0000] \"GET /evil/fp-path HTTP/1.1\" 200 500 \"-\" \"Safari\"\n",
            "198.51.100.55 - - [25/Dec/2026:02:00:02 +0000] \"GET /login HTTP/1.1\" 401 40 \"-\" \"Hydra\"\n",
        ),
    )
    .unwrap();
    let rep = analyze_log_dry_run(&log_file, "nginx", 1000, &handle.load(), &allow, None).unwrap();
    assert_eq!(rep.parsed_lines, 3);
    assert_eq!(rep.benign_2xx_lines, 2);
    assert_eq!(rep.fp_candidates.len(), 1);
    assert_eq!(rep.fp_candidates[0].sig_id, "SIG-CUSTOM-BAD");
    assert_eq!(rep.fp_candidates[0].status_200_count, 2);
    assert_eq!(rep.attack_candidates[0].ip, "198.51.100.55");
}

#[test]
fn test_learning_mode_prevents_autobans_and_collects_stats() {
    let eng = Engine::new(EngineOptions::default());
    let mut cfg = eng.config();
    cfg.auto_block = true;
    cfg.block_threshold = 1;
    eng.update_config(cfg);

    eng.set_learning_mode_until(Some(Utc::now() + ChronoDuration::hours(24)));
    assert!(eng.is_learning_mode_active());

    let ev = Event {
        id: "ev-learn".into(),
        timestamp: Utc::now(),
        layer: "https_mirror".into(),
        category: "nuclei_cve".into(),
        severity: "critical".into(),
        source_ip: "203.0.113.150".into(),
        source_port: 443,
        target: "GET /some/app/endpoint".into(),
        action: "https_443_ban".into(),
        details: "[edge-01] SIG-NUC-TEST-999 via Nginx".into(),
        payload_hex: String::new(),
        user_agent: String::new(),
    };
    let rec = eng.record_event(ev, true);
    assert_eq!(rec.action, "learning_audit");
    assert!(!eng.is_blocked_str("203.0.113.150"));
    let stats = eng.learning_stats_snapshot();
    assert_eq!(stats.len(), 1);
    assert_eq!(stats[0].key, "SIG-NUC-TEST-999");
    assert_eq!(stats[0].hits, 1);
}

#[test]
fn test_voip_freepbx_asterisk_and_freeswitch_parsers() {
    use obwg_attack_analyzer::sigdb::learning::{
        parse_asterisk_freepbx_line, parse_freeswitch_line,
    };

    let ast_sec_fail = r#"[2026-12-25 03:00:01] SECURITY[1234] res_security_log.c: SecurityEvent="InvalidPassword",EventTV="2026-12-25T03:00:01",RemoteAddress="IPV4/UDP/198.51.100.77/5060",AccountID="101""#;
    assert!(matches!(
        parse_asterisk_freepbx_line(ast_sec_fail),
        Some(SshAuthEvent::Failed { ip, category: "freepbx_sip_auth_fail", .. }) if ip == "198.51.100.77"
    ));

    let ast_sec_ok = r#"[2026-12-25 03:00:02] SECURITY[1234] res_security_log.c: SecurityEvent="SuccessfulAuth",RemoteAddress="IPV4/UDP/203.0.113.10/5060",AccountID="201""#;
    assert!(matches!(
        parse_asterisk_freepbx_line(ast_sec_ok),
        Some(SshAuthEvent::Accepted { ip, .. }) if ip == "203.0.113.10"
    ));

    let ast_full_fail = "NOTICE[1234] chan_sip.c: Registration from '<sip:100@pbx>' failed for '198.51.100.88:5060' - Wrong password";
    assert!(matches!(
        parse_asterisk_freepbx_line(ast_full_fail),
        Some(SshAuthEvent::Failed { ip, category: "freepbx_sip_bruteforce", .. }) if ip == "198.51.100.88"
    ));

    let fs_fail = "2026-12-25 03:01:00.123 [WARNING] sofia_reg.c: SIP auth failure (REGISTER) on sofia profile 'internal' for [100@pbx] from ip 198.51.100.91";
    assert!(matches!(
        parse_freeswitch_line(fs_fail),
        Some(SshAuthEvent::Failed { ip, category: "freeswitch_sip_auth_fail", .. }) if ip == "198.51.100.91"
    ));

    let fs_acl = "2026-12-25 03:01:05.000 [WARNING] sofia.c: Rejected by acl \"domains\" from 198.51.100.92";
    assert!(matches!(
        parse_freeswitch_line(fs_acl),
        Some(SshAuthEvent::Failed { ip, category: "freeswitch_acl_reject", .. }) if ip == "198.51.100.92"
    ));

    let fs_ok = "2026-12-25 03:01:10.000 [INFO] sofia_reg.c: SIP auth OK for [201@pbx] from [203.0.113.20]";
    assert!(matches!(
        parse_freeswitch_line(fs_ok),
        Some(SshAuthEvent::Accepted { ip, .. }) if ip == "203.0.113.20"
    ));
}

#[test]
fn test_discover_log_dir_recursive_and_auto_calibrate() {
    use obwg_attack_analyzer::sigdb::learning::discover_log_files;

    let dir = tempfile::tempdir().unwrap();
    let nginx_dir = dir.path().join("nginx");
    let ast_dir = dir.path().join("asterisk");
    let fs_dir = dir.path().join("freeswitch");
    std::fs::create_dir_all(&nginx_dir).unwrap();
    std::fs::create_dir_all(&ast_dir).unwrap();
    std::fs::create_dir_all(&fs_dir).unwrap();

    std::fs::write(
        nginx_dir.join("access.log"),
        "203.0.113.1 - - [25/Dec/2026:03:00:00 +0000] \"GET /api/v1/ok HTTP/1.1\" 200 100 \"-\" \"Chrome\"\n",
    )
    .unwrap();
    std::fs::write(
        dir.path().join("auth.log"),
        "Dec 25 03:00:01 srv sshd[1]: Failed password for root from 198.51.100.10 port 22 ssh2\n",
    )
    .unwrap();
    std::fs::write(
        ast_dir.join("security"),
        "[2026-12-25 03:00:01] SECURITY[1] res_security_log.c: SecurityEvent=\"InvalidPassword\",RemoteAddress=\"IPV4/UDP/198.51.100.20/5060\"\n",
    )
    .unwrap();
    std::fs::write(
        fs_dir.join("freeswitch.log"),
        "2026-12-25 03:00:02 [WARNING] sofia_reg.c: SIP auth failure (REGISTER) for [100] from ip 198.51.100.30\n",
    )
    .unwrap();
    // Compressed and binary files MUST be skipped
    std::fs::write(nginx_dir.join("access.log.1.gz"), b"\x1f\x8b\x08\x00binary").unwrap();
    std::fs::write(dir.path().join("wtmp"), b"\x00\x01\x02\x03").unwrap();

    let found = discover_log_files(dir.path(), 4, 32);
    assert_eq!(found.len(), 4);
    let fmts: Vec<&str> = found.iter().map(|d| d.format.as_str()).collect();
    assert!(fmts.contains(&"nginx"));
    assert!(fmts.contains(&"sshd_sftp"));
    assert!(fmts.contains(&"freepbx"));
    assert!(fmts.contains(&"freeswitch"));

    let db = CompiledSignatureDb::compile(&[], StackProfile::Generic);
    let allow = AllowPathHandle::new(vec![]);
    let rep = analyze_log_dry_run(dir.path(), "auto", 10_000, &db, &allow, None).unwrap();
    assert_eq!(rep.discovered_files.len(), 4);
    assert_eq!(rep.benign_2xx_lines, 1);
    assert_eq!(rep.auth_failed_lines, 3);
}

#[test]
fn test_mail_and_database_log_parsers_and_auto_detect() {
    use obwg_attack_analyzer::sigdb::learning::{
        detect_log_format, parse_database_log_line, parse_mail_log_line,
    };

    // Postfix / Dovecot / Exim
    let pf_fail = "Dec 25 03:20:00 mx postfix/smtpd[123]: warning: unknown[198.51.100.11]: SASL LOGIN authentication failed: UGFzc3dvcmQ6";
    assert!(matches!(
        parse_mail_log_line(pf_fail),
        Some(SshAuthEvent::Failed { ip, category: "mail_postfix_auth_fail", .. }) if ip == "198.51.100.11"
    ));
    let dc_fail = "Dec 25 03:20:01 mx dovecot: imap-login: Aborted login (auth failed, 1 attempts): user=<admin>, rip=198.51.100.12, lip=10.0.0.1";
    assert!(matches!(
        parse_mail_log_line(dc_fail),
        Some(SshAuthEvent::Failed { ip, category: "mail_dovecot_auth_fail", .. }) if ip == "198.51.100.12"
    ));
    let dc_ok = "Dec 25 03:20:02 mx dovecot: imap-login: Login: user=<alice>, method=PLAIN, rip=203.0.113.5, lip=10.0.0.1";
    assert!(matches!(
        parse_mail_log_line(dc_ok),
        Some(SshAuthEvent::Accepted { ip, .. }) if ip == "203.0.113.5"
    ));
    let exim_fail = "2026-12-25 03:20:03 plain authenticator failed for ([198.51.100.13]) [198.51.100.13]: 535 Incorrect authentication data";
    assert!(matches!(
        parse_mail_log_line(exim_fail),
        Some(SshAuthEvent::Failed { ip, category: "mail_exim_auth_fail", .. }) if ip == "198.51.100.13"
    ));

    // PostgreSQL / MySQL / Redis / MongoDB
    let pg_fail = r#"2026-12-25 03:21:00 UTC [555] FATAL:  password authentication failed for user "postgres" host="198.51.100.21""#;
    assert!(matches!(
        parse_database_log_line(pg_fail),
        Some(SshAuthEvent::Failed { ip, category: "db_postgres_auth_fail", .. }) if ip == "198.51.100.21"
    ));
    let mysql_fail = "2026-12-25T03:21:01Z 12 [Note] Access denied for user 'root'@'198.51.100.22' (using password: YES)";
    assert!(matches!(
        parse_database_log_line(mysql_fail),
        Some(SshAuthEvent::Failed { ip, category: "db_mysql_auth_fail", .. }) if ip == "198.51.100.22"
    ));
    let redis_fail = "123:M 25 Dec 2026 03:21:02 # Possible SECURITY ATTACK detected from 198.51.100.23";
    assert!(matches!(
        parse_database_log_line(redis_fail),
        Some(SshAuthEvent::Failed { ip, category: "db_redis_probe", .. }) if ip == "198.51.100.23"
    ));
    let mongo_fail = r#"{"t":{"$date":"2026-12-25"},"s":"I","c":"ACCESS","msg":"Authentication failed","attr":{"remote":"198.51.100.24:55123"}}"#;
    assert!(matches!(
        parse_database_log_line(mongo_fail),
        Some(SshAuthEvent::Failed { ip, category: "db_mongodb_auth_fail", .. }) if ip == "198.51.100.24"
    ));

    // Debian 13 sshd-session real line
    let sshd_sess = "Dec 25 06:33:53 node-01.example.com sshd-session[2449945]: Failed password for root from 198.51.100.61 port 37429 ssh2";
    assert!(matches!(
        parse_sshd_sftp_line(sshd_sess),
        Some(SshAuthEvent::Failed { ip, .. }) if ip == "198.51.100.61"
    ));

    // Auto-detection on files
    let dir = tempfile::tempdir().unwrap();
    let ml = dir.path().join("mail.log");
    std::fs::write(&ml, format!("{pf_fail}\n{dc_fail}\n")).unwrap();
    assert_eq!(detect_log_format(&ml), Some("mail"));

    let dbl = dir.path().join("postgresql.log");
    std::fs::write(&dbl, format!("{pg_fail}\n")).unwrap();
    assert_eq!(detect_log_format(&dbl), Some("database"));

    // Healthy Redis log with no attacks in first lines MUST still be recognized by path
    let redis_dir = dir.path().join("redis");
    std::fs::create_dir_all(&redis_dir).unwrap();
    let rlog = redis_dir.join("redis-server.log");
    std::fs::write(
        &rlog,
        "939:M 20 Dec 2026 00:04:01 * Background saving started by pid 123\n",
    )
    .unwrap();
    assert_eq!(detect_log_format(&rlog), Some("database"));
}
