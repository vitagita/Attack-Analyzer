use chrono::Utc;
use obwg_attack_analyzer::analyzer::{Event, NotifyMode, TelegramNotifyPolicy};
use obwg_attack_analyzer::server::telegram::DigestAccumulator;
use obwg_attack_analyzer::store::StateStore;

fn sample_event(category: &str, severity: &str, ip: &str, action: &str, details: &str) -> Event {
    Event {
        id: "ev-1".into(),
        timestamp: Utc::now(),
        layer: "udp".into(),
        category: category.into(),
        severity: severity.into(),
        source_ip: ip.into(),
        source_port: 40000,
        target: "udp/443".into(),
        action: action.into(),
        details: details.into(),
        payload_hex: String::new(),
        user_agent: String::new(),
    }
}

#[test]
fn test_default_policy_routes_exploits_immediately_and_groups_scanners() {
    let p = TelegramNotifyPolicy::default();

    // Exploits always immediate by default (even if severity is medium)
    assert_eq!(
        p.resolve_mode(&sample_event("sigdb_http_exploit", "high", "1.2.3.4", "alert", "CVE")),
        NotifyMode::Immediate
    );
    assert_eq!(
        p.resolve_mode(&sample_event("honeytoken_login", "medium", "1.2.3.4", "alert", "canary")),
        NotifyMode::Immediate
    );
    assert_eq!(
        p.resolve_mode(&sample_event("sigdb_cve_probe", "critical", "1.2.3.4", "alert", "RCE")),
        NotifyMode::Immediate
    );

    // Scanners grouped into hourly digest even when QUIC scanner is high severity
    assert_eq!(
        p.resolve_mode(&sample_event("quic_scanner_probe", "high", "2.3.4.5", "shadow_relay", "QUIC")),
        NotifyMode::Digest
    );
    assert_eq!(
        p.resolve_mode(&sample_event("tcp_port_scan", "medium", "2.3.4.5", "audit", "SYN")),
        NotifyMode::Digest
    );
    assert_eq!(
        p.resolve_mode(&sample_event("sip_scanner", "low", "2.3.4.5", "audit", "SIP")),
        NotifyMode::Digest
    );

    // Brute force defaults to digest
    assert_eq!(
        p.resolve_mode(&sample_event("password_bruteforce", "high", "3.4.5.6", "audit", "bad pass")),
        NotifyMode::Digest
    );

    // Unclassified low defaults to off
    assert_eq!(
        p.resolve_mode(&sample_event("misc_noise", "low", "4.5.6.7", "audit", "noise")),
        NotifyMode::Off
    );

    // Repeat hits from already-blocked IPs summarized in hourly digest by default
    assert_eq!(
        p.resolve_mode(&sample_event("sigdb_http_exploit", "critical", "5.6.7.8", "dropped_by_nft", "blocked")),
        NotifyMode::Digest
    );
}

#[test]
fn test_custom_policy_overrides_inherit_and_normalization() {
    let p = TelegramNotifyPolicy {
        critical: NotifyMode::Immediate,
        high: NotifyMode::Digest,
        medium: NotifyMode::Off,
        low: NotifyMode::Inherit, // normalized -> Off
        scanners: NotifyMode::Off,
        exploits: NotifyMode::Inherit, // falls back to severity
        bruteforce: NotifyMode::Immediate,
        dropped_by_nft: NotifyMode::Off,
        digest_interval_minutes: 0, // normalized -> 1
        ignore_already_blocked: false,
    }
    .normalized();

    assert_eq!(p.low, NotifyMode::Off);
    assert_eq!(p.digest_interval_minutes, 1);

    // Scanners silenced explicitly
    assert_eq!(
        p.resolve_mode(&sample_event("quic_scanner_probe", "high", "1.1.1.1", "audit", "q")),
        NotifyMode::Off
    );
    // Exploits inherit severity
    assert_eq!(
        p.resolve_mode(&sample_event("sigdb_http_exploit", "high", "1.1.1.1", "audit", "e")),
        NotifyMode::Digest
    );
    assert_eq!(
        p.resolve_mode(&sample_event("sigdb_http_exploit", "critical", "1.1.1.1", "alert", "e")),
        NotifyMode::Immediate
    );
    // Repeat dropped_by_nft silenced when explicitly set to Off
    assert_eq!(
        p.resolve_mode(&sample_event("sigdb_http_exploit", "critical", "1.1.1.1", "dropped_by_nft", "e")),
        NotifyMode::Off
    );
    // Bruteforce overridden to immediate
    assert_eq!(
        p.resolve_mode(&sample_event("password_bruteforce", "low", "1.1.1.1", "audit", "b")),
        NotifyMode::Immediate
    );
}

#[test]
fn test_digest_accumulator_groups_counts_and_drains() {
    let mut d = DigestAccumulator::default();
    d.push(&sample_event(
        "quic_scanner_probe",
        "high",
        "198.51.100.20",
        "shadow_relay + auto_blocked_ip",
        "QUIC GREASE 0xbabababa",
    ));
    d.push(&sample_event(
        "quic_scanner_probe",
        "high",
        "198.51.100.20",
        "shadow_relay",
        "QUIC GREASE 0xbabababa",
    ));
    d.push(&sample_event(
        "tcp_port_scan",
        "medium",
        "10.20.30.40",
        "audit",
        "SYN scan across 18 ports",
    ));
    d.push(&sample_event(
        "quic_scanner_probe",
        "high",
        "198.51.100.20",
        "dropped_by_nft",
        "repeat blocked packet",
    ));
    d.push(&sample_event(
        "quic_scanner_probe",
        "high",
        "198.51.100.20",
        "dropped_by_nft",
        "repeat blocked packet",
    ));
    d.push(&sample_event(
        "tcp_port_scan",
        "medium",
        "198.51.100.200",
        "dropped_by_nft",
        "repeat blocked packet",
    ));

    assert_eq!(d.total_events(), 6);
    assert_eq!(d.bucket_count(), 3);

    let (msg, total, buckets) = d.drain_formatted(60).expect("digest should be present");
    assert_eq!(total, 6);
    assert_eq!(buckets, 3);
    assert!(msg.contains("за 1 ч"));
    assert!(msg.contains("Событий: *6*"));
    assert!(msg.contains("Автобанов: *1*"));
    assert!(msg.contains("quic_scanner_probe"));
    assert!(msg.contains("198.51.100.20 (2)"));
    assert!(msg.contains("tcp_port_scan"));
    assert!(msg.contains("Повторные блокировки (`dropped_by_nft`):* *3*"));
    assert!(msg.contains("198.51.100.200 (1)"));
    assert!(d.is_empty());
    assert!(d.drain_formatted(60).is_none());
}

#[test]
fn test_store_persists_telegram_policy() {
    let dir = std::env::temp_dir().join(format!("aa_policy_test_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let path = dir.join("state.json");
    let store = StateStore::open(path.to_str().unwrap()).unwrap();

    // Defaults when not saved yet
    assert_eq!(store.telegram_policy(), TelegramNotifyPolicy::default());

    let custom = TelegramNotifyPolicy {
        critical: NotifyMode::Immediate,
        high: NotifyMode::Digest,
        medium: NotifyMode::Off,
        low: NotifyMode::Off,
        scanners: NotifyMode::Off,
        exploits: NotifyMode::Immediate,
        bruteforce: NotifyMode::Digest,
        dropped_by_nft: NotifyMode::Digest,
        digest_interval_minutes: 9999, // clamped to 1440
        ignore_already_blocked: false,
    };
    store.save_telegram_policy(custom).unwrap();

    let reloaded = StateStore::open(path.to_str().unwrap()).unwrap();
    let got = reloaded.telegram_policy();
    assert_eq!(got.high, NotifyMode::Digest);
    assert_eq!(got.scanners, NotifyMode::Off);
    assert_eq!(got.dropped_by_nft, NotifyMode::Digest);
    assert_eq!(got.digest_interval_minutes, 1440);
    assert!(!got.ignore_already_blocked);

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn test_pps_chart_png_base64_and_ddos_cooldown() {
    use obwg_attack_analyzer::cluster::{ClusterState, PpsSample, RunMode};
    use obwg_attack_analyzer::server::chart::render_pps_chart_png;
    use obwg_attack_analyzer::server::telegram::{base64_decode, base64_encode};
    use std::time::Duration;

    let now = Utc::now();
    let hist = vec![
        PpsSample { ts: now - chrono::Duration::seconds(18), pps: 120, under_attack: false },
        PpsSample { ts: now - chrono::Duration::seconds(12), pps: 8400, under_attack: false },
        PpsSample { ts: now - chrono::Duration::seconds(6), pps: 27500, under_attack: true },
        PpsSample { ts: now, pps: 19200, under_attack: true },
    ];
    let png = render_pps_chart_png("edge-01", "FI", 19200, 27500, true, &hist);
    assert!(png.starts_with(b"\x89PNG\r\n\x1a\n"));
    assert!(png.windows(4).any(|w| w == b"IHDR"));
    assert!(png.windows(4).any(|w| w == b"PLTE"));
    assert!(png.windows(4).any(|w| w == b"IDAT"));
    assert!(png.ends_with(b"IEND\xaeB`\x82"));

    let b64 = base64_encode(&png);
    let back = base64_decode(&b64).expect("base64 decode");
    assert_eq!(back, png);

    let cl = ClusterState::new(RunMode::Server, "tok".into(), "v1".into());
    assert!(!cl.should_send_ddos_chart("edge-01", false, Duration::from_secs(300)));
    assert!(cl.should_send_ddos_chart("edge-01", true, Duration::from_secs(300)));
    assert!(!cl.should_send_ddos_chart("edge-01", true, Duration::from_secs(300)));
    assert!(!cl.should_send_ddos_chart("edge-01", false, Duration::from_secs(300)));
    // Still inside cooldown even after flapping
    assert!(!cl.should_send_ddos_chart("edge-01", true, Duration::from_secs(300)));
    // Zero cooldown allows immediate re-send
    assert!(cl.should_send_ddos_chart("edge-01", true, Duration::ZERO));
}
