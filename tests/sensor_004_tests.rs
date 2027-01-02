use axum::body::Body;
use axum::http::{Method, Request, StatusCode};
use http_body_util::BodyExt;
use obwg_attack_analyzer::analyzer::decoy::{parse_port_list, start_decoy_listeners};
use obwg_attack_analyzer::analyzer::l7_proto::{inspect_l7_tcp, inspect_l7_udp};
use obwg_attack_analyzer::analyzer::netflow::{start_netflow_collector, NetFlowParser};
use obwg_attack_analyzer::analyzer::smokescreen::{CountMinSketch, SmokescreenDetector};
use obwg_attack_analyzer::analyzer::sniffer::{parse_packet, PacketDetector, TCP_PSH, TCP_ACK};
use obwg_attack_analyzer::analyzer::tls_fp::{md5_hex, parse_tls_client_hello};
use obwg_attack_analyzer::analyzer::{Engine, EngineOptions};
use obwg_attack_analyzer::cluster::RunMode;
use obwg_attack_analyzer::server::{build_router, ServerOptions};
use obwg_attack_analyzer::sigdb::builtin::builtin_signatures;
use obwg_attack_analyzer::sigdb::{CompiledSignatureDb, SignatureDbHandle, StackProfile};
use obwg_attack_analyzer::store::StateStore;
use rand::{RngCore, SeedableRng};
use serde_json::Value;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::Instant;
use tower::ServiceExt;

fn build_client_hello(sni: &str, alpn: &str, include_grease: bool) -> Vec<u8> {
    let mut exts = Vec::new();
    if include_grease {
        exts.extend_from_slice(&[0x0a, 0x0a, 0x00, 0x00]); // GREASE ext
    }
    if !sni.is_empty() {
        let nb = sni.as_bytes();
        let mut sni_ext = Vec::new();
        let list_len = (nb.len() + 3) as u16;
        sni_ext.extend_from_slice(&list_len.to_be_bytes());
        sni_ext.push(0x00);
        sni_ext.extend_from_slice(&(nb.len() as u16).to_be_bytes());
        sni_ext.extend_from_slice(nb);
        exts.extend_from_slice(&0x0000u16.to_be_bytes());
        exts.extend_from_slice(&(sni_ext.len() as u16).to_be_bytes());
        exts.extend_from_slice(&sni_ext);
    }
    if !alpn.is_empty() {
        let ab = alpn.as_bytes();
        let mut alpn_ext = Vec::new();
        alpn_ext.extend_from_slice(&((ab.len() + 1) as u16).to_be_bytes());
        alpn_ext.push(ab.len() as u8);
        alpn_ext.extend_from_slice(ab);
        exts.extend_from_slice(&0x0010u16.to_be_bytes());
        exts.extend_from_slice(&(alpn_ext.len() as u16).to_be_bytes());
        exts.extend_from_slice(&alpn_ext);
    }
    // supported_groups (x25519, secp256r1)
    exts.extend_from_slice(&[0x00, 0x0a, 0x00, 0x06, 0x00, 0x04, 0x00, 0x1d, 0x00, 0x17]);
    // ec_point_formats (uncompressed)
    exts.extend_from_slice(&[0x00, 0x0b, 0x00, 0x02, 0x01, 0x00]);
    // supported_versions (TLS 1.3 + TLS 1.2)
    exts.extend_from_slice(&[0x00, 0x2b, 0x00, 0x05, 0x04, 0x03, 0x04, 0x03, 0x03]);
    // signature_algorithms
    exts.extend_from_slice(&[0x00, 0x0d, 0x00, 0x06, 0x00, 0x04, 0x04, 0x03, 0x08, 0x04]);

    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]); // legacy TLS 1.2
    body.extend_from_slice(&[0x42; 32]); // random
    body.push(0); // session_id len
    let mut cs = Vec::new();
    if include_grease {
        cs.extend_from_slice(&[0x1a, 0x1a]); // GREASE cipher
    }
    cs.extend_from_slice(&[0x13, 0x01, 0x13, 0x02, 0xc0, 0x2f]);
    body.extend_from_slice(&(cs.len() as u16).to_be_bytes());
    body.extend_from_slice(&cs);
    body.extend_from_slice(&[0x01, 0x00]); // compression: null
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);

    let mut hs = Vec::new();
    hs.push(0x01); // ClientHello
    let hl = body.len();
    hs.push(((hl >> 16) & 0xff) as u8);
    hs.push(((hl >> 8) & 0xff) as u8);
    hs.push((hl & 0xff) as u8);
    hs.extend_from_slice(&body);

    let mut rec = Vec::new();
    rec.extend_from_slice(&[0x16, 0x03, 0x01]);
    rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    rec.extend_from_slice(&hs);
    rec
}

#[test]
fn test_md5_rfc1321_and_tls_ja3_ja4_grease_filtering() {
    assert_eq!(md5_hex(b""), "d41d8cd98f00b204e9800998ecf8427e");
    assert_eq!(md5_hex(b"abc"), "900150983cd24fb0d6963f7d28e17f72");
    assert_eq!(md5_hex(b"message digest"), "f96b697d7cb7938d525a2f31aaf161d0");

    let ch_clean = build_client_hello("app.example.com", "h2", false);
    let ch_grease = build_client_hello("app.example.com", "h2", true);
    let m1 = parse_tls_client_hello(&ch_clean).expect("clean ch");
    let m2 = parse_tls_client_hello(&ch_grease).expect("grease ch");

    assert_eq!(m1.sni, "app.example.com");
    assert_eq!(m1.alpn, vec!["h2"]);
    assert_eq!(m1.tls_version, 0x0304);
    assert!(!m1.is_bare_ip_probe);
    // GREASE MUST be filtered out so JA3/JA4 match identically
    assert_eq!(m1.ja3_hash, m2.ja3_hash);
    assert_eq!(m1.ja4_fingerprint, m2.ja4_fingerprint);
    assert!(m1.ja4_fingerprint.starts_with("t13d0306h2_"));

    let ch_bare = build_client_hello("", "", false);
    let mb = parse_tls_client_hello(&ch_bare).expect("bare ch");
    assert!(mb.is_bare_ip_probe);
    assert!(mb.ja4_fingerprint.starts_with("t13i"));
}

#[test]
fn test_l7_tcp_and_udp_protocol_decoders() {
    // TCP
    assert_eq!(
        inspect_l7_tcp(22, b"SSH-2.0-zgrab2\r\n").unwrap().category,
        "ssh_scanner_banner"
    );
    assert_eq!(
        inspect_l7_tcp(6379, b"SLAVEOF 198.51.100.9 6379\r\n").unwrap().category,
        "redis_exploit_probe"
    );
    assert_eq!(
        inspect_l7_tcp(2375, b"GET /containers/json HTTP/1.1\r\n").unwrap().category,
        "docker_api_probe"
    );
    assert_eq!(
        inspect_l7_tcp(445, b"\x00\x00\x00\x20\xffSMB\x72\x00").unwrap().category,
        "smb_probe"
    );
    assert_eq!(
        inspect_l7_tcp(3389, b"\x03\x00\x00\x13\x0e\xe0\x00\x00\x00\x00\x00Cookie: mstshash=admin")
            .unwrap()
            .category,
        "rdp_probe"
    );
    assert!(inspect_l7_tcp(22, b"SSH-2.0-OpenSSH_9.6p1 Debian\r\n").is_none());

    // UDP
    assert_eq!(
        inspect_l7_udp(123, &[0x17, 0x00, 0x03, 0x2a, 0, 0, 0, 0]).unwrap().category,
        "ntp_monlist_amp"
    );
    assert_eq!(
        inspect_l7_udp(161, b"\x30\x20\x02\x01\x00\x04\x06public\xa0\x10").unwrap().category,
        "snmp_scanner_probe"
    );
    assert_eq!(
        inspect_l7_udp(1900, b"M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\n")
            .unwrap()
            .category,
        "ssdp_amp_probe"
    );
    assert_eq!(
        inspect_l7_udp(11211, b"\x00\x00\x00\x00\x00\x01\x00\x00stats\r\n")
            .unwrap()
            .category,
        "memcached_amp_probe"
    );
    // DNS ANY query for example.com
    let dns_any = [
        0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x07, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 0x03, b'c', b'o', b'm', 0x00,
        0x00, 0xff, 0x00, 0x01,
    ];
    assert_eq!(
        inspect_l7_udp(53, &dns_any).unwrap().category,
        "dns_any_amp_probe"
    );
}

#[test]
fn test_smokescreen_cms_under_attack_and_subnet_agg() {
    let mut cms = CountMinSketch::new();
    let ip_hot = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 5));
    let ip_cold = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 6));
    for _ in 0..500 {
        cms.increment(ip_hot);
    }
    assert!(cms.estimate(ip_hot) >= 500);
    assert!(cms.estimate(ip_cold) < 5);

    let mut sd = SmokescreenDetector::new(50, 4);
    let now = Instant::now();
    for i in 0..60u8 {
        sd.observe_packet(IpAddr::V4(Ipv4Addr::new(198, 51, 100, i)), 80, now);
    }
    assert!(sd.is_under_attack());
    assert!(sd.summary().peak_pps >= 50);

    // /24 auto-aggregation triggers on 4th unique IP
    assert!(sd.record_attacker_for_agg(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 1)), now).is_none());
    assert!(sd.record_attacker_for_agg(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 2)), now).is_none());
    assert!(sd.record_attacker_for_agg(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 3)), now).is_none());
    assert_eq!(
        sd.record_attacker_for_agg(IpAddr::V4(Ipv4Addr::new(203, 0, 113, 4)), now),
        Some("203.0.113.0/24".to_string())
    );

    // End-to-end: L7 exploit during flood gets tagged [SMOKESCREEN_SUSPECT]
    let eng = Engine::new(EngineOptions::default());
    let sigdb = SignatureDbHandle::new(CompiledSignatureDb::compile(
        &builtin_signatures(),
        StackProfile::Generic,
    ));
    let mut det = PacketDetector::with_smokescreen(20, 0);
    for i in 0..25u8 {
        let mut frame = vec![0u8; 54];
        frame[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
        frame[14] = 0x45;
        frame[23] = 6;
        frame[26..30].copy_from_slice(&[198, 51, 100, 1 + i]);
        frame[30..34].copy_from_slice(&[192, 0, 2, 10]);
        frame[46] = 0x50;
        frame[47] = 0x02; // SYN
        if let Some(p) = parse_packet(&frame) {
            det.inspect(&p, &eng, &sigdb, now);
        }
    }
    assert!(det.is_under_attack());
    let exploit_payload = b"SLAVEOF 198.51.100.9 6379\r\n";
    let mut ef = vec![0u8; 54 + exploit_payload.len()];
    ef[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
    ef[14] = 0x45;
    ef[16..18].copy_from_slice(&((40 + exploit_payload.len()) as u16).to_be_bytes());
    ef[23] = 6;
    ef[26..30].copy_from_slice(&[198, 51, 100, 250]);
    ef[30..34].copy_from_slice(&[192, 0, 2, 10]);
    ef[34..36].copy_from_slice(&44444u16.to_be_bytes());
    ef[36..38].copy_from_slice(&6379u16.to_be_bytes());
    ef[46] = 0x50;
    ef[47] = TCP_PSH | TCP_ACK;
    ef[54..].copy_from_slice(exploit_payload);
    let ep = parse_packet(&ef).unwrap();
    let ev = det.inspect(&ep, &eng, &sigdb, now).expect("redis exploit");
    assert_eq!(ev.category, "redis_exploit_probe");
    assert!(ev.details.contains("SMOKESCREEN_SUSPECT"));
    det.record_wave_event(true);
    let fs = det.flood_summary();
    assert!(fs.peak_at.is_some());
    assert_eq!(fs.smokescreen_events, 1);
    assert_eq!(fs.wave_bans, 1);
    assert!(!fs.top_ports.is_empty());
    assert!(!fs.top_proto_ports.is_empty());
    assert!(!fs.top_sources.is_empty());

    // Below-threshold normal traffic must still update and retain peak_pps across windows
    let mut sd_calm = SmokescreenDetector::new(1000, 0);
    let t0 = Instant::now();
    for i in 0..12u8 {
        sd_calm.observe_packet(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10 + i)), 443, t0);
    }
    let t1 = t0 + std::time::Duration::from_secs(2);
    sd_calm.observe_packet(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 443, t1);
    assert!(!sd_calm.is_under_attack());
    assert_eq!(sd_calm.summary().peak_pps, 12);
    let t2 = t1 + std::time::Duration::from_secs(2);
    sd_calm.observe_packet(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2)), 443, t2);
    assert_eq!(sd_calm.summary().peak_pps, 12);
}

#[test]
fn test_netflow_v5_v9_and_ipfix_parsers() {
    let mut parser = NetFlowParser::new();
    let exp = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 254));

    // NetFlow v5: 24B header + 1x 48B record
    let mut v5 = vec![0u8; 72];
    v5[0..2].copy_from_slice(&5u16.to_be_bytes());
    v5[2..4].copy_from_slice(&1u16.to_be_bytes());
    v5[24..28].copy_from_slice(&[198, 51, 100, 7]); // src
    v5[28..32].copy_from_slice(&[192, 0, 2, 10]); // dst
    v5[40..44].copy_from_slice(&42u32.to_be_bytes()); // packets
    v5[44..48].copy_from_slice(&8400u32.to_be_bytes()); // bytes
    v5[56..58].copy_from_slice(&50000u16.to_be_bytes()); // sport
    v5[58..60].copy_from_slice(&443u16.to_be_bytes()); // dport
    v5[61] = 0x02; // SYN
    v5[62] = 6; // TCP
    v5[64..66].copy_from_slice(&64512u16.to_be_bytes()); // src_as
    let (ver, recs) = parser.parse_packet(exp, &v5);
    assert_eq!(ver, 5);
    assert_eq!(recs.len(), 1);
    assert_eq!(recs[0].src_ip, IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7)));
    assert_eq!(recs[0].dst_port, 443);
    assert_eq!(recs[0].packets, 42);
    assert_eq!(recs[0].src_as, 64512);

    // IPFIX (v10) Template + Data with enterprise src_country IE
    let mut tpl_body = Vec::new();
    tpl_body.extend_from_slice(&256u16.to_be_bytes()); // tpl_id
    tpl_body.extend_from_slice(&5u16.to_be_bytes()); // 5 fields
    // IE 8: sourceIPv4Address (4B)
    tpl_body.extend_from_slice(&8u16.to_be_bytes());
    tpl_body.extend_from_slice(&4u16.to_be_bytes());
    // IE 11: destinationTransportPort (2B)
    tpl_body.extend_from_slice(&11u16.to_be_bytes());
    tpl_body.extend_from_slice(&2u16.to_be_bytes());
    // IE 4: protocolIdentifier (1B)
    tpl_body.extend_from_slice(&4u16.to_be_bytes());
    tpl_body.extend_from_slice(&1u16.to_be_bytes());
    // IE 2: packetDeltaCount (4B)
    tpl_body.extend_from_slice(&2u16.to_be_bytes());
    tpl_body.extend_from_slice(&4u16.to_be_bytes());
    // Enterprise IE 0x8001 (2B country code, PEN 49999)
    tpl_body.extend_from_slice(&0x8001u16.to_be_bytes());
    tpl_body.extend_from_slice(&2u16.to_be_bytes());
    tpl_body.extend_from_slice(&49999u32.to_be_bytes());

    let mut data_body = Vec::new();
    data_body.extend_from_slice(&[203, 0, 113, 55]);
    data_body.extend_from_slice(&22u16.to_be_bytes());
    data_body.push(6);
    data_body.extend_from_slice(&10u32.to_be_bytes());
    data_body.extend_from_slice(b"DE");

    let total = 16 + (4 + tpl_body.len()) + (4 + data_body.len());
    let mut ipfix = Vec::with_capacity(total);
    ipfix.extend_from_slice(&10u16.to_be_bytes());
    ipfix.extend_from_slice(&(total as u16).to_be_bytes());
    ipfix.extend_from_slice(&0u32.to_be_bytes());
    ipfix.extend_from_slice(&1u32.to_be_bytes());
    ipfix.extend_from_slice(&7u32.to_be_bytes()); // domain_id
    ipfix.extend_from_slice(&2u16.to_be_bytes()); // template set
    ipfix.extend_from_slice(&((4 + tpl_body.len()) as u16).to_be_bytes());
    ipfix.extend_from_slice(&tpl_body);
    ipfix.extend_from_slice(&256u16.to_be_bytes()); // data set
    ipfix.extend_from_slice(&((4 + data_body.len()) as u16).to_be_bytes());
    ipfix.extend_from_slice(&data_body);

    let (ver, recs) = parser.parse_packet(exp, &ipfix);
    assert_eq!(ver, 10);
    assert_eq!(recs.len(), 1);
    assert_eq!(recs[0].src_country, "DE");
    assert_eq!(recs[0].dst_port, 22);
    assert_eq!(recs[0].packets, 10);
}

#[test]
fn test_zero_panic_fuzz_100k_packets() {
    let mut rng = rand::rngs::StdRng::seed_from_u64(0x0004_cafe);
    let mut nf = NetFlowParser::new();
    let exp = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1));
    let mut buf = [0u8; 256];
    for _ in 0..100_000 {
        let len = (rng.next_u32() as usize) % buf.len();
        rng.fill_bytes(&mut buf[..len]);
        let s = &buf[..len];
        let _ = parse_packet(s);
        let _ = parse_tls_client_hello(s);
        let _ = inspect_l7_tcp(6379, s);
        let _ = inspect_l7_udp(53, s);
        let _ = nf.parse_packet(exp, s);
    }
}

#[tokio::test]
async fn test_netflow_collector_decoys_and_sensor_status_api() {
    assert_eq!(parse_port_list("23, 2375,6379,invalid,0,23"), vec![23, 2375, 6379]);

    let eng = Engine::new(EngineOptions::default());
    let nf = start_netflow_collector("127.0.0.1:0", Arc::clone(&eng), None)
        .await
        .expect("start netflow");
    let dh = start_decoy_listeners("127.0.0.1", &[0], &[0], Arc::clone(&eng)).await;
    assert_eq!(dh.stats().tcp_ports.len(), 1);
    assert_eq!(dh.stats().udp_ports.len(), 1);
    nf.shutdown();
    dh.shutdown();

    let store = Arc::new(StateStore::open("").expect("store"));
    let (app, _st) = build_router(ServerOptions {
        engine: eng,
        store,
        admin_token: "adm-tok".into(),
        telegram_bot_token: String::new(),
        telegram_chat_id: String::new(),
        telegram_api_base: String::new(),
        http_addr: "127.0.0.1:777".into(),
        udp_addr: String::new(),
        firewall_enabled: false,
        mode: RunMode::Standalone,
        agent_token: String::new(),
        data_dir: std::path::PathBuf::new(),
        feeds_dir: std::path::PathBuf::new(),
        bundle_sign_key: String::new(),
        bundle_pubkey: String::new(),
        canary_agents: Vec::new(),
    });

    let resp = app
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/api/v1/sensor/status")
                .header("Authorization", "Bearer adm-tok")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    let v: Value = serde_json::from_slice(&body).unwrap();
    assert!(v.get("netflow").is_some());
    assert!(v.get("decoys").is_some());
}
