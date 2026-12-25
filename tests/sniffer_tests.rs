use obwg_attack_analyzer::analyzer::sniffer::{
    parse_packet, PacketDetector, TCP_FIN, TCP_PSH, TCP_SYN, TCP_URG,
};
use obwg_attack_analyzer::analyzer::{Engine, EngineOptions};
use obwg_attack_analyzer::sigdb::{builtin::builtin_signatures, CompiledSignatureDb, SignatureDbHandle, StackProfile};
use std::time::Instant;

fn make_eth_ipv4_tcp(src: [u8; 4], dst: [u8; 4], sport: u16, dport: u16, flags: u8, payload: &[u8]) -> Vec<u8> {
    let mut f = Vec::with_capacity(14 + 20 + 20 + payload.len());
    // Ethernet header
    f.extend_from_slice(&[0u8; 12]);
    f.extend_from_slice(&0x0800u16.to_be_bytes());
    // IPv4 header
    let total = (40 + payload.len()) as u16;
    f.push(0x45);
    f.push(0);
    f.extend_from_slice(&total.to_be_bytes());
    f.extend_from_slice(&[0, 0, 0, 0, 64, 6, 0, 0]);
    f.extend_from_slice(&src);
    f.extend_from_slice(&dst);
    // TCP header (20 bytes)
    f.extend_from_slice(&sport.to_be_bytes());
    f.extend_from_slice(&dport.to_be_bytes());
    f.extend_from_slice(&[0; 8]);
    f.push(0x50); // data offset = 5 (20 bytes)
    f.push(flags);
    f.extend_from_slice(&[0; 6]);
    f.extend_from_slice(payload);
    f
}

fn make_eth_ipv4_udp(src: [u8; 4], dst: [u8; 4], sport: u16, dport: u16, payload: &[u8]) -> Vec<u8> {
    let mut f = Vec::with_capacity(14 + 20 + 8 + payload.len());
    f.extend_from_slice(&[0u8; 12]);
    f.extend_from_slice(&0x0800u16.to_be_bytes());
    let udp_len = (8 + payload.len()) as u16;
    let total = 20 + udp_len;
    f.push(0x45);
    f.push(0);
    f.extend_from_slice(&total.to_be_bytes());
    f.extend_from_slice(&[0, 0, 0, 0, 64, 17, 0, 0]);
    f.extend_from_slice(&src);
    f.extend_from_slice(&dst);
    f.extend_from_slice(&sport.to_be_bytes());
    f.extend_from_slice(&dport.to_be_bytes());
    f.extend_from_slice(&udp_len.to_be_bytes());
    f.extend_from_slice(&[0, 0]);
    f.extend_from_slice(payload);
    f
}

#[test]
fn test_passive_sniffer_scans_dpi_http_and_whitelist() {
    let eng = Engine::new(EngineOptions {
        whitelist_cidrs: vec!["203.0.113.0/24".into()],
        ..Default::default()
    });
    let sigdb = SignatureDbHandle::new(CompiledSignatureDb::compile(
        &builtin_signatures(),
        StackProfile::Generic,
    ));
    let mut det = PacketDetector::new();
    let now = Instant::now();

    // 1. Whitelisted IP (203.0.113.40) XMAS scan MUST be ignored
    let wl_xmas = make_eth_ipv4_tcp(
        [203, 0, 113, 40],
        [192, 0, 2, 10],
        40000,
        22,
        TCP_FIN | TCP_PSH | TCP_URG,
        b"",
    );
    let pkt = parse_packet(&wl_xmas).expect("parse wl xmas");
    assert!(det.inspect(&pkt, &eng, &sigdb, now).is_none());

    // 2. External XMAS scan detected
    let xmas = make_eth_ipv4_tcp(
        [198, 51, 100, 10],
        [192, 0, 2, 10],
        40000,
        22,
        TCP_FIN | TCP_PSH | TCP_URG,
        b"",
    );
    let pkt = parse_packet(&xmas).expect("parse xmas");
    let ev = det.inspect(&pkt, &eng, &sigdb, now).expect("xmas alert");
    assert_eq!(ev.category, "tcp_xmas_scan");

    // 3. SYN port scan across 12 distinct ports
    let mut scan_ev = None;
    for port in 1000..1015 {
        let f = make_eth_ipv4_tcp([198, 51, 100, 20], [192, 0, 2, 10], 50000, port, TCP_SYN, b"");
        let p = parse_packet(&f).unwrap();
        if let Some(e) = det.inspect(&p, &eng, &sigdb, now) {
            scan_ev = Some(e);
        }
    }
    assert_eq!(scan_ev.unwrap().category, "tcp_port_scan");

    // 4. UDP 148B DPI probe on non-51821 port (e.g. 4430)
    let mut dpi = vec![0u8; 148];
    dpi[0..4].copy_from_slice(&1u32.to_le_bytes());
    let uf = make_eth_ipv4_udp([198, 51, 100, 30], [192, 0, 2, 10], 55555, 4430, &dpi);
    let up = parse_packet(&uf).unwrap();
    let uev = det.inspect(&up, &eng, &sigdb, now).expect("dpi alert");
    assert_eq!(uev.category, "dpi_active_probe");

    // 5. Plaintext HTTP exploit detected passively via sigdb
    let hf = make_eth_ipv4_tcp(
        [198, 51, 100, 40],
        [192, 0, 2, 10],
        55556,
        80,
        0x18,
        b"POST /graph/%2e%2e/v1/management/Actions/Get HTTP/1.1\r\nHost: x\r\n\r\n",
    );
    let hp = parse_packet(&hf).unwrap();
    let hev = det.inspect(&hp, &eng, &sigdb, now).expect("http sniff alert");
    assert_eq!(hev.category, "cve_percona_pmm_traversal");

    // 6. Clean GET / with Accept: application/xml MUST NOT trigger body_mpm false positive
    let clean_get = make_eth_ipv4_tcp(
        [198, 51, 100, 41],
        [192, 0, 2, 10],
        55557,
        80,
        0x18,
        b"GET / HTTP/1.1\r\nHost: example.com\r\nAccept: text/html,application/xml\r\n\r\n",
    );
    let cp = parse_packet(&clean_get).unwrap();
    assert!(det.inspect(&cp, &eng, &sigdb, now).is_none());

    // 7. QUIC scanner heuristic targeting port 443 MUST be skipped to protect OBWG traffic
    let mut quic_443 = vec![0u8; 64];
    quic_443[0] = 0xc3;
    quic_443[1..5].copy_from_slice(&0x2d5c_5201u32.to_be_bytes());
    quic_443[5] = 8;
    quic_443[14] = 8;
    let qf = make_eth_ipv4_udp([198, 51, 100, 42], [192, 0, 2, 40], 49280, 443, &quic_443);
    let qp = parse_packet(&qf).unwrap();
    assert!(det.inspect(&qp, &eng, &sigdb, now).is_none());

    // 8. Known scanner-only bogus QUIC version (0x0004fa00) on port 443 MUST be caught!
    let mut quic_bad = vec![0u8; 64];
    quic_bad[0] = 0xc3;
    quic_bad[1..5].copy_from_slice(&0x0004_fa00u32.to_be_bytes());
    quic_bad[5] = 8;
    quic_bad[14] = 8;
    let qbf = make_eth_ipv4_udp([198, 51, 100, 43], [192, 0, 2, 40], 54894, 443, &quic_bad);
    let qbp = parse_packet(&qbf).unwrap();
    assert_eq!(
        det.inspect(&qbp, &eng, &sigdb, now).unwrap().category,
        "quic_scanner_probe"
    );

    // 9. Random encrypted UDP starting with 0xC0..0xFF on ephemeral port MUST NOT trigger QUIC FP!
    let mut rand_udp = vec![0u8; 64];
    rand_udp[0] = 0xd2;
    rand_udp[1..5].copy_from_slice(&0x8e85_8000u32.to_be_bytes());
    let ruf = make_eth_ipv4_udp([198, 51, 100, 44], [192, 0, 2, 40], 49280, 35585, &rand_udp);
    let rup = parse_packet(&ruf).unwrap();
    assert!(det.inspect(&rup, &eng, &sigdb, now).is_none());
}
