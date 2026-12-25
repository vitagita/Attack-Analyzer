//! Pure-Rust zero-panic TLS ClientHello parser with SNI, ALPN, JA3 (MD5), and JA4 (SHA-256)
//! fingerprinting. Zero external crates beyond `ring` (already in Cargo.toml).

use ring::digest::{digest, SHA256};
use serde::Serialize;

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct TlsClientHelloMeta {
    pub tls_version: u16,
    pub sni: String,
    pub alpn: Vec<String>,
    pub ja3_string: String,
    pub ja3_hash: String,
    pub ja4_fingerprint: String,
    pub is_bare_ip_probe: bool,
}

#[inline]
fn is_grease(v: u16) -> bool {
    (v & 0x0f0f) == 0x0a0a && (v >> 8) == (v & 0x00ff)
}

#[inline]
fn read_u16(buf: &[u8], off: &mut usize) -> Option<u16> {
    if *off + 2 > buf.len() {
        return None;
    }
    let v = u16::from_be_bytes([buf[*off], buf[*off + 1]]);
    *off += 2;
    Some(v)
}

/// Parses a raw TCP payload as a TLS Handshake `ClientHello` record.
/// Returns `None` on non-TLS data or any truncated/malformed input (strictly zero-panic).
pub fn parse_tls_client_hello(payload: &[u8]) -> Option<TlsClientHelloMeta> {
    // TLS record header: type(1)=0x16, legacy_ver(2)=0x03xx, length(2)
    if payload.len() < 47 || payload[0] != 0x16 || payload[1] != 0x03 {
        return None;
    }
    let rec_len = u16::from_be_bytes([payload[3], payload[4]]) as usize;
    let rec_end = (5 + rec_len).min(payload.len());
    let hs = &payload[5..rec_end];
    if hs.len() < 38 || hs[0] != 0x01 {
        return None;
    }
    let hs_len = ((hs[1] as usize) << 16) | ((hs[2] as usize) << 8) | (hs[3] as usize);
    let hs_end = (4 + hs_len).min(hs.len());
    let body = &hs[4..hs_end];

    let mut off = 0usize;
    let legacy_ver = read_u16(body, &mut off)?;
    // Skip 32-byte client random
    if off + 32 > body.len() {
        return None;
    }
    off += 32;

    // Session ID
    if off >= body.len() {
        return None;
    }
    let sid_len = body[off] as usize;
    off += 1;
    if off + sid_len > body.len() {
        return None;
    }
    off += sid_len;

    // Cipher suites
    let cs_len = read_u16(body, &mut off)? as usize;
    if off + cs_len > body.len() || cs_len % 2 != 0 {
        return None;
    }
    let cs_end = off + cs_len;
    let mut ciphers: Vec<u16> = Vec::with_capacity(cs_len / 2);
    while off < cs_end {
        let c = read_u16(body, &mut off)?;
        if !is_grease(c) {
            ciphers.push(c);
        }
    }

    // Compression methods
    if off >= body.len() {
        return None;
    }
    let comp_len = body[off] as usize;
    off += 1;
    if off + comp_len > body.len() {
        return None;
    }
    off += comp_len;

    // Extensions (optional)
    let mut exts: Vec<u16> = Vec::new();
    let mut ec_groups: Vec<u16> = Vec::new();
    let mut ec_points: Vec<u8> = Vec::new();
    let mut sig_algs: Vec<u16> = Vec::new();
    let mut sni = String::new();
    let mut alpn: Vec<String> = Vec::new();
    let mut supported_tls_ver: Option<u16> = None;

    if off + 2 <= body.len() {
        let ext_total = read_u16(body, &mut off)? as usize;
        let ext_end = (off + ext_total).min(body.len());
        while off + 4 <= ext_end {
            let ext_type = read_u16(body, &mut off)?;
            let ext_len = read_u16(body, &mut off)? as usize;
            if off + ext_len > ext_end {
                break;
            }
            let edata = &body[off..off + ext_len];
            off += ext_len;

            if !is_grease(ext_type) {
                exts.push(ext_type);
            }

            match ext_type {
                // server_name (SNI)
                0x0000 => {
                    let mut eo = 0usize;
                    if let Some(list_len) = read_u16(edata, &mut eo) {
                        let lend = (eo + list_len as usize).min(edata.len());
                        if eo + 3 <= lend && edata[eo] == 0x00 {
                            eo += 1;
                            if let Some(nlen) = read_u16(edata, &mut eo) {
                                let nend = (eo + nlen as usize).min(lend);
                                if let Ok(host) = std::str::from_utf8(&edata[eo..nend]) {
                                    sni = host.chars().take(128).collect();
                                }
                            }
                        }
                    }
                }
                // supported_groups (elliptic curves)
                0x000a => {
                    let mut eo = 0usize;
                    if let Some(list_len) = read_u16(edata, &mut eo) {
                        let lend = (eo + list_len as usize).min(edata.len());
                        while eo + 2 <= lend {
                            if let Some(g) = read_u16(edata, &mut eo) {
                                if !is_grease(g) {
                                    ec_groups.push(g);
                                }
                            }
                        }
                    }
                }
                // ec_point_formats
                0x000b => {
                    if !edata.is_empty() {
                        let plen = (edata[0] as usize).min(edata.len() - 1);
                        ec_points.extend_from_slice(&edata[1..1 + plen]);
                    }
                }
                // signature_algorithms
                0x000d => {
                    let mut eo = 0usize;
                    if let Some(list_len) = read_u16(edata, &mut eo) {
                        let lend = (eo + list_len as usize).min(edata.len());
                        while eo + 2 <= lend {
                            if let Some(sa) = read_u16(edata, &mut eo) {
                                sig_algs.push(sa);
                            }
                        }
                    }
                }
                // ALPN
                0x0010 => {
                    let mut eo = 0usize;
                    if let Some(list_len) = read_u16(edata, &mut eo) {
                        let lend = (eo + list_len as usize).min(edata.len());
                        while eo < lend && alpn.len() < 8 {
                            let pl = edata[eo] as usize;
                            eo += 1;
                            if eo + pl > lend {
                                break;
                            }
                            if let Ok(p) = std::str::from_utf8(&edata[eo..eo + pl]) {
                                alpn.push(p.to_string());
                            }
                            eo += pl;
                        }
                    }
                }
                // supported_versions (TLS 1.3 negotiation)
                0x002b => {
                    if !edata.is_empty() {
                        let vlen = (edata[0] as usize).min(edata.len() - 1);
                        let mut eo = 1usize;
                        let vend = 1 + vlen;
                        while eo + 2 <= vend {
                            if let Some(v) = read_u16(edata, &mut eo) {
                                if !is_grease(v) && supported_tls_ver.map(|cur| v > cur).unwrap_or(true) {
                                    supported_tls_ver = Some(v);
                                }
                            }
                        }
                    }
                }
                _ => {}
            }
        }
    }

    let join_u16 = |items: &[u16]| -> String {
        items
            .iter()
            .map(|v| v.to_string())
            .collect::<Vec<_>>()
            .join("-")
    };
    let join_u8 = |items: &[u8]| -> String {
        items
            .iter()
            .map(|v| v.to_string())
            .collect::<Vec<_>>()
            .join("-")
    };

    let ja3_string = format!(
        "{legacy_ver},{},{},{},{}",
        join_u16(&ciphers),
        join_u16(&exts),
        join_u16(&ec_groups),
        join_u8(&ec_points)
    );
    let ja3_hash = md5_hex(ja3_string.as_bytes());

    // JA4 fingerprint: t<ver><d|i><cc><ec><alpn>_<sha256_ciphers_12>_<sha256_exts_12>
    let eff_ver = supported_tls_ver.unwrap_or(legacy_ver);
    let ver_str = match eff_ver {
        0x0304 => "13",
        0x0303 => "12",
        0x0302 => "11",
        0x0301 => "10",
        _ => "00",
    };
    let is_bare_ip_probe = sni.is_empty() || sni.parse::<std::net::IpAddr>().is_ok();
    let sni_char = if is_bare_ip_probe { 'i' } else { 'd' };
    let cc = ciphers.len().min(99);
    let ec = exts.len().min(99);
    let alpn_code = match alpn.first().map(|s| s.as_bytes()) {
        Some(b) if b.len() >= 2 => format!("{}{}", b[0] as char, b[b.len() - 1] as char),
        Some(b) if b.len() == 1 => format!("{}0", b[0] as char),
        _ => "00".to_string(),
    };
    let mut sorted_ciphers = ciphers.clone();
    sorted_ciphers.sort_unstable();
    let c_hex = sorted_ciphers
        .iter()
        .map(|c| format!("{c:04x}"))
        .collect::<Vec<_>>()
        .join(",");
    let c_hash = hex::encode(digest(&SHA256, c_hex.as_bytes()).as_ref());

    let mut sorted_exts: Vec<u16> = exts
        .iter()
        .copied()
        .filter(|e| *e != 0x0000 && *e != 0x0010)
        .collect();
    sorted_exts.sort_unstable();
    let mut e_str = sorted_exts
        .iter()
        .map(|e| format!("{e:04x}"))
        .collect::<Vec<_>>()
        .join(",");
    if !sig_algs.is_empty() {
        e_str.push('_');
        e_str.push_str(
            &sig_algs
                .iter()
                .map(|s| format!("{s:04x}"))
                .collect::<Vec<_>>()
                .join(","),
        );
    }
    let e_hash = hex::encode(digest(&SHA256, e_str.as_bytes()).as_ref());

    let ja4_fingerprint = format!(
        "t{ver_str}{sni_char}{cc:02}{ec:02}{alpn_code}_{}_{}",
        &c_hash[..12],
        &e_hash[..12]
    );

    Some(TlsClientHelloMeta {
        tls_version: eff_ver,
        sni,
        alpn,
        ja3_string,
        ja3_hash,
        ja4_fingerprint,
        is_bare_ip_probe,
    })
}

/// Curated known malicious/scanner JA3 MD5 fingerprints (safe high-confidence audit/alert lookup).
pub fn lookup_known_scanner_ja3(ja3_hash: &str) -> Option<&'static str> {
    match ja3_hash {
        "e7d705a3286e19ea42f587b344ee6865" => Some("Tor / automated scanner"),
        "6734f37431670b3ab4292b8f60f29984" => Some("Trickbot / Go scanner"),
        "a0e9f5d64349fb13191bc781f81f42e1" => Some("Metasploit / Cobalt Strike"),
        "72a589da586844d7f0818ce684948eea" => Some("Cobalt Strike Beacon"),
        "51c64c77e60f3980eea90869b68c58a8" => Some("Metasploit Meterpreter"),
        "b386946a5a44d1ddcc843bc75336dfce" => Some("zgrab / Go TLS scanner"),
        _ => None,
    }
}

/// Pure-Rust RFC 1321 MD5 (used solely for standard JA3 fingerprint interoperability).
pub fn md5_hex(input: &[u8]) -> String {
    const S: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
        5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20,
        4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
        6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];
    const K: [u32; 64] = [
        0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee, 0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501,
        0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be, 0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821,
        0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa, 0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8,
        0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed, 0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a,
        0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c, 0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70,
        0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05, 0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665,
        0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039, 0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
        0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1, 0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391,
    ];

    let mut msg = input.to_vec();
    let bit_len = (input.len() as u64).wrapping_mul(8);
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_le_bytes());

    let mut a0: u32 = 0x67452301;
    let mut b0: u32 = 0xefcdab89;
    let mut c0: u32 = 0x98badcfe;
    let mut d0: u32 = 0x10325476;

    for chunk in msg.chunks_exact(64) {
        let mut m = [0u32; 16];
        for (i, w) in m.iter_mut().enumerate() {
            *w = u32::from_le_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        let (mut a, mut b, mut c, mut d) = (a0, b0, c0, d0);
        for i in 0..64 {
            let (f, g) = match i {
                0..=15 => ((b & c) | ((!b) & d), i),
                16..=31 => ((d & b) | ((!d) & c), (5 * i + 1) % 16),
                32..=47 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | (!d)), (7 * i) % 16),
            };
            let temp = d;
            d = c;
            c = b;
            let sum = a.wrapping_add(f).wrapping_add(K[i]).wrapping_add(m[g]);
            b = b.wrapping_add(sum.rotate_left(S[i]));
            a = temp;
        }
        a0 = a0.wrapping_add(a);
        b0 = b0.wrapping_add(b);
        c0 = c0.wrapping_add(c);
        d0 = d0.wrapping_add(d);
    }

    let mut out = [0u8; 16];
    out[0..4].copy_from_slice(&a0.to_le_bytes());
    out[4..8].copy_from_slice(&b0.to_le_bytes());
    out[8..12].copy_from_slice(&c0.to_le_bytes());
    out[12..16].copy_from_slice(&d0.to_le_bytes());
    hex::encode(out)
}
