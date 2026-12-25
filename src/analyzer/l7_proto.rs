//! Zero-panic L7 infrastructure protocol decoders for TCP & UDP payloads.
//! Detects high-signal abuse/exploit probes over SSH, Redis, Docker API, SMB, RDP,
//! DNS amplification, SNMP, NTP monlist, SSDP, and Memcached.

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct L7Finding {
    pub category: &'static str,
    pub severity: &'static str,
    pub details: String,
    pub high_confidence: bool,
}

fn contains_ci(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || needle.len() > haystack.len() {
        return false;
    }
    haystack
        .windows(needle.len())
        .any(|w| w.eq_ignore_ascii_case(needle))
}

/// Inspects a plaintext TCP application payload (SSH, Redis, Docker API, SMB, RDP).
pub fn inspect_l7_tcp(dst_port: u16, payload: &[u8]) -> Option<L7Finding> {
    if payload.is_empty() {
        return None;
    }

    // SSH scanner banners (Masscan, ZGrab, Nmap, LibSSH CVE-2018-10933, etc.)
    if payload.starts_with(b"SSH-") {
        let end = memchr::memchr(b'\n', payload).unwrap_or(payload.len().min(120));
        let banner = String::from_utf8_lossy(&payload[..end]).trim().to_string();
        let low = banner.to_ascii_lowercase();
        for bad in [
            "zgrab",
            "masscan",
            "nmap",
            "shodan",
            "censys",
            "go-ssh",
            "paramiko",
            "libssh-0.6",
            "libssh-0.7",
            "libssh_0.8.1",
            "ssh-scanner",
        ] {
            if low.contains(bad) {
                return Some(L7Finding {
                    category: "ssh_scanner_banner",
                    severity: "high",
                    details: format!("SSH scanner banner ({bad}): {banner}"),
                    high_confidence: true,
                });
            }
        }
    }

    // Redis unauthenticated RCE / replication hijack commands (port 6379 or RESP/inline commands)
    if dst_port == 6379
        || contains_ci(payload, b"SLAVEOF ")
        || contains_ci(payload, b"REPLICAOF ")
        || contains_ci(payload, b"MODULE LOAD")
    {
        for (needle, desc) in [
            (&b"SLAVEOF"[..], "Redis SLAVEOF replication hijack"),
            (&b"REPLICAOF"[..], "Redis REPLICAOF replication hijack"),
            (&b"CONFIG SET dir"[..], "Redis CONFIG SET dir RCE attempt"),
            (&b"CONFIG SET dbfilename"[..], "Redis CONFIG SET dbfilename RCE attempt"),
            (&b"MODULE LOAD"[..], "Redis MODULE LOAD RCE attempt"),
            (&b"FLUSHALL"[..], "Redis FLUSHALL destructive command"),
            (&b"EVAL "[..], "Redis Lua EVAL command"),
        ] {
            if contains_ci(payload, needle) {
                return Some(L7Finding {
                    category: "redis_exploit_probe",
                    severity: "critical",
                    details: desc.to_string(),
                    high_confidence: true,
                });
            }
        }
    }

    // Docker Remote API exposure/exploit probe (port 2375/2376)
    if matches!(dst_port, 2375 | 2376)
        && (contains_ci(payload, b"/containers/json")
            || contains_ci(payload, b"/containers/create")
            || contains_ci(payload, b"/images/create"))
    {
        return Some(L7Finding {
            category: "docker_api_probe",
            severity: "critical",
            details: "Exposed Docker Remote API exploit/enumeration probe".into(),
            high_confidence: true,
        });
    }

    // SMBv1 Negotiate / EternalBlue probe on port 445
    if dst_port == 445 && payload.len() >= 8 && &payload[4..8] == b"\xffSMB" {
        return Some(L7Finding {
            category: "smb_probe",
            severity: "high",
            details: "SMBv1 Negotiate probe (EternalBlue / legacy SMB scan)".into(),
            high_confidence: false,
        });
    }

    // RDP X.224 Connection Request with BlueKeep / scanner cookie
    if dst_port == 3389
        && payload.len() >= 11
        && payload[0] == 0x03
        && payload[1] == 0x00
        && payload[5] == 0xe0
        && contains_ci(payload, b"mstshash=")
    {
        return Some(L7Finding {
            category: "rdp_probe",
            severity: "medium",
            details: "RDP X.224 connection probe".into(),
            high_confidence: false,
        });
    }

    None
}

/// Inspects a UDP payload for high-signal amplification / infrastructure scanner probes.
pub fn inspect_l7_udp(dst_port: u16, payload: &[u8]) -> Option<L7Finding> {
    if payload.is_empty() {
        return None;
    }

    // NTP mode 7 monlist amplification (REQ_MON_GETLIST_1 = 42 / 0x2a)
    if dst_port == 123 && payload.len() >= 4 && (payload[0] & 0x07) == 7 && payload[3] == 0x2a {
        return Some(L7Finding {
            category: "ntp_monlist_amp",
            severity: "high",
            details: "NTP monlist amplification probe (CVE-2013-5211)".into(),
            high_confidence: true,
        });
    }

    // SNMP v1/v2c GetRequest/GetBulk with default community strings "public" or "private"
    if dst_port == 161
        && payload.len() >= 12
        && payload[0] == 0x30
        && (contains_ci(payload, b"public") || contains_ci(payload, b"private"))
    {
        return Some(L7Finding {
            category: "snmp_scanner_probe",
            severity: "medium",
            details: "SNMP default community scanner/amplification probe".into(),
            high_confidence: false,
        });
    }

    // SSDP M-SEARCH amplification probe (port 1900)
    if dst_port == 1900 && contains_ci(payload, b"M-SEARCH * HTTP/1.1") {
        return Some(L7Finding {
            category: "ssdp_amp_probe",
            severity: "medium",
            details: "SSDP M-SEARCH reflection/amplification probe".into(),
            high_confidence: false,
        });
    }

    // Memcached UDP amplification (port 11211)
    if dst_port == 11211
        && payload.len() >= 8
        && (contains_ci(&payload[8..], b"stats") || contains_ci(&payload[8..], b"get "))
    {
        return Some(L7Finding {
            category: "memcached_amp_probe",
            severity: "high",
            details: "Memcached UDP amplification probe (port 11211)".into(),
            high_confidence: true,
        });
    }

    // DNS ANY amplification query (QTYPE = 255 / 0x00ff)
    if dst_port == 53 && payload.len() >= 17 && (payload[2] & 0x80) == 0 {
        let qdcount = u16::from_be_bytes([payload[4], payload[5]]);
        if qdcount >= 1 {
            // Walk single QNAME safely
            let mut off = 12usize;
            while off < payload.len() {
                let l = payload[off] as usize;
                off += 1;
                if l == 0 {
                    break;
                }
                if (l & 0xc0) == 0xc0 {
                    off += 1;
                    break;
                }
                off = off.saturating_add(l);
            }
            if off + 4 <= payload.len() {
                let qtype = u16::from_be_bytes([payload[off], payload[off + 1]]);
                if qtype == 255 {
                    return Some(L7Finding {
                        category: "dns_any_amp_probe",
                        severity: "medium",
                        details: "DNS ANY query amplification probe".into(),
                        high_confidence: false,
                    });
                }
            }
        }
    }

    None
}
