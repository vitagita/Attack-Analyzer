//! Pure Rust parsers for additional perimeter threat intelligence feeds:
//! - Abuse.ch Feodo Tracker (`ipblocklist_recommended.txt`) -> fresh botnet C2 IPv4s
//! - Spamhaus DROP (`drop.txt`) -> hijacked/botnet CIDR blocks
//! - OWASP Core Rule Set (913–944 `.data` lists) -> generic scanners / LFI / Java / RCE (audit mode)
//! - Neo23x0/signature-base (DRL 1.1, attribution preserved):
//!   - `iocs/c2-iocs.txt` -> C2 domains (audit mode) + historical C2 IPs (reference/audit only)
//!   - `yara/gen_webshells.yar` -> high-uniqueness webshell body anchors (audit mode)

use rustc_hash::FxHashSet;
use serde::{Deserialize, Serialize};
use std::fs;
use std::net::IpAddr;
use std::path::Path;

use crate::analyzer::parse_target;
use super::{Confidence, Severity, SigMode, SignatureDef};

#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct ThreatIntelSummary {
    pub feodo_ips: Vec<String>,
    pub spamhaus_cidrs: Vec<String>,
    pub neo23x0_c2_audit_ips: Vec<String>,
}

/// Parses Abuse.ch Feodo Tracker plain-text IP blocklist (one IPv4 per line, `#` comments).
pub fn parse_feodo_ip_list(text: &str) -> Vec<String> {
    let mut seen = FxHashSet::default();
    let mut out = Vec::new();
    for line in text.lines() {
        let s = line.trim();
        if s.is_empty() || s.starts_with('#') || s.starts_with(';') {
            continue;
        }
        if let Ok(ip) = s.parse::<IpAddr>() {
            let canon = ip.to_string();
            if seen.insert(canon.clone()) {
                out.push(canon);
            }
        }
    }
    out
}

/// Parses Spamhaus DROP (`<cidr> ; SBLxxxx`).
pub fn parse_spamhaus_drop(text: &str) -> Vec<String> {
    let mut seen = FxHashSet::default();
    let mut out = Vec::new();
    for line in text.lines() {
        let s = line.split(';').next().unwrap_or("").trim();
        if s.is_empty() || s.starts_with('#') {
            continue;
        }
        if let Some(target) = parse_target(s) {
            let canon = target.canonical_string();
            if seen.insert(canon.clone()) {
                out.push(canon);
            }
        }
    }
    out
}

/// Parses Neo23x0/signature-base `iocs/c2-iocs.txt` (DRL 1.1).
/// Returns `(audit_ips, domain_rules)`. IPs are kept strictly for audit/reference
/// because historical APT C2 IPs can be reassigned to benign hosts.
pub fn parse_neo23x0_c2_iocs(text: &str) -> (Vec<String>, Vec<SignatureDef>) {
    let mut ips = Vec::new();
    let mut seen_ip = FxHashSet::default();
    let mut domains = Vec::new();
    let mut seen_dom = FxHashSet::default();

    for line in text.lines() {
        let s = line.trim();
        if s.is_empty() || s.starts_with('#') {
            continue;
        }
        let token = s.split(';').next().unwrap_or("").trim();
        if token.is_empty() {
            continue;
        }
        if let Ok(ip) = token.parse::<IpAddr>() {
            let canon = ip.to_string();
            if seen_ip.insert(canon.clone()) {
                ips.push(canon);
            }
            continue;
        }
        let low = token.to_ascii_lowercase();
        if low.len() >= 6
            && low.contains('.')
            && !low.contains(' ')
            && !low.contains('/')
            && low
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
            && seen_dom.insert(low.clone())
        {
            domains.push(low);
        }
    }

    // Group C2 domains in batches of 40 so compiled sigdb stays ultra-compact and fast.
    let mut rules = Vec::new();
    for (idx, chunk) in domains.chunks(40).enumerate() {
        rules.push(SignatureDef {
            id: format!("SIG-NEO-C2-DOM-{:03}", idx + 1),
            name: "Neo23x0 C2 IOC Domains (DRL 1.1, Florian Roth / Nextron Systems)".into(),
            category: "neo23x0_c2_ioc".into(),
            source: "neo23x0_drl11".into(),
            cve_ids: vec![],
            in_cisa_kev: false,
            severity: Severity::Medium,
            confidence: Confidence::Medium,
            weight: 35,
            mode: SigMode::Audit,
            stack_profiles: vec![],
            methods: vec![],
            exact_methods: vec![],
            headers_present: vec![],
            path_exact: vec![],
            backup_ext: vec![],
            path_prefix: vec![],
            uri_anchors: vec![],
            query_anchors: vec![],
            header_anchors: chunk.to_vec(),
            body_anchors: vec![],
            regex_verify: None,
            require_also: None,
            path_exclusions: vec!["/src/".into(), "/raw/".into(), "/blob/".into()],
            status_code: 403,
            content_type: "text/plain; charset=utf-8".into(),
            decoy_body: "Forbidden\n".into(),
        });
    }
    (ips, rules)
}

fn is_safe_webshell_literal(s: &str) -> bool {
    if s.len() < 16 || s.len() > 110 {
        return false;
    }
    if !s.is_ascii() {
        return false;
    }
    // Exclude overly generic HTML/PHP/JS substrings that would cause noise in POST bodies.
    let low = s.to_ascii_lowercase();
    if matches!(
        low.as_str(),
        "application/octet-stream" | "application/x-www-form-urlencoded" | "content-disposition:"
    ) {
        return false;
    }
    for bad in [
        "<html>",
        "</body>",
        "content-type:",
        "mozilla/5.0",
        "document.getelementbyid",
        "window.location",
        "xmlhttprequest",
        "charset=utf-8",
        "base64_decode($_post",
    ] {
        if low == bad {
            return false;
        }
    }
    // Must contain at least 2 distinct character classes (e.g. alpha + punctuation/digit).
    let has_alpha = low.bytes().any(|b| b.is_ascii_alphabetic());
    let has_sym = low
        .bytes()
        .any(|b| matches!(b, b'(' | b')' | b'[' | b']' | b'$' | b'_' | b'=' | b':' | b';' | b'/' | b'\\' | b'<' | b'>'));
    has_alpha && has_sym
}

/// Extracts high-uniqueness literal strings from Neo23x0/signature-base `gen_webshells.yar` (DRL 1.1).
/// All emitted rules stay in `SigMode::Audit` for safe POST-body inspection.
pub fn parse_neo23x0_webshell_yara(text: &str) -> Vec<SignatureDef> {
    let mut rules = Vec::new();
    let mut seen_lit = FxHashSet::default();
    let mut cur_rule: Option<String> = None;
    let mut cur_lits: Vec<String> = Vec::new();
    let mut in_strings = false;

    let flush = |name_opt: Option<String>,
                 lits: &mut Vec<String>,
                 rules: &mut Vec<SignatureDef>| {
        if let Some(rname) = name_opt {
            if !lits.is_empty() {
                rules.push(SignatureDef {
                    id: format!("SIG-NEO-WS-{}", sanitize_id(&rname)),
                    name: format!("Neo23x0 Webshell {rname} (DRL 1.1, github.com/Neo23x0/signature-base)"),
                    category: "neo23x0_webshell".into(),
                    source: "neo23x0_drl11".into(),
                    cve_ids: vec![],
                    in_cisa_kev: false,
                    severity: Severity::High,
                    confidence: Confidence::Medium,
                    weight: 45,
                    mode: SigMode::Audit,
                    stack_profiles: vec![],
                    methods: vec![],
                    exact_methods: vec![],
                    headers_present: vec![],
                    path_exact: vec![],
                    backup_ext: vec![],
                    path_prefix: vec![],
                    uri_anchors: vec![],
                    query_anchors: vec![],
                    header_anchors: vec![],
                    body_anchors: std::mem::take(lits),
                    regex_verify: None,
                    require_also: None,
                    path_exclusions: vec!["/src/".into(), "/raw/".into(), "/blob/".into()],
                    status_code: 403,
                    content_type: "text/plain; charset=utf-8".into(),
                    decoy_body: "Forbidden\n".into(),
                });
            }
        }
        lits.clear();
    };

    for line in text.lines() {
        let t = line.trim();
        if let Some(rest) = t.strip_prefix("rule ") {
            flush(cur_rule.take(), &mut cur_lits, &mut rules);
            let rname = rest
                .split(|c: char| c == ' ' || c == ':' || c == '{')
                .next()
                .unwrap_or("")
                .trim();
            if !rname.is_empty() {
                cur_rule = Some(rname.to_string());
            }
            in_strings = false;
            continue;
        }
        if t == "strings:" {
            in_strings = true;
            continue;
        }
        if t == "condition:" {
            in_strings = false;
            continue;
        }
        if in_strings && t.starts_with('$') {
            if let Some(eq) = t.find('=') {
                let rhs = t[eq + 1..].trim();
                if let Some(inner) = rhs.strip_prefix('"') {
                    if let Some(end_q) = inner.rfind('"') {
                        let lit = &inner[..end_q];
                        let unesc = lit.replace("\\\"", "\"").replace("\\\\", "\\");
                        if is_safe_webshell_literal(&unesc)
                            && seen_lit.insert(unesc.to_ascii_lowercase())
                            && cur_lits.len() < 8
                        {
                            cur_lits.push(unesc);
                        }
                    }
                }
            }
        }
    }
    flush(cur_rule.take(), &mut cur_lits, &mut rules);
    rules
}

fn sanitize_id(raw: &str) -> String {
    raw.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_uppercase()
            } else {
                '-'
            }
        })
        .collect::<String>()
        .chars()
        .take(36)
        .collect()
}

/// Parses plain-text OWASP CRS `.data` phrase files (`rules/scanners-user-agents.data`,
/// `rules/lfi-os-files.data`, `rules/java-classes.data`).
/// Emits compact batched rules strictly in `SigMode::Audit`.
pub fn parse_owasp_crs_dir(crs_rules_dir: &Path) -> Vec<SignatureDef> {
    let mut rules = Vec::new();
    let specs: &[(&str, &str, &str, &str, usize, &str)] = &[
        (
            "scanners-user-agents.data",
            "SIG-CRS-913-UA",
            "OWASP CRS 913 Scanner User-Agent",
            "header",
            5,
            "owasp_crs",
        ),
        (
            "lfi-os-files.data",
            "SIG-CRS-930-LFI",
            "OWASP CRS 930 LFI OS Files",
            "uri_query",
            8,
            "owasp_crs",
        ),
        (
            "java-classes.data",
            "SIG-CRS-944-JAVA",
            "OWASP CRS 944 Java Deserialization/RCE",
            "body_query",
            12,
            "owasp_crs",
        ),
    ];

    let skip_ua = [
        "curl",
        "wget",
        "python",
        "go-http-client",
        "java",
        "okhttp",
        "axios",
        "node-fetch",
        "libwww",
        "httpie",
        "postman",
    ];

    for (fname, id_prefix, label, slot, min_len, source) in specs {
        let p = crs_rules_dir.join(fname);
        let Ok(text) = fs::read_to_string(&p) else {
            continue;
        };
        let mut seen = FxHashSet::default();
        let mut items = Vec::new();
        for line in text.lines() {
            let s = line.trim();
            if s.is_empty() || s.starts_with('#') {
                continue;
            }
            let low = s.to_ascii_lowercase();
            if low.len() < *min_len || low.len() > 96 {
                continue;
            }
            if *fname == "scanners-user-agents.data" && skip_ua.iter().any(|b| low == *b) {
                continue;
            }
            if seen.insert(low) {
                items.push(s.to_string());
            }
        }
        for (idx, chunk) in items.chunks(40).enumerate() {
            let mut r = SignatureDef {
                id: format!("{id_prefix}-{:02}", idx + 1),
                name: label.to_string(),
                category: "owasp_crs".into(),
                source: (*source).to_string(),
                cve_ids: vec![],
                in_cisa_kev: false,
                severity: if *id_prefix == "SIG-CRS-913-UA" {
                    Severity::Medium
                } else {
                    Severity::High
                },
                confidence: Confidence::Medium,
                weight: 40,
                mode: SigMode::Audit,
                stack_profiles: vec![],
                methods: vec![],
                exact_methods: vec![],
                headers_present: vec![],
                path_exact: vec![],
                backup_ext: vec![],
                path_prefix: vec![],
                uri_anchors: vec![],
                query_anchors: vec![],
                header_anchors: vec![],
                body_anchors: vec![],
                regex_verify: None,
                require_also: None,
                path_exclusions: vec!["/src/".into(), "/raw/".into(), "/blob/".into()],
                status_code: 403,
                content_type: "text/plain; charset=utf-8".into(),
                decoy_body: "Forbidden\n".into(),
            };
            match *slot {
                "header" => r.header_anchors = chunk.to_vec(),
                "uri_query" => {
                    r.uri_anchors = chunk.to_vec();
                    r.query_anchors = chunk.to_vec();
                }
                _ => {
                    r.query_anchors = chunk.to_vec();
                    r.body_anchors = chunk.to_vec();
                }
            }
            rules.push(r);
        }
    }
    rules
}

/// Loads all Threat Intel IP/CIDR files present in `feeds_dir`.
pub fn load_threat_intel_summary(feeds_dir: &Path) -> ThreatIntelSummary {
    let mut sum = ThreatIntelSummary::default();
    if let Ok(t) = fs::read_to_string(feeds_dir.join("feodo-recommended.txt")) {
        sum.feodo_ips = parse_feodo_ip_list(&t);
    }
    if let Ok(t) = fs::read_to_string(feeds_dir.join("spamhaus-drop.txt")) {
        sum.spamhaus_cidrs = parse_spamhaus_drop(&t);
    }
    if let Ok(t) = fs::read_to_string(feeds_dir.join("neo23x0-c2-iocs.txt")) {
        let (ips, _) = parse_neo23x0_c2_iocs(&t);
        sum.neo23x0_c2_audit_ips = ips;
    }
    sum
}
