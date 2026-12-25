use rustc_hash::FxHashSet;
use serde::{Deserialize, Serialize};
use std::fs::{self, File};
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};

use super::{Confidence, Severity, SigMode, SignatureDef};

#[derive(Debug, Default, Serialize)]
pub struct ImportReport {
    pub cisa_kev_cves: usize,
    pub nuclei_scanned: usize,
    pub nuclei_imported: usize,
    pub et_open_scanned: usize,
    pub et_open_imported: usize,
    pub owasp_crs_imported: usize,
    pub neo23x0_imported: usize,
    pub total_exported: usize,
}

#[derive(Debug, Deserialize)]
struct CisaKevCatalog {
    #[serde(default)]
    vulnerabilities: Vec<CisaKevEntry>,
}

#[derive(Debug, Deserialize)]
struct CisaKevEntry {
    #[serde(rename = "cveID", default)]
    cve_id: String,
}

fn load_cisa_kev(path: &Path) -> FxHashSet<String> {
    let mut set = FxHashSet::default();
    let Ok(bytes) = fs::read(path) else {
        return set;
    };
    let Ok(cat) = serde_json::from_slice::<CisaKevCatalog>(&bytes) else {
        return set;
    };
    for v in cat.vulnerabilities {
        let id = v.cve_id.trim().to_ascii_uppercase();
        if id.starts_with("CVE-") {
            set.insert(id);
        }
    }
    set
}

fn extract_cves(text: &str) -> Vec<String> {
    let b = text.as_bytes();
    let mut out: Vec<String> = Vec::new();
    let mut i = 0;
    while i + 12 <= b.len() {
        let matches_prefix = (b[i] == b'C' || b[i] == b'c')
            && (b[i + 1] == b'V' || b[i + 1] == b'v')
            && (b[i + 2] == b'E' || b[i + 2] == b'e')
            && (b[i + 3] == b'-' || b[i + 3] == b',');
        if matches_prefix {
            let mut j = i + 4;
            let year_start = j;
            while j < b.len() && b[j].is_ascii_digit() {
                j += 1;
            }
            if j - year_start == 4 && j < b.len() && b[j] == b'-' {
                j += 1;
                let num_start = j;
                while j < b.len() && b[j].is_ascii_digit() {
                    j += 1;
                }
                if j - num_start >= 4 && j - num_start <= 7 {
                    let year = &text[year_start..year_start + 4];
                    let num = &text[num_start..j];
                    let cve = format!("CVE-{year}-{num}");
                    if !out.contains(&cve) {
                        out.push(cve);
                    }
                    i = j;
                    continue;
                }
            }
        }
        i += 1;
    }
    out
}

fn is_too_generic_path(p: &str) -> bool {
    let low = p.trim().to_ascii_lowercase();
    if low.len() < 7 {
        return true;
    }
    if matches!(
        low.as_str(),
        "/index.php"
            | "/index.html"
            | "/index.htm"
            | "/login"
            | "/login.php"
            | "/admin"
            | "/admin/"
            | "/api/v1"
            | "/api/v1/"
            | "/api/v1/client"
            | "/api/v1/client/"
            | "/version"
            | "/version/"
            | "/download"
            | "/download/"
            | "/downloads"
            | "/downloads/"
            | "/upload"
            | "/upload/"
            | "/uploads"
            | "/uploads/"
            | "/server"
            | "/server/"
            | "/resources"
            | "/resources/"
            | "/public"
            | "/public/"
            | "/modules"
            | "/modules/"
            | "/tokens"
            | "/tokens/"
            | "/messages"
            | "/messages/"
            | "/language"
            | "/language/"
            | "/displays"
            | "/displays/"
            | "/client"
            | "/client/"
            | "/update"
            | "/update/"
            | "/updates"
            | "/updates/"
            | "/robots.txt"
            | "/favicon.ico"
            | "/sitemap.xml"
            | "/swagger"
            | "/health"
            | "/status"
            | "/metrics"
            | "/search"
            | "/users"
            | "/register"
            | "/graphql"
            | "/wp-json"
            | "/wp-json/"
            | "/api/v1/users"
            | "/api/v1/users/"
            | "/readme.html"
            | "/readme.txt"
            | "/license.txt"
            | "/xmlrpc.php"
    ) {
        return true;
    }
    false
}

fn clean_nuclei_url(raw: &str) -> Option<(String, String)> {
    let mut s = raw.trim().trim_matches('"').trim_matches('\'').to_string();
    for prefix in [
        "{{BaseURL}}",
        "{{RootURL}}",
        "{{Hostname}}",
        "http://{{Hostname}}",
        "https://{{Hostname}}",
    ] {
        if let Some(rest) = s.strip_prefix(prefix) {
            s = rest.to_string();
        }
    }
    if !s.starts_with('/') {
        return None;
    }
    // Truncate at first template expression `{{` to keep stable literal prefix!
    if let Some(idx) = s.find("{{") {
        s.truncate(idx);
    }
    // Strip fragment
    if let Some(idx) = s.find('#') {
        s.truncate(idx);
    }
    let (path, query) = match s.split_once('?') {
        Some((p, q)) => (p.trim(), q.trim()),
        None => (s.trim(), ""),
    };
    let clean_path = path.trim_end_matches(|c: char| c == ' ' || c == '\\');
    let clean_query = query
        .trim_end_matches('&')
        .trim_end_matches('=')
        .trim();
    if clean_path.contains(' ') || clean_path.contains('\r') || clean_path.contains('\n') {
        return None;
    }
    if clean_path.len() < 4 && clean_query.len() < 8 {
        return None;
    }
    Some((clean_path.to_string(), clean_query.to_string()))
}

fn parse_nuclei_file(path: &Path, kev_set: &FxHashSet<String>) -> Option<SignatureDef> {
    let text = fs::read_to_string(path).ok()?;
    let mut id = String::new();
    let mut name = String::new();
    let mut severity = Severity::Medium;
    let mut uri_anchors: Vec<String> = Vec::new();
    let mut query_anchors: Vec<String> = Vec::new();
    let mut in_path = false;
    let mut in_raw = false;

    for line in text.lines() {
        let trimmed = line.trim();
        if id.is_empty() {
            if let Some(rest) = trimmed.strip_prefix("id:") {
                id = rest.trim().trim_matches('"').trim_matches('\'').to_string();
                continue;
            }
        }
        if name.is_empty() {
            if let Some(rest) = trimmed.strip_prefix("name:") {
                name = rest.trim().trim_matches('"').trim_matches('\'').to_string();
                continue;
            }
        }
        if let Some(rest) = trimmed.strip_prefix("severity:") {
            severity = match rest.trim().to_ascii_lowercase().as_str() {
                "critical" => Severity::Critical,
                "high" => Severity::High,
                "low" | "info" => Severity::Low,
                _ => Severity::Medium,
            };
            continue;
        }
        if trimmed == "path:" {
            in_path = true;
            in_raw = false;
            continue;
        }
        if trimmed == "raw:" {
            in_raw = true;
            in_path = false;
            continue;
        }
        if in_path {
            if let Some(item) = trimmed.strip_prefix('-') {
                let raw_u = item.trim();
                if let Some((p, q)) = clean_nuclei_url(raw_u) {
                    if !is_too_generic_path(&p) && p.len() >= 8 && !uri_anchors.contains(&p) {
                        uri_anchors.push(p);
                    }
                    if q.len() >= 10 && !q.contains(' ') && !query_anchors.contains(&q) {
                        query_anchors.push(q);
                    }
                }
            } else if !trimmed.is_empty() && !trimmed.starts_with('#') {
                in_path = false;
            }
        } else if in_raw {
            for meth in ["GET ", "POST ", "PUT ", "DELETE ", "PATCH "] {
                if let Some(pos) = trimmed.find(meth) {
                    let after = &trimmed[pos + meth.len()..];
                    let target = after.split_whitespace().next().unwrap_or("");
                    if let Some((p, q)) = clean_nuclei_url(target) {
                        if !is_too_generic_path(&p) && p.len() >= 10 && !uri_anchors.contains(&p) {
                            uri_anchors.push(p);
                        }
                        if q.len() >= 12 && !query_anchors.contains(&q) {
                            query_anchors.push(q);
                        }
                    }
                }
            }
            if trimmed.starts_with("matchers:") {
                in_raw = false;
            }
        }
        if uri_anchors.len() >= 3 && query_anchors.len() >= 2 {
            break;
        }
    }

    if id.is_empty() || (uri_anchors.is_empty() && query_anchors.is_empty()) {
        return None;
    }
    let cve_ids = extract_cves(&format!("{id} {name} {text}"));
    let in_cisa_kev = cve_ids.iter().any(|c| kev_set.contains(c));
    if in_cisa_kev {
        severity = Severity::Critical;
    }
    if name.is_empty() {
        name = id.clone();
    }
    let sig_id = format!("SIG-NUC-{}", id.to_ascii_uppercase());
    Some(SignatureDef {
        id: sig_id,
        name: name.chars().take(120).collect(),
        category: "nuclei_cve".into(),
        source: if in_cisa_kev { "cisa_kev" } else { "nuclei" }.into(),
        cve_ids,
        in_cisa_kev,
        severity,
        confidence: Confidence::Medium,
        weight: if in_cisa_kev { 80 } else { 40 },
        // Safe rollout: external templates always start in Audit mode (log only, no auto-ban)!
        mode: SigMode::Audit,
        stack_profiles: vec![],
        methods: vec![],
        exact_methods: vec![],
        headers_present: vec![],
        path_exact: vec![],
        backup_ext: vec![],
        path_prefix: vec![],
        uri_anchors,
        query_anchors,
        header_anchors: vec![],
        body_anchors: vec![],
        regex_verify: None,
        require_also: None,
        path_exclusions: vec!["/src/".into(), "/raw/".into(), "/blob/".into()],
        status_code: 403,
        content_type: "text/plain; charset=utf-8".into(),
        decoy_body: "Forbidden\n".into(),
    })
}

fn collect_yaml_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let Ok(rd) = fs::read_dir(dir) else { return };
    for entry in rd.flatten() {
        let p = entry.path();
        if p.is_dir() {
            collect_yaml_files(&p, out);
        } else if p.extension().and_then(|e| e.to_str()) == Some("yaml") {
            out.push(p);
        }
    }
}

fn parse_et_rules_file(path: &Path, kev_set: &FxHashSet<String>, out: &mut Vec<SignatureDef>) -> usize {
    let Ok(file) = File::open(path) else { return 0 };
    let reader = BufReader::with_capacity(128 * 1024, file);
    let mut scanned = 0usize;

    for line_res in reader.lines() {
        let Ok(line) = line_res else { continue };
        let t = line.trim();
        if !t.starts_with("alert http ") && !t.starts_with("alert tcp ") {
            continue;
        }
        scanned += 1;
        // Skip outbound / server-response rules (we inspect inbound attack requests)
        if t.contains("from_server") || t.contains("to_client") || t.contains("http.response") {
            continue;
        }

        let Some(opts_start) = t.find('(') else { continue };
        let opts = &t[opts_start + 1..];

        let mut msg = String::new();
        let mut sid = String::new();
        let mut uri_anchors: Vec<String> = Vec::new();
        let mut header_anchors: Vec<String> = Vec::new();
        let mut body_anchors: Vec<String> = Vec::new();
        let mut current_buf = "";
        let mut last_content: Option<String> = None;

        for part in opts.split(';') {
            let p = part.trim();
            if p.is_empty() {
                continue;
            }
            if let Some(m) = p.strip_prefix("msg:") {
                msg = m.trim().trim_matches('"').to_string();
            } else if let Some(s) = p.strip_prefix("sid:") {
                sid = s.trim().to_string();
            } else if p == "http.uri" || p == "http.uri.raw" || p == "http_uri" {
                if let Some(c) = last_content.take() {
                    if is_good_et_literal(&c) && !uri_anchors.contains(&c) {
                        uri_anchors.push(c);
                    }
                }
                current_buf = "uri";
            } else if p == "http.header" || p == "http_header" || p == "http.user_agent" {
                if let Some(c) = last_content.take() {
                    if is_good_et_literal(&c) && !header_anchors.contains(&c) {
                        header_anchors.push(c);
                    }
                }
                current_buf = "hdr";
            } else if p == "http.request_body" || p == "http_client_body" {
                if let Some(c) = last_content.take() {
                    if is_good_et_literal(&c) && !body_anchors.contains(&c) {
                        body_anchors.push(c);
                    }
                }
                current_buf = "body";
            } else if let Some(c_raw) = p.strip_prefix("content:") {
                if let Some(prev) = last_content.take() {
                    if is_good_et_literal(&prev) {
                        match current_buf {
                            "uri" if !uri_anchors.contains(&prev) => uri_anchors.push(prev),
                            "hdr" if !header_anchors.contains(&prev) => header_anchors.push(prev),
                            "body" if !body_anchors.contains(&prev) => body_anchors.push(prev),
                            _ => {}
                        }
                    }
                }
                let val = c_raw.trim().trim_start_matches('!').trim();
                if val.starts_with('"') && val.ends_with('"') && val.len() >= 2 && !c_raw.trim().starts_with('!') {
                    let inner = &val[1..val.len() - 1];
                    if !inner.contains('|') {
                        last_content = Some(inner.to_string());
                    }
                }
            }
        }
        if let Some(prev) = last_content.take() {
            if is_good_et_literal(&prev) {
                match current_buf {
                    "uri" if !uri_anchors.contains(&prev) => uri_anchors.push(prev),
                    "hdr" if !header_anchors.contains(&prev) => header_anchors.push(prev),
                    "body" if !body_anchors.contains(&prev) => body_anchors.push(prev),
                    _ => {}
                }
            }
        }

        if sid.is_empty() || (uri_anchors.is_empty() && header_anchors.is_empty() && body_anchors.is_empty()) {
            continue;
        }
        // Pick only the single longest anchor per surface to avoid noisy short partial tokens
        let pick_longest = |mut v: Vec<String>| -> Vec<String> {
            v.sort_by(|a, b| b.len().cmp(&a.len()));
            v.into_iter().take(2).collect()
        };
        let uri_anchors = pick_longest(uri_anchors);
        let header_anchors = pick_longest(header_anchors);
        let body_anchors = pick_longest(body_anchors);

        let cve_ids = extract_cves(&format!("{msg} {opts}"));
        let in_cisa_kev = cve_ids.iter().any(|c| kev_set.contains(c));
        let severity = if in_cisa_kev || msg.to_ascii_lowercase().contains("rce") {
            Severity::Critical
        } else {
            Severity::High
        };
        out.push(SignatureDef {
            id: format!("SIG-ET-{sid}"),
            name: msg.chars().take(120).collect(),
            category: "et_open_exploit".into(),
            source: "et_open".into(),
            cve_ids,
            in_cisa_kev,
            severity,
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
            uri_anchors,
            query_anchors: vec![],
            header_anchors,
            body_anchors,
            regex_verify: None,
            require_also: None,
            path_exclusions: vec!["/src/".into(), "/raw/".into(), "/blob/".into()],
            status_code: 403,
            content_type: "text/plain; charset=utf-8".into(),
            decoy_body: "Forbidden\n".into(),
        });
    }
    scanned
}

fn is_good_et_literal(s: &str) -> bool {
    let t = s.trim();
    if t.len() < 8 || t.contains("\r\n") || t.contains("HTTP/1.") {
        return false;
    }
    let low = t.to_ascii_lowercase();
    if matches!(
        low.as_str(),
        "/index.php"
            | "/index.html"
            | "user-agent:"
            | "content-type:"
            | "content-length:"
            | "application/json"
            | "application/xml"
            | "application/octet-stream"
            | "application/x-www-form-urlencoded"
            | "multipart/form-data"
            | "text/xml"
            | "text/html"
            | "text/plain"
            | "mozilla/5.0"
            | "accept-encoding:"
            | "x-requested-with:"
    ) {
        return false;
    }
    true
}

/// Compiles CISA KEV + ProjectDiscovery Nuclei + Emerging Threats Open feeds into a JSON bundle.
pub fn import_feeds_to_bundle(feeds_dir: &Path, bundle_out: &Path) -> Result<ImportReport, String> {
    let mut report = ImportReport::default();
    let kev_set = load_cisa_kev(&feeds_dir.join("cisa-kev.json"));
    report.cisa_kev_cves = kev_set.len();

    let mut seen_ids: FxHashSet<String> = FxHashSet::default();
    let mut out: Vec<SignatureDef> = Vec::new();

    // 1. Nuclei templates (http/cves + http/exposures)
    let mut yaml_files = Vec::new();
    collect_yaml_files(&feeds_dir.join("nuclei-templates/http/cves"), &mut yaml_files);
    collect_yaml_files(&feeds_dir.join("nuclei-templates/http/exposures"), &mut yaml_files);
    yaml_files.sort();
    report.nuclei_scanned = yaml_files.len();
    for yf in yaml_files {
        if let Some(sig) = parse_nuclei_file(&yf, &kev_set) {
            if seen_ids.insert(sig.id.clone()) {
                out.push(sig);
                report.nuclei_imported += 1;
            }
        }
    }

    // 2. Emerging Threats Open (.rules)
    for fname in [
        "emerging-exploit.rules",
        "emerging-web_specific_apps.rules",
        "emerging-web_server.rules",
        "emerging-scan.rules",
        "emerging-current_events.rules",
    ] {
        let p = feeds_dir.join(fname);
        if p.exists() {
            let mut batch = Vec::new();
            report.et_open_scanned += parse_et_rules_file(&p, &kev_set, &mut batch);
            for sig in batch {
                if seen_ids.insert(sig.id.clone()) {
                    out.push(sig);
                    report.et_open_imported += 1;
                }
            }
        }
    }

    // 3. OWASP Core Rule Set (913–944 phrase lists, audit mode)
    let crs_rules_dir = feeds_dir.join("owasp-crs/rules");
    if crs_rules_dir.exists() {
        for sig in super::extra_feeds::parse_owasp_crs_dir(&crs_rules_dir) {
            if seen_ids.insert(sig.id.clone()) {
                out.push(sig);
                report.owasp_crs_imported += 1;
            }
        }
    }

    // 4. Neo23x0/signature-base (DRL 1.1 attribution preserved, audit mode only)
    let neo_c2 = feeds_dir.join("neo23x0-c2-iocs.txt");
    if let Ok(text) = fs::read_to_string(&neo_c2) {
        let (_audit_ips, dom_rules) = super::extra_feeds::parse_neo23x0_c2_iocs(&text);
        for sig in dom_rules {
            if seen_ids.insert(sig.id.clone()) {
                out.push(sig);
                report.neo23x0_imported += 1;
            }
        }
    }
    let neo_ws = feeds_dir.join("neo23x0-webshells.yar");
    if let Ok(text) = fs::read_to_string(&neo_ws) {
        for sig in super::extra_feeds::parse_neo23x0_webshell_yara(&text) {
            if seen_ids.insert(sig.id.clone()) {
                out.push(sig);
                report.neo23x0_imported += 1;
            }
        }
    }

    report.total_exported = out.len();
    if let Some(parent) = bundle_out.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("create dir: {e}"))?;
    }
    let tmp = bundle_out.with_extension("json.tmp");
    let json = serde_json::to_vec(&out).map_err(|e| format!("serialize bundle: {e}"))?;
    fs::write(&tmp, &json).map_err(|e| format!("write bundle: {e}"))?;
    fs::rename(&tmp, bundle_out).map_err(|e| format!("rename bundle: {e}"))?;
    Ok(report)
}

/// Loads an external signature bundle if present and merges with builtin rules (builtin takes precedence).
pub fn load_merged_signatures(builtin: Vec<SignatureDef>) -> (Vec<SignatureDef>, String) {
    let candidates = [
        "/var/lib/attack-analyzer/bundle.json",
        "./data/bundle.json",
    ];
    let mut seen: FxHashSet<String> = builtin.iter().map(|s| s.id.clone()).collect();
    let mut merged = builtin;
    let mut version = "v2026.12.23-builtin".to_string();

    for cand in candidates {
        let p = Path::new(cand);
        if !p.exists() {
            continue;
        }
        if let Ok(bytes) = fs::read(p) {
            if let Ok(extra) = serde_json::from_slice::<Vec<SignatureDef>>(&bytes) {
                let mut added = 0usize;
                for s in extra {
                    if seen.insert(s.id.clone()) {
                        merged.push(s);
                        added += 1;
                    }
                }
                if added > 0 {
                    version = format!("v2026.12.23-bundle({}+)", merged.len());
                }
                break;
            }
        }
    }
    (merged, version)
}
