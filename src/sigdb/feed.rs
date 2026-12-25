use rustc_hash::{FxHashMap, FxHashSet};
use serde::Serialize;
use std::fs::File;
use std::io::{BufRead, BufReader};
use std::net::Ipv4Addr;
use std::path::Path;

use crate::analyzer::{is_intrinsic_safe_ip, Engine};

#[derive(Debug, Clone, Serialize)]
pub struct FeedCategoryStat {
    pub key: String,
    pub label: String,
    pub count: usize,
    pub pct: f64,
    pub sev: String,
    pub note: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct FeedSubnetStat {
    pub cidr: String,
    pub count: usize,
}

#[derive(Debug, Clone, Serialize)]
pub struct FeedSampleEvent {
    pub ip: String,
    pub tag: String,
    pub category: String,
    pub severity: String,
    pub timestamp: String,
    pub line: String,
    pub whitelisted: bool,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct LogFeedSummary {
    pub loaded: bool,
    pub source_file: String,
    pub total_lines: usize,
    pub unique_ipv4: usize,
    pub whitelisted_skipped: usize,
    pub parse_ms: u64,
    pub categories: Vec<FeedCategoryStat>,
    pub top_subnets: Vec<FeedSubnetStat>,
    pub critical_ips: Vec<FeedSampleEvent>,
    pub samples: Vec<FeedSampleEvent>,
}

fn classify_meta(tag: &str, ml: &str) -> (&'static str, &'static str, &'static str) {
    if ml.contains("/graph/%2e%2e") || ml.contains("/v1/management/") {
        ("CVE-2023-34409", "Percona PMM Traversal", "crit")
    } else if ml.contains("(x(a))") || ml.contains("%e2%80%a8") || ml.contains("end%20sub") {
        ("CVE-2026-142748", "NemesIIS (CVE-2026-142748)", "crit")
    } else if ml.contains("eval-stdin.php") || ml.contains("phpunit") {
        ("CVE-2017-9841", "PHPUnit RCE (CVE-2017-9841)", "crit")
    } else if ml.contains("allow_url_include") || ml.contains("%25ad") {
        ("CVE-2024-4577", "PHP-CGI RCE (CVE-2024-4577)", "crit")
    } else if ml.contains("ays_sccp") {
        ("CVE-2021-24931", "WP SCCP SQLi (CVE-2021-24931)", "crit")
    } else if ml.contains("device.rsp") || ml.contains("s_o_s_t_r_e_a_max") {
        ("CVE-2024-3721", "TBK DVR RCE (CVE-2024-3721)", "crit")
    } else if ml.contains("setup.cgi") && ml.contains("todo=syscmd") {
        ("CVE-2024-12847", "Netgear RCE (CVE-2024-12847)", "crit")
    } else if ml.contains("/shell?")
        || ml.contains("mozi.a")
        || ml.contains("mozi.m")
        || ml.contains("/jaws")
    {
        ("Mozi", "JAWS / Mozi IoT RCE", "crit")
    } else if tag == "open_proxy_connect" || ml.contains("\"connect ") {
        ("CONNECT", "Open-Proxy CONNECT", "med")
    } else if ml.contains("boaform") || ml.contains("/cgi-bin/") {
        ("boaform", "Boa / CGI / OpenVPN", "high")
    } else if tag == "sqli"
        || ml.contains("extractvalue")
        || ml.contains("union+select")
        || ml.contains("union%20select")
    {
        ("EXTRACTVALUE", "SQLi (Payment Webhook)", "crit")
    } else if tag == "flash_call_abuse"
        || ml.contains("send_flash_call")
        || ml.contains("verify_flash_call")
    {
        ("flash_call", "Flash-Call / OTP Abuse", "high")
    } else if ml.contains(".php.bak")
        || ml.contains(".php.inc")
        || ml.contains(".php~")
        || ml.contains("/.env")
        || ml.contains("/.git")
    {
        (".php.", "Secrets & Backup Leaks", "high")
    } else if tag == "admin_brute" {
        ("admin/main", "Admin Panel Brute", "high")
    } else if tag == "code_brute" {
        ("login_by_mobile", "Code & Password Brute", "high")
    } else if ml.contains("wp-login") || ml.contains("xmlrpc.php") || ml.contains("wp-admin") {
        ("wp-login", "WordPress Probes", "med")
    } else {
        ("scanner", "Other Web / Scanner", "low")
    }
}

fn category_note(key: &str) -> &'static str {
    match key {
        "CVE-2023-34409" => "POST /graph/%2e%2e/v1/management/",
        "EXTRACTVALUE" => "GET /pay_systems/...+AND+EXTRACTVALUE",
        "flash_call" => "POST /send_flash_call, /verify_flash_call/*",
        "login_by_mobile" => "POST /login_by_mobile, /password/email",
        ".php." => "/.env, /.git/config, .php.bak, .php.inc",
        "CVE-2017-9841" => "vendor/phpunit/.../eval-stdin.php",
        "admin/main" => "POST /admin/main (302/500)",
        "CVE-2026-142748" => "/(X(A))/...%E2%80%A8...End Sub",
        "boaform" => "/boaform/admin/formLogin, /cgi-bin/",
        "CONNECT" => "CONNECT example.com:443 HTTP/1.1",
        "Mozi" => "/shell?wget+jaws, Mozi.a / Mozi.m",
        "CVE-2024-3721" => "POST /device.rsp?cmd=___S_O_S_T_R_E_A_MAX___",
        "CVE-2024-12847" => "GET /setup.cgi?todo=syscmd",
        "CVE-2024-4577" => "POST /index.php?%25ADd+allow_url_include=1",
        "CVE-2021-24931" => "action=ays_sccp_results_export_file",
        "wp-login" => "/wp-login.php, /xmlrpc.php",
        "whitelist" => "Excluded by configured Whitelist / RFC1918",
        _ => "HTTP scanner / tool UA",
    }
}

fn extract_ts(meta: &str) -> String {
    if let (Some(s), Some(e)) = (meta.find('['), meta.find(']')) {
        if e > s + 1 {
            return meta[s + 1..e].to_string();
        }
    }
    String::new()
}

/// Pure-Rust high-speed parser for Threat Intel / attack log ipset files (e.g. bot-net.ipset.txt).
pub fn load_log_feed(path: &str, engine: &Engine) -> LogFeedSummary {
    let p = Path::new(path);
    if !p.exists() {
        return LogFeedSummary::default();
    }
    let start = std::time::Instant::now();
    let Ok(file) = File::open(p) else {
        return LogFeedSummary::default();
    };
    let reader = BufReader::with_capacity(256 * 1024, file);

    let mut total_lines = 0usize;
    let mut ips: FxHashSet<Ipv4Addr> = FxHashSet::default();
    let mut whitelisted_skipped = 0usize;
    let mut cat_counts: FxHashMap<&'static str, (&'static str, &'static str, usize)> =
        FxHashMap::default();
    let mut subnet_counts: FxHashMap<[u8; 3], usize> = FxHashMap::default();
    let mut seen_sample_cat: FxHashSet<&'static str> = FxHashSet::default();
    let mut samples: Vec<FeedSampleEvent> = Vec::new();
    let mut critical_ips: Vec<FeedSampleEvent> = Vec::new();
    let mut seen_crit_key: FxHashSet<&'static str> = FxHashSet::default();
    let mut wl_samples = 0usize;

    for line_res in reader.lines() {
        let Ok(raw) = line_res else { continue };
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        total_lines += 1;

        let (ip_str, meta) = if let Some((a, b)) = line.split_once("\t;") {
            (a.trim(), b.trim())
        } else if let Some((a, b)) = line.split_once(';') {
            (a.trim(), b.trim())
        } else {
            (line.split_whitespace().next().unwrap_or(""), "")
        };

        let Ok(ip) = ip_str.parse::<Ipv4Addr>() else {
            continue;
        };
        if !ips.insert(ip) {
            continue;
        }
        let oct = ip.octets();
        let is_wl = is_intrinsic_safe_ip(std::net::IpAddr::V4(ip))
            || engine.is_whitelisted_str(ip_str);
        if is_wl {
            whitelisted_skipped += 1;
            if (meta.to_ascii_lowercase().contains("grafana") || wl_samples < 2)
                && samples.len() < 40
            {
                wl_samples += 1;
                samples.push(FeedSampleEvent {
                    ip: ip_str.to_string(),
                    tag: "WL_SAVED".into(),
                    category: "whitelist".into(),
                    severity: "teal".into(),
                    timestamp: extract_ts(meta),
                    line: meta.chars().take(200).collect(),
                    whitelisted: true,
                });
            }
            continue;
        }

        *subnet_counts.entry([oct[0], oct[1], oct[2]]).or_insert(0) += 1;

        let tag = meta.split_whitespace().next().unwrap_or("unknown");
        let ml = meta.to_ascii_lowercase();
        let (key, label, sev) = classify_meta(tag, &ml);
        let entry = cat_counts.entry(key).or_insert((label, sev, 0));
        entry.2 += 1;

        if seen_sample_cat.insert(key) && samples.len() < 40 {
            samples.push(FeedSampleEvent {
                ip: ip_str.to_string(),
                tag: tag.to_string(),
                category: key.to_string(),
                severity: sev.to_string(),
                timestamp: extract_ts(meta),
                line: meta.chars().take(200).collect(),
                whitelisted: false,
            });
        }
        if sev == "crit" && seen_crit_key.insert(key) && critical_ips.len() < 12 {
            critical_ips.push(FeedSampleEvent {
                ip: ip_str.to_string(),
                tag: tag.to_string(),
                category: key.to_string(),
                severity: sev.to_string(),
                timestamp: extract_ts(meta),
                line: meta.chars().take(220).collect(),
                whitelisted: false,
            });
        }
    }

    let denom = ips.len().max(1) as f64;
    let mut categories: Vec<FeedCategoryStat> = cat_counts
        .into_iter()
        .map(|(k, (label, sev, count))| FeedCategoryStat {
            key: k.to_string(),
            label: label.to_string(),
            count,
            pct: ((count as f64 / denom) * 10000.0).round() / 100.0,
            sev: sev.to_string(),
            note: category_note(k).to_string(),
        })
        .collect();
    if whitelisted_skipped > 0 {
        categories.push(FeedCategoryStat {
            key: "whitelist".into(),
            label: "Whitelist Saved (No Ban)".into(),
            count: whitelisted_skipped,
            pct: ((whitelisted_skipped as f64 / denom) * 10000.0).round() / 100.0,
            sev: "teal".into(),
            note: category_note("whitelist").into(),
        });
    }
    categories.sort_by(|a, b| b.count.cmp(&a.count));

    let mut subnets: Vec<([u8; 3], usize)> = subnet_counts.into_iter().collect();
    subnets.sort_by(|a, b| b.1.cmp(&a.1));
    let top_subnets = subnets
        .into_iter()
        .take(12)
        .map(|(o, count)| FeedSubnetStat {
            cidr: format!("{}.{}.{}.0/24", o[0], o[1], o[2]),
            count,
        })
        .collect();

    LogFeedSummary {
        loaded: true,
        source_file: p
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("bot-net.ipset.txt")
            .to_string(),
        total_lines,
        unique_ipv4: ips.len(),
        whitelisted_skipped,
        parse_ms: start.elapsed().as_millis() as u64,
        categories,
        top_subnets,
        critical_ips,
        samples,
    }
}
