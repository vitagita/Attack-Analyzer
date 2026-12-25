use axum::http::{HeaderMap, Method};
use obwg_attack_analyzer::sigdb::{
    builtin::builtin_signatures, CompiledSignatureDb, Confidence, NormalizeScratch, Severity,
    SigMode, SignatureDef, StackProfile,
};
use std::time::Instant;

fn generate_cve_corpus(count: usize) -> Vec<SignatureDef> {
    let mut defs = builtin_signatures();
    defs.reserve(count);
    for i in 0..count {
        let profile = match i % 5 {
            0 => vec![StackProfile::PhpCms],
            1 => vec![StackProfile::NodejsNextjs],
            2 => vec![StackProfile::AspnetIis],
            3 => vec![StackProfile::VpnEdge],
            _ => vec![], // universal
        };
        let cve = format!("CVE-{}-{:05}", 2018 + (i % 9), i);
        let uri_anchor = format!("/vuln/pkg_{:04x}/ep_{:05}", i % 1024, i);
        let query_anchor = if i % 4 == 0 {
            vec![format!("exploit_param_{:05}=", i)]
        } else {
            vec![]
        };
        defs.push(SignatureDef {
            id: format!("SIG-SYN-{i:06}"),
            name: format!("Synthetic {cve}"),
            category: "synthetic_cve".into(),
            source: "nuclei".into(),
            cve_ids: vec![cve],
            in_cisa_kev: i % 50 == 0,
            severity: if i % 10 == 0 {
                Severity::Critical
            } else {
                Severity::High
            },
            confidence: Confidence::High,
            weight: 60,
            mode: SigMode::InstantBan,
            stack_profiles: profile,
            methods: vec![],
            exact_methods: vec![],
            headers_present: vec![],
            path_exact: vec![],
            backup_ext: vec![],
            path_prefix: vec![],
            uri_anchors: vec![uri_anchor],
            query_anchors: query_anchor,
            header_anchors: vec![],
            body_anchors: vec![],
            regex_verify: None,
            require_also: None,
            path_exclusions: vec![],
            status_code: 403,
            content_type: "text/plain".into(),
            decoy_body: String::new(),
        });
    }
    defs
}

fn bench_case(
    name: &str,
    db: &CompiledSignatureDb,
    method: &Method,
    path: &[u8],
    query: &[u8],
    headers: &HeaderMap,
    body: &[u8],
    iters: usize,
) -> (f64, f64, f64, bool) {
    let mut scratch = NormalizeScratch::with_capacity(256, 256);
    // Warmup
    let mut last_hit = false;
    for _ in 0..500 {
        last_hit = db
            .inspect_raw(method, path, query, headers, body, &mut scratch)
            .is_some();
    }
    let mut samples_ns = Vec::with_capacity(iters);
    let total_start = Instant::now();
    for _ in 0..iters {
        let t0 = Instant::now();
        let hit = db.inspect_raw(method, path, query, headers, body, &mut scratch);
        std::hint::black_box(&hit);
        samples_ns.push(t0.elapsed().as_nanos() as u64);
    }
    let total_s = total_start.elapsed().as_secs_f64();
    samples_ns.sort_unstable();
    let p50 = samples_ns[iters / 2] as f64 / 1000.0;
    let p99 = samples_ns[(iters * 99) / 100] as f64 / 1000.0;
    let rps = iters as f64 / total_s;
    println!(
        "  {:<36} | hit={:<5} | p50={:>6.2} us | p99={:>6.2} us | {:>10.0} req/s",
        name, last_hit, p50, p99, rps
    );
    (p50, p99, rps, last_hit)
}

fn main() {
    let sizes = [(10_000, StackProfile::Generic), (100_000, StackProfile::Generic), (100_000, StackProfile::NodejsNextjs)];
    let mut ua_headers = HeaderMap::new();
    ua_headers.insert(
        "user-agent",
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_7) AppleWebKit/605.1.15"
            .parse()
            .unwrap(),
    );
    let body_16k = vec![b'a'; 16 * 1024];

    for (n, profile) in sizes {
        let defs = generate_cve_corpus(n);
        let db = CompiledSignatureDb::compile(&defs, profile);
        println!(
            "\n=== Corpus: {} CVEs | Profile: {:?} | Active: {} | Pruned: {} | Compile: {} ms | URI anchors: {} | Query anchors: {} ===",
            db.stats.total_input,
            profile,
            db.stats.active_rules,
            db.stats.pruned_by_profile,
            db.stats.compile_ms,
            db.stats.unique_uri_anchors,
            db.stats.unique_query_anchors,
        );
        let deep_idx = n - 9; // 99991 % 5 == 1 (NodejsNextjs) and 9991 % 5 == 1
        let deep_path = format!("/vuln/pkg_{:04x}/ep_{:05}", deep_idx % 1024, deep_idx);

        let iters = 20_000;
        bench_case("Clean REST API", &db, &Method::GET, b"/api/v1/users/profile", b"tab=settings&page=2", &ua_headers, &[], iters);
        bench_case("Clean URL-encoded query", &db, &Method::GET, b"/search", b"q=hello%20world%20test", &ua_headers, &[], iters);
        bench_case("Clean Git /src/ exclusion", &db, &Method::GET, b"/org/repo/src/main/wp-login.php", b"", &ua_headers, &[], iters);
        bench_case("Hit: Percona PMM (CVE-2023-34409)", &db, &Method::POST, b"/graph/%2e%2e/v1/management/Actions/Get", b"", &ua_headers, &[], iters);
        bench_case("Hit: NemesIIS (CVE-2026-142748)", &db, &Method::GET, b"/(X(A))/:%E2%80%9D,1)%E2%80%A8End%20Sub", b"", &ua_headers, &[], iters);
        bench_case("Hit: SQLi EXTRACTVALUE", &db, &Method::GET, b"/pay_systems/arbital/sberbank", b"number=115296%27+AND+EXTRACTVALUE(1,2)", &ua_headers, &[], iters);
        bench_case("Hit: Deep CVE #last", &db, &Method::GET, deep_path.as_bytes(), b"", &ua_headers, &[], iters);
        bench_case("Clean 16KB POST body", &db, &Method::POST, b"/api/v1/upload", b"", &ua_headers, &body_16k, 5_000);
    }
}
