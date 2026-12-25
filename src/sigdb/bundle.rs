//! Signed signature bundle lifecycle (002-exploit-signature-db):
//! - Local `overrides.json` (always wins over external feeds)
//! - Clean-corpus False-Positive Safety Gate + delta drop protection
//! - SHA-256 hashing & optional Ed25519 signing/verification (`ring`)
//! - Optional `zstd` / `gzip` compression for compact cluster distribution (~323 KB vs 6.1 MB)
//! - Atomic persistence with `bundle.prev.json` one-click rollback
//! - Pure Rust feed fetcher (`reqwest` + ETag / `If-Modified-Since`)

use axum::http::{HeaderMap, HeaderValue, Method};
use chrono::{DateTime, Utc};
use ring::digest;
use ring::rand::SystemRandom;
use ring::signature::{self, Ed25519KeyPair, KeyPair};
use rustc_hash::{FxHashMap, FxHashSet};
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use super::builtin::builtin_signatures;
use super::importer::import_feeds_to_bundle;
use super::{CompiledSignatureDb, NormalizeScratch, Severity, SigMode, SignatureDef, StackProfile};

pub const DEFAULT_DATA_DIR: &str = "/var/lib/attack-analyzer";

/// Per-rule local override stored in `overrides.json`. Always takes precedence over external feeds.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SignatureOverride {
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<SigMode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disabled: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub severity: Option<Severity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// Built-in safety overrides matching verified production rules.
pub fn default_overrides() -> Vec<SignatureOverride> {
    vec![
        SignatureOverride {
            id: "SIG-NUC-CVE-2025-8110".into(),
            mode: Some(SigMode::Audit),
            disabled: None,
            severity: None,
            note: Some("Keep /user/login in audit mode (Gitea login / marker)".into()),
        },
        SignatureOverride {
            id: "SIG-ET-2029054".into(),
            mode: Some(SigMode::InstantBan),
            disabled: None,
            severity: None,
            note: Some("Zero-FP Mozilla/5.0 zgrab/0.x scanner UA".into()),
        },
        SignatureOverride {
            id: "SIG-NUC-CVE-2025-64328".into(),
            mode: Some(SigMode::InstantBan),
            disabled: None,
            severity: None,
            note: Some("Zero-FP FreePBX /admin/config.php RCE (CISA KEV)".into()),
        },
        SignatureOverride {
            id: "SIG-ET-2026105".into(),
            mode: Some(SigMode::InstantBan),
            disabled: None,
            severity: None,
            note: Some("Zero-FP Zyxel/OpenWrt /cgi-bin/luci/ RCE CVE-2017-6884 (CISA KEV)".into()),
        },
        // Disable overly generic single-segment bare URI anchors (no query/header/body/regex)
        // that false-positive on legitimate endpoints like /api/v1/client/version & /download/.
        SignatureOverride {
            id: "SIG-NUC-CVE-2026-123270".into(),
            mode: None,
            disabled: Some(true),
            severity: None,
            note: Some("Overly generic bare /version anchor (FP on /api/v1/client/version)".into()),
        },
        SignatureOverride {
            id: "SIG-NUC-CVE-2025-54988".into(),
            mode: None,
            disabled: Some(true),
            severity: None,
            note: Some("Overly generic bare /version anchor (FP on /api/v1/client/version)".into()),
        },
        SignatureOverride {
            id: "SIG-NUC-CVE-2023-35843".into(),
            mode: None,
            disabled: Some(true),
            severity: None,
            note: Some("Overly generic bare /download/ anchor (FP on /api/v1/client/download/)".into()),
        },
        SignatureOverride {
            id: "SIG-NUC-CVE-2020-15081".into(),
            mode: None,
            disabled: Some(true),
            severity: None,
            note: Some("Overly generic bare /upload/ anchor".into()),
        },
        SignatureOverride {
            id: "SIG-NUC-CVE-2023-45855".into(),
            mode: None,
            disabled: Some(true),
            severity: None,
            note: Some("Overly generic bare /uploads/ anchor".into()),
        },
        SignatureOverride {
            id: "SIG-NUC-CVE-2020-35338".into(),
            mode: None,
            disabled: Some(true),
            severity: None,
            note: Some("Overly generic bare /server/ anchor".into()),
        },
        SignatureOverride {
            id: "SIG-NUC-CVE-2021-21816".into(),
            mode: None,
            disabled: Some(true),
            severity: None,
            note: Some("Overly generic bare /messages anchor".into()),
        },
        SignatureOverride {
            id: "SIG-NUC-CVE-2023-37599".into(),
            mode: None,
            disabled: Some(true),
            severity: None,
            note: Some("Overly generic bare /modules/ anchor".into()),
        },
        SignatureOverride {
            id: "SIG-ET-2054410".into(),
            mode: None,
            disabled: Some(true),
            severity: None,
            note: Some("Overly generic bare /modules/ anchor".into()),
        },
        SignatureOverride {
            id: "SIG-ET-2061248".into(),
            mode: None,
            disabled: Some(true),
            severity: None,
            note: Some("Overly generic bare /resources/ anchor".into()),
        },
        SignatureOverride {
            id: "SIG-ET-2063023".into(),
            mode: None,
            disabled: Some(true),
            severity: None,
            note: Some("Overly generic bare /public/ anchor".into()),
        },
        SignatureOverride {
            id: "SIG-ET-2051507".into(),
            mode: None,
            disabled: Some(true),
            severity: None,
            note: Some("Overly generic bare /tokens/ anchor".into()),
        },
        SignatureOverride {
            id: "SIG-ET-2065209".into(),
            mode: None,
            disabled: Some(true),
            severity: None,
            note: Some("Overly generic bare /language/ anchor".into()),
        },
        SignatureOverride {
            id: "SIG-ET-2072460".into(),
            mode: None,
            disabled: Some(true),
            severity: None,
            note: Some("Overly generic bare /displays/ anchor".into()),
        },
    ]
}

/// Loads `overrides.json` merged on top of `default_overrides()`.
pub fn load_overrides(data_dir: &Path) -> Vec<SignatureOverride> {
    let mut map: FxHashMap<String, SignatureOverride> = default_overrides()
        .into_iter()
        .map(|o| (o.id.clone(), o))
        .collect();
    let path = data_dir.join("overrides.json");
    if let Ok(bytes) = fs::read(&path) {
        if let Ok(user_list) = serde_json::from_slice::<Vec<SignatureOverride>>(&bytes) {
            for ov in user_list {
                let id = ov.id.trim().to_string();
                if !id.is_empty() {
                    map.insert(id, ov);
                }
            }
        }
    }
    let mut out: Vec<SignatureOverride> = map.into_values().collect();
    out.sort_by(|a, b| a.id.cmp(&b.id));
    out
}

pub fn save_overrides(data_dir: &Path, overrides: &[SignatureOverride]) -> Result<(), String> {
    fs::create_dir_all(data_dir).map_err(|e| format!("create dir: {e}"))?;
    let target = data_dir.join("overrides.json");
    let tmp = data_dir.join("overrides.json.tmp");
    let data = serde_json::to_vec_pretty(overrides).map_err(|e| format!("serialize: {e}"))?;
    atomic_write(&tmp, &target, &data)
}

pub fn apply_overrides(rules: &mut Vec<SignatureDef>, overrides: &[SignatureOverride]) {
    let map: FxHashMap<&str, &SignatureOverride> = overrides
        .iter()
        .map(|o| (o.id.as_str(), o))
        .collect();
    rules.retain(|r| {
        if let Some(ov) = map.get(r.id.as_str()) {
            !ov.disabled.unwrap_or(false)
        } else {
            true
        }
    });
    for r in rules.iter_mut() {
        if let Some(ov) = map.get(r.id.as_str()) {
            if let Some(m) = ov.mode {
                r.mode = m;
            }
            if let Some(s) = ov.severity {
                r.severity = s;
            }
        }
    }
}

/// Versioned manifest describing a published signature bundle.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BundleManifest {
    pub version: String,
    pub created_at: DateTime<Utc>,
    pub rule_count: usize,
    pub builtin_count: usize,
    pub external_count: usize,
    pub cisa_kev_count: usize,
    #[serde(default)]
    pub quarantined_count: usize,
    #[serde(default)]
    pub quarantined_ids: Vec<String>,
    #[serde(default)]
    pub delta_added: usize,
    #[serde(default)]
    pub delta_removed: usize,
    /// SHA-256 hex digest of uncompressed `bundle.json`.
    pub sha256: String,
    /// Compression format of download payload: `zstd`, `gzip`, or `raw`.
    #[serde(default = "default_raw_enc")]
    pub encoding: String,
    #[serde(default)]
    pub compressed_size: usize,
    /// Optional hex Ed25519 signature over `"{version}|{sha256}|{rule_count}"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ed25519_sig: Option<String>,
    /// Optional list of canary agent IDs allowed to pull this manifest before full promotion.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub canary_agents: Vec<String>,
    #[serde(default)]
    pub canary_promoted: bool,
}

fn default_raw_enc() -> String {
    "raw".to_string()
}

pub fn sha256_hex(bytes: &[u8]) -> String {
    let d = digest::digest(&digest::SHA256, bytes);
    hex::encode(d.as_ref())
}

fn manifest_signing_message(version: &str, sha256: &str, rule_count: usize) -> Vec<u8> {
    format!("{version}|{sha256}|{rule_count}").into_bytes()
}

/// Generates a fresh Ed25519 keypair as `(private_pkcs8_hex, public_raw_32b_hex)`.
pub fn generate_ed25519_keypair() -> Result<(String, String), String> {
    let rng = SystemRandom::new();
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).map_err(|_| "ed25519 keygen failed")?;
    let pair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).map_err(|_| "ed25519 parse failed")?;
    Ok((
        hex::encode(pkcs8.as_ref()),
        hex::encode(pair.public_key().as_ref()),
    ))
}

/// Signs a manifest using a hex-encoded Ed25519 PKCS#8 private key (from `generate_ed25519_keypair`).
pub fn sign_manifest(manifest: &mut BundleManifest, priv_pkcs8_hex: &str) -> Result<(), String> {
    let raw = hex::decode(priv_pkcs8_hex.trim()).map_err(|e| format!("invalid signing key hex: {e}"))?;
    let pair = Ed25519KeyPair::from_pkcs8(&raw).map_err(|_| "invalid Ed25519 PKCS#8 key".to_string())?;
    let msg = manifest_signing_message(&manifest.version, &manifest.sha256, manifest.rule_count);
    let sig = pair.sign(&msg);
    manifest.ed25519_sig = Some(hex::encode(sig.as_ref()));
    Ok(())
}

/// Verifies a manifest's Ed25519 signature against a hex-encoded 32-byte raw public key.
pub fn verify_manifest_signature(manifest: &BundleManifest, pubkey_hex: &str) -> Result<(), String> {
    let pk_hex = pubkey_hex.trim();
    if pk_hex.is_empty() {
        return Ok(());
    }
    let sig_hex = manifest
        .ed25519_sig
        .as_deref()
        .ok_or_else(|| "manifest missing required Ed25519 signature".to_string())?;
    let pk_bytes = hex::decode(pk_hex).map_err(|e| format!("invalid pubkey hex: {e}"))?;
    let sig_bytes = hex::decode(sig_hex.trim()).map_err(|e| format!("invalid sig hex: {e}"))?;
    let msg = manifest_signing_message(&manifest.version, &manifest.sha256, manifest.rule_count);
    let verifier = signature::UnparsedPublicKey::new(&signature::ED25519, &pk_bytes);
    verifier
        .verify(&msg, &sig_bytes)
        .map_err(|_| "Ed25519 signature verification failed".to_string())
}

/// Benign HTTP request corpus for the False-Positive Safety Gate.
fn clean_corpus() -> Vec<(Method, &'static [u8], &'static [u8], Vec<(&'static str, &'static str)>, &'static [u8])> {
    vec![
        (
            Method::GET,
            b"/",
            b"",
            vec![
                ("user-agent", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 Chrome/131.0.0.0 Safari/537.36"),
                ("accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"),
            ],
            b"",
        ),
        (
            Method::GET,
            b"/user/login",
            b"redirect_to=%2Fadmin%2Fmainsail",
            vec![("user-agent", "Mozilla/5.0 Firefox/134.0")],
            b"",
        ),
        (
            Method::GET,
            b"/org/repo/src/branch/main/index.php",
            b"",
            vec![("user-agent", "Mozilla/5.0 Chrome/131.0")],
            b"",
        ),
        (
            Method::GET,
            b"/api/v1/users",
            b"page=1&limit=20",
            vec![("accept", "application/json")],
            b"",
        ),
        (
            Method::GET,
            b"/api/v1/client/version",
            b"platform=android",
            vec![("user-agent", "Dalvik/2.1.0 (Linux; U; Android 16)")],
            b"",
        ),
        (
            Method::GET,
            b"/api/v1/client/download/android-apk",
            b"",
            vec![("user-agent", "Dalvik/2.1.0 (Linux; U; Android 16)")],
            b"",
        ),
        (Method::GET, b"/robots.txt", b"", vec![("user-agent", "curl/8.7.1")], b""),
        (Method::GET, b"/favicon.ico", b"", vec![("accept", "image/webp,*/*")], b""),
        (
            Method::POST,
            b"/api/v1/webhooks",
            b"",
            vec![("content-type", "application/json")],
            b"{\"ok\":true,\"event\":\"push\"}",
        ),
    ]
}

/// Runs the newly assembled rules against `clean_corpus()`.
/// Any external rule that would trigger `InstantBan` on a benign request is automatically
/// downgraded to `SigMode::Audit` (quarantined) so a bad feed cannot self-ban legitimate traffic.
pub fn run_fp_safety_gate(rules: &mut [SignatureDef]) -> Vec<String> {
    run_fp_safety_gate_with_corpus(rules, &[])
}

/// Same as `run_fp_safety_gate`, also validating against user-verified samples from `clean_corpus.json`.
pub fn run_fp_safety_gate_with_corpus(
    rules: &mut [SignatureDef],
    extra: &[super::learning::CleanCorpusSample],
) -> Vec<String> {
    let mut quarantined = Vec::new();
    let mut scratch = NormalizeScratch::with_capacity(256, 256);

    for _round in 0..32 {
        let db = CompiledSignatureDb::compile(rules, StackProfile::Generic);
        let mut offender: Option<String> = None;
        for (method, path, query, hdrs, body) in clean_corpus() {
            let mut hm = HeaderMap::new();
            for (k, v) in hdrs {
                if let (Ok(hn), Ok(hv)) = (
                    axum::http::HeaderName::from_bytes(k.as_bytes()),
                    HeaderValue::from_str(v),
                ) {
                    hm.insert(hn, hv);
                }
            }
            if let Some(hit) = db.inspect_raw(&method, path, query, &hm, body, &mut scratch) {
                if hit.mode == SigMode::InstantBan && hit.meta.source != "builtin" {
                    offender = Some(hit.meta.id.clone());
                    break;
                }
            }
        }
        if offender.is_none() {
            for sample in extra {
                let method = sample.method.parse::<Method>().unwrap_or(Method::GET);
                let mut hm = HeaderMap::new();
                if !sample.user_agent.is_empty() {
                    if let Ok(hv) = HeaderValue::from_str(&sample.user_agent) {
                        hm.insert("user-agent", hv);
                    }
                }
                if !sample.host.is_empty() {
                    if let Ok(hv) = HeaderValue::from_str(&sample.host) {
                        hm.insert("host", hv);
                    }
                }
                if let Some(hit) = db.inspect_raw(
                    &method,
                    sample.path.as_bytes(),
                    sample.query.as_bytes(),
                    &hm,
                    b"",
                    &mut scratch,
                ) {
                    if hit.mode == SigMode::InstantBan && hit.meta.source != "builtin" {
                        offender = Some(hit.meta.id.clone());
                        break;
                    }
                }
            }
        }
        let Some(id) = offender else {
            break;
        };
        if let Some(r) = rules.iter_mut().find(|r| r.id == id) {
            r.mode = SigMode::Audit;
            quarantined.push(id);
        } else {
            break;
        }
    }
    quarantined
}

fn atomic_write(tmp: &Path, dest: &Path, data: &[u8]) -> Result<(), String> {
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("create dir: {e}"))?;
    }
    fs::write(tmp, data).map_err(|e| format!("write tmp {}: {e}", tmp.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(tmp, fs::Permissions::from_mode(0o600));
    }
    fs::rename(tmp, dest).map_err(|e| format!("rename to {}: {e}", dest.display()))
}

fn compress_payload(data: &[u8]) -> (String, Vec<u8>) {
    // Prefer zstd (~19x compression on bundle.json -> ~323 KB), fallback to gzip (~18x), else raw.
    if let Ok(mut child) = Command::new("zstd")
        .args(["-q", "-c", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
    {
        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(data);
        }
        if let Ok(out) = child.wait_with_output() {
            if out.status.success() && !out.stdout.is_empty() {
                return ("zstd".into(), out.stdout);
            }
        }
    }
    if let Ok(mut child) = Command::new("gzip")
        .args(["-c"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
    {
        if let Some(mut stdin) = child.stdin.take() {
            let _ = stdin.write_all(data);
        }
        if let Ok(out) = child.wait_with_output() {
            if out.status.success() && !out.stdout.is_empty() {
                return ("gzip".into(), out.stdout);
            }
        }
    }
    ("raw".into(), data.to_vec())
}

pub fn decompress_bundle_bytes(bytes: &[u8], encoding: &str) -> Result<Vec<u8>, String> {
    match encoding {
        "raw" | "" => Ok(bytes.to_vec()),
        "zstd" | "gzip" => {
            let (bin, args): (&str, &[&str]) = if encoding == "zstd" {
                ("zstd", &["-q", "-d", "-c"])
            } else {
                ("gzip", &["-d", "-c"])
            };
            let mut child = Command::new(bin)
                .args(args)
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .map_err(|e| format!("spawn {bin} decompress: {e}"))?;
            if let Some(mut stdin) = child.stdin.take() {
                stdin
                    .write_all(bytes)
                    .map_err(|e| format!("write {bin} stdin: {e}"))?;
            }
            let out = child
                .wait_with_output()
                .map_err(|e| format!("wait {bin}: {e}"))?;
            if !out.status.success() {
                return Err(format!(
                    "{bin} decompress failed: {}",
                    String::from_utf8_lossy(&out.stderr).trim()
                ));
            }
            Ok(out.stdout)
        }
        other => Err(format!("unsupported bundle encoding: {other}")),
    }
}

pub fn resolve_data_dir(state_path: &str) -> PathBuf {
    if !state_path.trim().is_empty() {
        if let Some(parent) = Path::new(state_path).parent() {
            if !parent.as_os_str().is_empty() {
                return parent.to_path_buf();
            }
        }
    }
    if Path::new(DEFAULT_DATA_DIR).exists() {
        PathBuf::from(DEFAULT_DATA_DIR)
    } else {
        PathBuf::from("./data")
    }
}

pub fn read_manifest(data_dir: &Path) -> Option<BundleManifest> {
    let p = data_dir.join("manifest.json");
    let bytes = fs::read(p).ok()?;
    serde_json::from_slice(&bytes).ok()
}

pub fn has_prev_bundle(data_dir: &Path) -> bool {
    data_dir.join("bundle.prev.json").exists()
}

pub fn read_compressed_bundle(data_dir: &Path) -> Result<(Vec<u8>, String), String> {
    let manifest = read_manifest(data_dir);
    let enc = manifest.as_ref().map(|m| m.encoding.as_str()).unwrap_or("raw");
    let path = match enc {
        "zstd" => data_dir.join("bundle.json.zst"),
        "gzip" => data_dir.join("bundle.json.gz"),
        _ => data_dir.join("bundle.json"),
    };
    if path.exists() {
        let bytes = fs::read(&path).map_err(|e| format!("read {}: {e}", path.display()))?;
        return Ok((bytes, enc.to_string()));
    }
    let raw_path = data_dir.join("bundle.json");
    let bytes = fs::read(&raw_path).map_err(|e| format!("read {}: {e}", raw_path.display()))?;
    Ok((bytes, "raw".to_string()))
}

/// Computes delta vs existing `bundle.json`, runs FP Safety Gate, writes `bundle.prev.json`,
/// compressed artifact, and signed `manifest.json`.
pub fn publish_bundle(
    data_dir: &Path,
    external_rules: Vec<SignatureDef>,
    signing_key_hex: &str,
    canary_agents: Vec<String>,
    force: bool,
) -> Result<(BundleManifest, CompiledSignatureDb), String> {
    fs::create_dir_all(data_dir).map_err(|e| format!("create dir: {e}"))?;

    let prev_ids: FxHashSet<String> = fs::read(data_dir.join("bundle.json"))
        .ok()
        .and_then(|b| serde_json::from_slice::<Vec<SignatureDef>>(&b).ok())
        .map(|list| list.into_iter().map(|r| r.id).collect())
        .unwrap_or_default();

    let new_ext_ids: FxHashSet<String> = external_rules.iter().map(|r| r.id.clone()).collect();
    if !force && prev_ids.len() >= 100 && new_ext_ids.len() * 5 < prev_ids.len() * 4 {
        return Err(format!(
            "safety gate rejected bundle: rule count dropped >20% ({} -> {}). Pass force=true to override.",
            prev_ids.len(),
            new_ext_ids.len()
        ));
    }

    let delta_added = new_ext_ids.difference(&prev_ids).count();
    let delta_removed = prev_ids.difference(&new_ext_ids).count();

    let builtin = builtin_signatures();
    let builtin_count = builtin.len();
    let overrides = load_overrides(data_dir);

    let mut merged = builtin;
    let mut seen: FxHashSet<String> = merged.iter().map(|s| s.id.clone()).collect();
    let mut ext_to_save = Vec::with_capacity(external_rules.len());
    for s in external_rules {
        if seen.insert(s.id.clone()) {
            merged.push(s.clone());
            ext_to_save.push(s);
        }
    }
    apply_overrides(&mut merged, &overrides);
    let extra_corpus = super::learning::load_clean_corpus(data_dir);
    let quarantined_ids = run_fp_safety_gate_with_corpus(&mut merged, &extra_corpus);

    // Sync quarantined modes back into ext_to_save so disk matches compiled DB.
    if !quarantined_ids.is_empty() {
        let qset: FxHashSet<&str> = quarantined_ids.iter().map(String::as_str).collect();
        for r in &mut ext_to_save {
            if qset.contains(r.id.as_str()) {
                r.mode = SigMode::Audit;
            }
        }
    }

    let cisa_kev_count = merged.iter().filter(|r| r.in_cisa_kev).count();
    let external_count = ext_to_save.len();
    let raw_json = serde_json::to_vec(&ext_to_save).map_err(|e| format!("serialize bundle: {e}"))?;
    let sha256 = sha256_hex(&raw_json);
    let (encoding, compressed) = compress_payload(&raw_json);
    let version = format!("v{}", Utc::now().format("%Y.%m.%d-%H%M%S"));

    let mut manifest = BundleManifest {
        version,
        created_at: Utc::now(),
        rule_count: merged.len(),
        builtin_count,
        external_count,
        cisa_kev_count,
        quarantined_count: quarantined_ids.len(),
        quarantined_ids,
        delta_added,
        delta_removed,
        sha256,
        encoding: encoding.clone(),
        compressed_size: compressed.len(),
        ed25519_sig: None,
        canary_promoted: canary_agents.is_empty(),
        canary_agents,
    };

    if !signing_key_hex.trim().is_empty() {
        sign_manifest(&mut manifest, signing_key_hex)?;
    }

    // Preserve previous version for instant rollback
    let cur_bundle = data_dir.join("bundle.json");
    if cur_bundle.exists() {
        let _ = fs::copy(&cur_bundle, data_dir.join("bundle.prev.json"));
    }
    let cur_manifest = data_dir.join("manifest.json");
    if cur_manifest.exists() {
        let _ = fs::copy(&cur_manifest, data_dir.join("manifest.prev.json"));
    }

    atomic_write(&data_dir.join("bundle.json.tmp"), &cur_bundle, &raw_json)?;
    match encoding.as_str() {
        "zstd" => atomic_write(
            &data_dir.join("bundle.json.zst.tmp"),
            &data_dir.join("bundle.json.zst"),
            &compressed,
        )?,
        "gzip" => atomic_write(
            &data_dir.join("bundle.json.gz.tmp"),
            &data_dir.join("bundle.json.gz"),
            &compressed,
        )?,
        _ => {}
    }
    let manifest_bytes =
        serde_json::to_vec_pretty(&manifest).map_err(|e| format!("serialize manifest: {e}"))?;
    atomic_write(&data_dir.join("manifest.json.tmp"), &cur_manifest, &manifest_bytes)?;

    let compiled = CompiledSignatureDb::compile(&merged, StackProfile::Generic);
    Ok((manifest, compiled))
}

/// Restores `bundle.prev.json` + `manifest.prev.json` as active and recompiles the DB.
pub fn rollback_bundle(data_dir: &Path) -> Result<(BundleManifest, CompiledSignatureDb), String> {
    let prev_bundle = data_dir.join("bundle.prev.json");
    if !prev_bundle.exists() {
        return Err("no previous bundle available for rollback (bundle.prev.json missing)".into());
    }
    let raw_bytes = fs::read(&prev_bundle).map_err(|e| format!("read bundle.prev.json: {e}"))?;
    let ext_rules: Vec<SignatureDef> =
        serde_json::from_slice(&raw_bytes).map_err(|e| format!("parse bundle.prev.json: {e}"))?;

    let prev_manifest_path = data_dir.join("manifest.prev.json");
    let mut manifest = if prev_manifest_path.exists() {
        fs::read(&prev_manifest_path)
            .ok()
            .and_then(|b| serde_json::from_slice::<BundleManifest>(&b).ok())
            .unwrap_or_else(|| BundleManifest {
                version: format!("v{}-rollback", Utc::now().format("%Y.%m.%d-%H%M%S")),
                created_at: Utc::now(),
                rule_count: ext_rules.len(),
                builtin_count: builtin_signatures().len(),
                external_count: ext_rules.len(),
                cisa_kev_count: 0,
                quarantined_count: 0,
                quarantined_ids: Vec::new(),
                delta_added: 0,
                delta_removed: 0,
                sha256: sha256_hex(&raw_bytes),
                encoding: "raw".into(),
                compressed_size: raw_bytes.len(),
                ed25519_sig: None,
                canary_agents: Vec::new(),
                canary_promoted: true,
            })
    } else {
        BundleManifest {
            version: format!("v{}-rollback", Utc::now().format("%Y.%m.%d-%H%M%S")),
            created_at: Utc::now(),
            rule_count: ext_rules.len(),
            builtin_count: builtin_signatures().len(),
            external_count: ext_rules.len(),
            cisa_kev_count: 0,
            quarantined_count: 0,
            quarantined_ids: Vec::new(),
            delta_added: 0,
            delta_removed: 0,
            sha256: sha256_hex(&raw_bytes),
            encoding: "raw".into(),
            compressed_size: raw_bytes.len(),
            ed25519_sig: None,
            canary_agents: Vec::new(),
            canary_promoted: true,
        }
    };
    manifest.version = format!("{}-rb{}", manifest.version, Utc::now().format("%H%M%S"));
    let (encoding, compressed) = compress_payload(&raw_bytes);
    manifest.encoding = encoding.clone();
    manifest.compressed_size = compressed.len();

    atomic_write(
        &data_dir.join("bundle.json.tmp"),
        &data_dir.join("bundle.json"),
        &raw_bytes,
    )?;
    if encoding == "zstd" {
        atomic_write(
            &data_dir.join("bundle.json.zst.tmp"),
            &data_dir.join("bundle.json.zst"),
            &compressed,
        )?;
    } else if encoding == "gzip" {
        atomic_write(
            &data_dir.join("bundle.json.gz.tmp"),
            &data_dir.join("bundle.json.gz"),
            &compressed,
        )?;
    }
    let mbytes = serde_json::to_vec_pretty(&manifest).map_err(|e| format!("serialize: {e}"))?;
    atomic_write(
        &data_dir.join("manifest.json.tmp"),
        &data_dir.join("manifest.json"),
        &mbytes,
    )?;

    let (merged, _) = load_merged_from_dir(data_dir);
    Ok((manifest, CompiledSignatureDb::compile(&merged, StackProfile::Generic)))
}

/// Loads `builtin` + `bundle.json` (if present in `data_dir`) + `overrides.json`.
pub fn load_merged_from_dir(data_dir: &Path) -> (Vec<SignatureDef>, String) {
    let builtin = builtin_signatures();
    let mut seen: FxHashSet<String> = builtin.iter().map(|s| s.id.clone()).collect();
    let mut merged = builtin;
    let manifest = read_manifest(data_dir);
    let mut version = "v2026.12.23-builtin".to_string();

    let bundle_path = data_dir.join("bundle.json");
    if bundle_path.exists() {
        if let Ok(bytes) = fs::read(&bundle_path) {
            if let Ok(extra) = serde_json::from_slice::<Vec<SignatureDef>>(&bytes) {
                let mut added = 0usize;
                for s in extra {
                    if seen.insert(s.id.clone()) {
                        merged.push(s);
                        added += 1;
                    }
                }
                if added > 0 {
                    version = manifest
                        .map(|m| m.version)
                        .unwrap_or_else(|| format!("v2026.12.23-bundle({}+)", merged.len()));
                }
            }
        }
    }
    let overrides = load_overrides(data_dir);
    apply_overrides(&mut merged, &overrides);
    (merged, version)
}

pub const CISA_KEV_URL: &str =
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";
pub const ET_OPEN_URL: &str =
    "https://rules.emergingthreats.net/open/suricata-7.0/emerging.rules.tar.gz";
pub const NUCLEI_TEMPLATES_URL: &str =
    "https://github.com/projectdiscovery/nuclei-templates/archive/refs/heads/main.tar.gz";
pub const FEODO_TRACKER_URL: &str =
    "https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt";
pub const SPAMHAUS_DROP_URL: &str = "https://www.spamhaus.org/drop/drop.txt";
pub const OWASP_CRS_URL: &str =
    "https://github.com/coreruleset/coreruleset/archive/refs/heads/main.tar.gz";
pub const NEO23X0_C2_URL: &str =
    "https://raw.githubusercontent.com/Neo23x0/signature-base/master/iocs/c2-iocs.txt";
pub const NEO23X0_WEBSHELLS_URL: &str =
    "https://raw.githubusercontent.com/Neo23x0/signature-base/master/yara/gen_webshells.yar";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FeedSourceConfig {
    pub id: String,
    pub name: String,
    pub url: String,
    /// One of: `cisa_kev`, `et_open`, `nuclei_templates`.
    pub kind: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

fn default_true() -> bool {
    true
}

pub fn default_feed_sources() -> Vec<FeedSourceConfig> {
    vec![
        FeedSourceConfig {
            id: "cisa_kev".into(),
            name: "CISA KEV Catalog".into(),
            url: CISA_KEV_URL.into(),
            kind: "cisa_kev".into(),
            enabled: true,
        },
        FeedSourceConfig {
            id: "et_open".into(),
            name: "Emerging Threats Open (Suricata 7.0)".into(),
            url: ET_OPEN_URL.into(),
            kind: "et_open".into(),
            enabled: true,
        },
        FeedSourceConfig {
            id: "nuclei_templates".into(),
            name: "ProjectDiscovery Nuclei Templates".into(),
            url: NUCLEI_TEMPLATES_URL.into(),
            kind: "nuclei_templates".into(),
            enabled: true,
        },
        FeedSourceConfig {
            id: "feodo_tracker".into(),
            name: "Abuse.ch Feodo Tracker (Live C2 IPs)".into(),
            url: FEODO_TRACKER_URL.into(),
            kind: "feodo_tracker".into(),
            enabled: true,
        },
        FeedSourceConfig {
            id: "spamhaus_drop".into(),
            name: "Spamhaus DROP (Hijacked/Botnet CIDRs)".into(),
            url: SPAMHAUS_DROP_URL.into(),
            kind: "spamhaus_drop".into(),
            enabled: true,
        },
        FeedSourceConfig {
            id: "owasp_crs".into(),
            name: "OWASP CRS 913–944 (Scanners / LFI / Java RCE)".into(),
            url: OWASP_CRS_URL.into(),
            kind: "owasp_crs".into(),
            enabled: true,
        },
        FeedSourceConfig {
            id: "neo23x0_c2_iocs".into(),
            name: "Neo23x0 signature-base C2 IOCs (DRL 1.1, audit)".into(),
            url: NEO23X0_C2_URL.into(),
            kind: "neo23x0_c2_iocs".into(),
            enabled: true,
        },
        FeedSourceConfig {
            id: "neo23x0_webshells".into(),
            name: "Neo23x0 signature-base Webshells YARA (DRL 1.1, audit)".into(),
            url: NEO23X0_WEBSHELLS_URL.into(),
            kind: "neo23x0_webshells".into(),
            enabled: true,
        },
    ]
}

fn feed_filename(kind: &str) -> &'static str {
    match kind {
        "cisa_kev" => "cisa-kev.json",
        "et_open" => "emerging.rules.tar.gz",
        "nuclei_templates" => "nuclei-templates.tar.gz",
        "feodo_tracker" => "feodo-recommended.txt",
        "spamhaus_drop" => "spamhaus-drop.txt",
        "owasp_crs" => "owasp-crs.tar.gz",
        "neo23x0_c2_iocs" => "neo23x0-c2-iocs.txt",
        "neo23x0_webshells" => "neo23x0-webshells.yar",
        _ => "custom-feed.dat",
    }
}

pub fn load_feed_sources(feeds_dir: &Path) -> Vec<FeedSourceConfig> {
    let path = feeds_dir.join("feeds.json");
    if let Ok(bytes) = fs::read(&path) {
        if let Ok(list) = serde_json::from_slice::<Vec<FeedSourceConfig>>(&bytes) {
            if !list.is_empty() {
                return list;
            }
        }
    }
    default_feed_sources()
}

pub fn save_feed_sources(feeds_dir: &Path, sources: &[FeedSourceConfig]) -> Result<(), String> {
    fs::create_dir_all(feeds_dir).map_err(|e| format!("create feeds_dir: {e}"))?;
    let data = serde_json::to_vec_pretty(sources).map_err(|e| format!("serialize feeds: {e}"))?;
    atomic_write(&feeds_dir.join("feeds.json.tmp"), &feeds_dir.join("feeds.json"), &data)
}

#[derive(Debug, Clone, Serialize)]
pub struct FeedSourceStatus {
    pub id: String,
    pub name: String,
    pub url: String,
    pub kind: String,
    pub enabled: bool,
    pub local_file: String,
    pub exists: bool,
    pub size_bytes: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub updated_at: Option<DateTime<Utc>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub etag: Option<String>,
}

pub fn list_feed_sources_status(feeds_dir: &Path) -> Vec<FeedSourceStatus> {
    let cache: EtagCache = fs::read(feeds_dir.join("etags.json"))
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default();
    load_feed_sources(feeds_dir)
        .into_iter()
        .map(|src| {
            let fname = feed_filename(&src.kind);
            let fpath = feeds_dir.join(fname);
            let (exists, size_bytes, updated_at) = match fs::metadata(&fpath) {
                Ok(m) => {
                    let ts = m.modified().ok().map(DateTime::<Utc>::from);
                    (true, m.len(), ts)
                }
                Err(_) => (false, 0, None),
            };
            let etag = cache.etags.get(&src.url).cloned();
            FeedSourceStatus {
                id: src.id,
                name: src.name,
                url: src.url,
                kind: src.kind,
                enabled: src.enabled,
                local_file: fpath.to_string_lossy().into_owned(),
                exists,
                size_bytes,
                updated_at,
                etag,
            }
        })
        .collect()
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct EtagCache {
    etags: FxHashMap<String, String>,
}

/// Pure Rust feed fetcher using `reqwest` (`rustls`) + `ETag` caching.
/// Downloads configured feeds (`feeds.json` or official defaults), compiles them through
/// `importer.rs`, applies `overrides.json` + FP Safety Gate, and publishes a signed/compressed
/// bundle into `bundle_dir`.
pub async fn fetch_and_publish_feeds(
    feeds_dir: &Path,
    bundle_dir: &Path,
    signing_key_hex: &str,
    canary_agents: Vec<String>,
    force: bool,
) -> Result<BundleManifest, String> {
    fs::create_dir_all(feeds_dir).map_err(|e| format!("create feeds_dir: {e}"))?;
    let etag_path = feeds_dir.join("etags.json");
    let mut cache: EtagCache = fs::read(&etag_path)
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default();

    let client = reqwest::Client::builder()
        .timeout(std::time::Duration::from_secs(120))
        .user_agent("obwg-attack-analyzer/2.0 (Pure Rust)")
        .build()
        .map_err(|e| format!("http client: {e}"))?;

    for src in load_feed_sources(feeds_dir) {
        if !src.enabled || src.url.trim().is_empty() {
            continue;
        }
        let dest = feeds_dir.join(feed_filename(&src.kind));
        let changed = download_with_etag(&client, src.url.trim(), &dest, &mut cache).await?;
        if !changed {
            continue;
        }
        match src.kind.as_str() {
            "et_open" => {
                let status = Command::new("tar")
                    .args([
                        "-xzf",
                        dest.to_str().unwrap_or_default(),
                        "-C",
                        feeds_dir.to_str().unwrap_or_default(),
                        "--strip-components=1",
                        "rules/emerging-exploit.rules",
                        "rules/emerging-web_specific_apps.rules",
                        "rules/emerging-web_server.rules",
                        "rules/emerging-scan.rules",
                        "rules/emerging-current_events.rules",
                    ])
                    .status()
                    .map_err(|e| format!("extract ET Open: {e}"))?;
                if !status.success() {
                    return Err("tar failed extracting ET Open rules".into());
                }
            }
            "nuclei_templates" => {
                let nuc_dir = feeds_dir.join("nuclei-templates");
                let _ = fs::remove_dir_all(&nuc_dir);
                fs::create_dir_all(&nuc_dir).map_err(|e| format!("create nuclei dir: {e}"))?;
                let status = Command::new("tar")
                    .args([
                        "-xzf",
                        dest.to_str().unwrap_or_default(),
                        "-C",
                        nuc_dir.to_str().unwrap_or_default(),
                        "--strip-components=1",
                        "--wildcards",
                        "nuclei-templates-main/http/cves/*",
                        "nuclei-templates-main/http/exposures/*",
                    ])
                    .status()
                    .map_err(|e| format!("extract Nuclei: {e}"))?;
                if !status.success() {
                    return Err("tar failed extracting Nuclei templates".into());
                }
            }
            "owasp_crs" => {
                let crs_dir = feeds_dir.join("owasp-crs");
                let _ = fs::remove_dir_all(&crs_dir);
                fs::create_dir_all(&crs_dir).map_err(|e| format!("create owasp-crs dir: {e}"))?;
                let status = Command::new("tar")
                    .args([
                        "-xzf",
                        dest.to_str().unwrap_or_default(),
                        "-C",
                        crs_dir.to_str().unwrap_or_default(),
                        "--strip-components=1",
                        "--wildcards",
                        "coreruleset-main/rules/*.data",
                    ])
                    .status()
                    .map_err(|e| format!("extract OWASP CRS: {e}"))?;
                if !status.success() {
                    return Err("tar failed extracting OWASP CRS data files".into());
                }
            }
            _ => {}
        }
    }

    if let Ok(eb) = serde_json::to_vec_pretty(&cache) {
        let _ = atomic_write(&feeds_dir.join("etags.json.tmp"), &etag_path, &eb);
    }

    let tmp_bundle = bundle_dir.join("bundle.staged.json");
    let _ = import_feeds_to_bundle(feeds_dir, &tmp_bundle)?;
    let staged_bytes = fs::read(&tmp_bundle).map_err(|e| format!("read staged bundle: {e}"))?;
    let _ = fs::remove_file(&tmp_bundle);
    let ext_rules: Vec<SignatureDef> =
        serde_json::from_slice(&staged_bytes).map_err(|e| format!("parse staged bundle: {e}"))?;

    let (manifest, _db) =
        publish_bundle(bundle_dir, ext_rules, signing_key_hex, canary_agents, force)?;
    Ok(manifest)
}

async fn download_with_etag(
    client: &reqwest::Client,
    url: &str,
    dest: &Path,
    cache: &mut EtagCache,
) -> Result<bool, String> {
    let mut req = client.get(url);
    if dest.exists() {
        if let Some(etag) = cache.etags.get(url) {
            req = req.header("If-None-Match", etag);
        }
    }
    let resp = req.send().await.map_err(|e| format!("fetch {url}: {e}"))?;
    if resp.status() == reqwest::StatusCode::NOT_MODIFIED {
        return Ok(false);
    }
    if !resp.status().is_success() {
        return Err(format!("fetch {url}: HTTP {}", resp.status()));
    }
    let new_etag = resp
        .headers()
        .get("etag")
        .and_then(|v| v.to_str().ok())
        .map(String::from);
    let bytes = resp.bytes().await.map_err(|e| format!("read body {url}: {e}"))?;
    let tmp = dest.with_extension("download.tmp");
    atomic_write(&tmp, dest, &bytes)?;
    if let Some(et) = new_etag {
        cache.etags.insert(url.to_string(), et);
    }
    Ok(true)
}
