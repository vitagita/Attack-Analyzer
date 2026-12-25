pub mod builtin;
pub mod bundle;
pub mod extra_feeds;
pub mod feed;
pub mod importer;
pub mod learning;

use aho_corasick::{AhoCorasick, AhoCorasickBuilder, AhoCorasickKind, MatchKind};
use axum::http::{HeaderMap, Method, Uri};
use regex_automata::meta::Regex as LinearRegex;
use rustc_hash::FxHashMap;
use serde::{Deserialize, Serialize};
use smallvec::SmallVec;
use std::ops::Range;
use std::sync::{Arc, RwLock};
use std::time::Instant;

pub type SigId = u32;

/// Target web-stack profile used for compile-time CVE family pruning (FR-013).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StackProfile {
    Generic,
    PhpCms,
    NodejsNextjs,
    AspnetIis,
    VpnEdge,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SigMode {
    InstantBan,
    Strike,
    Audit,
    Disabled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Low = 0,
    Medium = 1,
    High = 2,
    Critical = 3,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Confidence {
    Low = 0,
    Medium = 1,
    High = 2,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Surface {
    UriPath,
    Query,
    Headers,
    Body,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MatchedStage {
    ExactMethod,
    HeaderPresence,
    ExactPath,
    BackupExt,
    PathPrefix,
    UriMpm,
    QueryMpm,
    HeaderMpm,
    BodyMpm,
}

/// Bitmask for HTTP methods in the hot rule table (0 = any method).
pub fn method_bit(method: &Method) -> u16 {
    match *method {
        Method::GET => 1 << 0,
        Method::POST => 1 << 1,
        Method::PUT => 1 << 2,
        Method::DELETE => 1 << 3,
        Method::PATCH => 1 << 4,
        Method::HEAD => 1 << 5,
        Method::OPTIONS => 1 << 6,
        Method::CONNECT => 1 << 7,
        _ => 1 << 8,
    }
}

pub fn method_str_bit(name: &str) -> u16 {
    match name.to_ascii_uppercase().as_str() {
        "GET" => 1 << 0,
        "POST" => 1 << 1,
        "PUT" => 1 << 2,
        "DELETE" => 1 << 3,
        "PATCH" => 1 << 4,
        "HEAD" => 1 << 5,
        "OPTIONS" => 1 << 6,
        "CONNECT" => 1 << 7,
        _ => 1 << 8,
    }
}

/// Declarative signature definition (FR-001 / FR-002 subset for HTTP/CVE hot engine).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignatureDef {
    pub id: String,
    pub name: String,
    pub category: String,
    pub source: String,
    #[serde(default)]
    pub cve_ids: Vec<String>,
    #[serde(default)]
    pub in_cisa_kev: bool,
    pub severity: Severity,
    #[serde(default = "default_confidence")]
    pub confidence: Confidence,
    #[serde(default = "default_weight")]
    pub weight: u16,
    #[serde(default = "default_mode")]
    pub mode: SigMode,
    /// Empty means applies to all stack profiles.
    #[serde(default)]
    pub stack_profiles: Vec<StackProfile>,
    /// Empty means any HTTP method.
    #[serde(default)]
    pub methods: Vec<String>,
    /// Stage 1: O(1) exact method triggers (e.g. "CONNECT").
    #[serde(default)]
    pub exact_methods: Vec<String>,
    /// Stage 1: O(1) header presence triggers (lowercase header name).
    #[serde(default)]
    pub headers_present: Vec<String>,
    /// Stage 1: O(1) exact normalized path triggers.
    #[serde(default)]
    pub path_exact: Vec<String>,
    /// Stage 1: O(1) backup/sensitive double-extension suffixes (e.g. ".php.bak").
    #[serde(default)]
    pub backup_ext: Vec<String>,
    /// Stage 2: anchored path prefixes (e.g. "/graph/", "/boaform").
    #[serde(default)]
    pub path_prefix: Vec<String>,
    /// Stage 3: SIMD MPM literal anchors (>= 4 bytes enforced by Cost Gate).
    #[serde(default)]
    pub uri_anchors: Vec<String>,
    #[serde(default)]
    pub query_anchors: Vec<String>,
    #[serde(default)]
    pub header_anchors: Vec<String>,
    #[serde(default)]
    pub body_anchors: Vec<String>,
    /// Stage 4: optional linear-time regex verification run only on candidate hits.
    #[serde(default)]
    pub regex_verify: Option<String>,
    /// Stage 4: optional secondary required literal substring on the same request.
    #[serde(default)]
    pub require_also: Option<String>,
    /// Stage 4: path substrings that suppress this signature (e.g. "/src/", "/raw/").
    #[serde(default)]
    pub path_exclusions: Vec<String>,
    #[serde(default = "default_status_code")]
    pub status_code: u16,
    #[serde(default = "default_content_type")]
    pub content_type: String,
    #[serde(default)]
    pub decoy_body: String,
}

fn default_confidence() -> Confidence {
    Confidence::High
}
fn default_weight() -> u16 {
    5
}
fn default_mode() -> SigMode {
    SigMode::InstantBan
}
fn default_status_code() -> u16 {
    403
}
fn default_content_type() -> String {
    "text/plain; charset=utf-8".into()
}

/// Cold metadata kept completely outside the hot matching path (FR-015).
#[derive(Debug, Clone)]
pub struct ColdMeta {
    pub id: String,
    pub name: String,
    pub category: String,
    pub source: String,
    pub cve_ids: Vec<String>,
    pub in_cisa_kev: bool,
    pub severity: Severity,
    pub status_code: u16,
    pub content_type: String,
    pub decoy_body: Vec<u8>,
}

/// Compact hot rule record indexed by `SigId` (`u32`).
#[derive(Debug, Clone)]
struct HotRule {
    priority_key: u64,
    mode: SigMode,
    method_mask: u16,
    excl_range: Range<u32>,
    require_also_idx: Option<u32>,
    regex_idx: Option<u32>,
}

/// Compilation telemetry including Cost Gate quarantine counters (FR-018).
#[derive(Debug, Clone, Default, Serialize)]
pub struct CompileStats {
    pub total_input: usize,
    pub active_rules: usize,
    pub pruned_by_profile: usize,
    pub disabled_rules: usize,
    pub quarantined_short_anchor: usize,
    pub quarantined_bad_regex: usize,
    pub unique_uri_anchors: usize,
    pub unique_query_anchors: usize,
    pub unique_header_anchors: usize,
    pub unique_body_anchors: usize,
    pub unique_prefixes: usize,
    pub exact_paths: usize,
    pub compile_ms: u64,
}

#[derive(Debug, Clone, Serialize)]
pub struct SigRuleSummary {
    pub id: String,
    pub name: String,
    pub category: String,
    pub source: String,
    pub cve_ids: Vec<String>,
    pub in_cisa_kev: bool,
    pub severity: Severity,
    pub mode: SigMode,
    pub status_code: u16,
}

/// Returned match result with cold metadata resolved only on a real hit.
#[derive(Debug, Clone)]
pub struct MatchResult<'a> {
    pub sig_id: SigId,
    pub priority_key: u64,
    pub mode: SigMode,
    pub stage: MatchedStage,
    pub meta: &'a ColdMeta,
}

/// Reusable zero-allocation scratch buffers for request normalization (FR-015).
#[derive(Default)]
pub struct NormalizeScratch {
    path_lower: Vec<u8>,
    path_decoded: Vec<u8>,
    query_lower: Vec<u8>,
    query_decoded: Vec<u8>,
    body_lower: Vec<u8>,
    hdr_lower: Vec<u8>,
    /// Candidate bitmap / dedup stamps would go here; SmallVec keeps 0 heap allocs on typical hits.
    best: Option<(u64, SigId, MatchedStage)>,
}

impl NormalizeScratch {
    pub fn with_capacity(path_cap: usize, query_cap: usize) -> Self {
        Self {
            path_lower: Vec::with_capacity(path_cap),
            path_decoded: Vec::with_capacity(path_cap),
            query_lower: Vec::with_capacity(query_cap),
            query_decoded: Vec::with_capacity(query_cap),
            body_lower: Vec::with_capacity(2048),
            hdr_lower: Vec::with_capacity(512),
            best: None,
        }
    }

    #[inline]
    fn reset_best(&mut self) {
        self.best = None;
    }
}

/// Packed 64-bit priority key: single integer compare selects winner (Stage 5).
#[inline]
pub fn packed_priority_key(
    in_cisa_kev: bool,
    severity: Severity,
    confidence: Confidence,
    weight: u16,
    sig_id: SigId,
) -> u64 {
    ((in_cisa_kev as u64) << 63)
        | ((severity as u64) << 60)
        | ((confidence as u64) << 57)
        | ((weight as u64) << 40)
        | (sig_id as u64)
}

#[inline]
fn lower_into<'a>(input: &'a [u8], buf: &'a mut Vec<u8>) -> &'a [u8] {
    if !input.iter().any(|b| b.is_ascii_uppercase()) {
        return input;
    }
    buf.clear();
    buf.extend(input.iter().map(|b| b.to_ascii_lowercase()));
    buf.as_slice()
}

#[inline]
fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn percent_decode_once(input: &[u8], out: &mut Vec<u8>) -> bool {
    out.clear();
    let mut i = 0;
    let mut changed = false;
    while i < input.len() {
        if input[i] == b'%' && i + 2 < input.len() {
            if let (Some(h), Some(l)) = (hex_val(input[i + 1]), hex_val(input[i + 2])) {
                let b = (h << 4) | l;
                out.push(b.to_ascii_lowercase());
                i += 3;
                changed = true;
                continue;
            }
        }
        out.push(input[i].to_ascii_lowercase());
        i += 1;
    }
    changed
}

/// Fast SIMD `memchr` check: decodes up to 2 passes ONLY if `%` actually exists!
#[inline]
fn decode_twice_if_needed<'a>(lower: &'a [u8], buf: &'a mut Vec<u8>) -> Option<&'a [u8]> {
    if memchr::memchr(b'%', lower).is_none() {
        return None;
    }
    let changed1 = percent_decode_once(lower, buf);
    if !changed1 {
        return None;
    }
    if memchr::memchr(b'%', buf).is_some() {
        let pass1 = buf.clone();
        if percent_decode_once(&pass1, buf) {
            return Some(buf.as_slice());
        }
    }
    Some(buf.as_slice())
}

struct MpmIndex {
    ac: AhoCorasick,
    /// Maps Aho-Corasick pattern index -> list of SigIds sharing that deduplicated anchor.
    targets: Vec<SmallVec<[SigId; 2]>>,
}

impl MpmIndex {
    fn build(mut map: FxHashMap<Vec<u8>, SmallVec<[SigId; 2]>>, prefer_dfa: bool) -> Option<Self> {
        if map.is_empty() {
            return None;
        }
        let mut patterns: Vec<Vec<u8>> = Vec::with_capacity(map.len());
        let mut targets: Vec<SmallVec<[SigId; 2]>> = Vec::with_capacity(map.len());
        for (pat, sigs) in map.drain() {
            patterns.push(pat);
            targets.push(sigs);
        }
        let mut builder = AhoCorasickBuilder::new();
        // Inputs are already ASCII-lowercased on demand -> case-sensitive automaton is smaller & faster!
        // LeftmostLongest ensures specific CVE anchors (e.g. "/graph/%2e%2e/v1/management/")
        // are never shadowed by shorter overlapping generic anchors (e.g. "%2e%2e").
        builder
            .ascii_case_insensitive(false)
            .match_kind(MatchKind::LeftmostLongest);
        if prefer_dfa && patterns.len() <= 8_000 {
            builder.kind(Some(AhoCorasickKind::DFA));
        } else {
            builder.kind(Some(AhoCorasickKind::ContiguousNFA));
        }
        let ac = match builder.build(&patterns) {
            Ok(a) => a,
            Err(_) => AhoCorasickBuilder::new()
                .ascii_case_insensitive(false)
                .kind(Some(AhoCorasickKind::NoncontiguousNFA))
                .build(&patterns)
                .ok()?,
        };
        Some(Self { ac, targets })
    }
}

/// Immutable compiled signature database (Stages 0–5, zero lock during matching).
pub struct CompiledSignatureDb {
    pub profile: StackProfile,
    pub stats: CompileStats,
    pub max_inspect_body_bytes: usize,
    // Hot tables
    hot_rules: Vec<HotRule>,
    exclusions_pool: Vec<Box<[u8]>>,
    require_also_pool: Vec<Box<[u8]>>,
    regex_pool: Vec<LinearRegex>,
    // Stage 1: O(1) maps
    exact_methods: FxHashMap<u16, SmallVec<[SigId; 2]>>,
    headers_present: FxHashMap<Box<[u8]>, SmallVec<[SigId; 2]>>,
    exact_paths: FxHashMap<Box<[u8]>, SmallVec<[SigId; 2]>>,
    backup_exts: FxHashMap<Box<[u8]>, SmallVec<[SigId; 2]>>,
    min_backup_ext_len: usize,
    // Stage 2: prefix trie via anchored Aho-Corasick
    prefix_index: Option<MpmIndex>,
    // Stage 3: Single-pass SIMD MPM per surface
    uri_mpm: Option<MpmIndex>,
    query_mpm: Option<MpmIndex>,
    header_mpm: Option<MpmIndex>,
    body_mpm: Option<MpmIndex>,
    // Cold metadata (NEVER accessed on clean requests!)
    cold_meta: Vec<ColdMeta>,
}

const MIN_ANCHOR_LEN: usize = 4;

impl CompiledSignatureDb {
    /// Compiles a declarative signature list into an immutable hot/cold index.
    pub fn compile(defs: &[SignatureDef], profile: StackProfile) -> Self {
        let start = Instant::now();
        let mut stats = CompileStats {
            total_input: defs.len(),
            ..Default::default()
        };

        let mut hot_rules: Vec<HotRule> = Vec::with_capacity(defs.len());
        let mut cold_meta: Vec<ColdMeta> = Vec::with_capacity(defs.len());
        let mut exclusions_pool: Vec<Box<[u8]>> = Vec::new();
        let mut require_also_pool: Vec<Box<[u8]>> = Vec::new();
        let mut regex_pool: Vec<LinearRegex> = Vec::new();

        let mut exact_methods: FxHashMap<u16, SmallVec<[SigId; 2]>> = FxHashMap::default();
        let mut headers_present: FxHashMap<Box<[u8]>, SmallVec<[SigId; 2]>> = FxHashMap::default();
        let mut exact_paths: FxHashMap<Box<[u8]>, SmallVec<[SigId; 2]>> = FxHashMap::default();
        let mut backup_exts: FxHashMap<Box<[u8]>, SmallVec<[SigId; 2]>> = FxHashMap::default();
        let mut min_backup_ext_len = usize::MAX;

        let mut prefix_map: FxHashMap<Vec<u8>, SmallVec<[SigId; 2]>> = FxHashMap::default();
        let mut uri_map: FxHashMap<Vec<u8>, SmallVec<[SigId; 2]>> = FxHashMap::default();
        let mut query_map: FxHashMap<Vec<u8>, SmallVec<[SigId; 2]>> = FxHashMap::default();
        let mut header_map: FxHashMap<Vec<u8>, SmallVec<[SigId; 2]>> = FxHashMap::default();
        let mut body_map: FxHashMap<Vec<u8>, SmallVec<[SigId; 2]>> = FxHashMap::default();

        for def in defs {
            if def.mode == SigMode::Disabled {
                stats.disabled_rules += 1;
                continue;
            }
            // FR-013: Compile-time stack_profile pruning
            if profile != StackProfile::Generic
                && !def.stack_profiles.is_empty()
                && !def.stack_profiles.contains(&profile)
            {
                stats.pruned_by_profile += 1;
                continue;
            }

            // Optional Stage 4 linear regex validation (ReDoS-free guarantee)
            let regex_idx = if let Some(ref pat) = def.regex_verify {
                match LinearRegex::new(pat) {
                    Ok(re) => {
                        let idx = regex_pool.len() as u32;
                        regex_pool.push(re);
                        Some(idx)
                    }
                    Err(_) => {
                        stats.quarantined_bad_regex += 1;
                        continue;
                    }
                }
            } else {
                None
            };

            // FR-018: Compile-Time Cost Gate — check whether this rule has at least one fast trigger
            let has_stage1_or_2 = !def.exact_methods.is_empty()
                || !def.headers_present.is_empty()
                || !def.path_exact.is_empty()
                || !def.backup_ext.is_empty()
                || !def.path_prefix.is_empty();

            let valid_anchor = |a: &str| a.len() >= MIN_ANCHOR_LEN;
            let has_valid_mpm = def.uri_anchors.iter().any(|s| valid_anchor(s))
                || def.query_anchors.iter().any(|s| valid_anchor(s))
                || def.header_anchors.iter().any(|s| valid_anchor(s))
                || def.body_anchors.iter().any(|s| valid_anchor(s));

            if !has_stage1_or_2 && !has_valid_mpm {
                stats.quarantined_short_anchor += 1;
                continue;
            }

            let sig_id = hot_rules.len() as SigId;
            let mut method_mask = 0u16;
            for m in &def.methods {
                method_mask |= method_str_bit(m);
            }

            let excl_start = exclusions_pool.len() as u32;
            for ex in &def.path_exclusions {
                exclusions_pool.push(ex.to_ascii_lowercase().into_bytes().into_boxed_slice());
            }
            let excl_end = exclusions_pool.len() as u32;

            let require_also_idx = def.require_also.as_ref().map(|s| {
                let idx = require_also_pool.len() as u32;
                require_also_pool.push(s.to_ascii_lowercase().into_bytes().into_boxed_slice());
                idx
            });

            let priority_key = packed_priority_key(
                def.in_cisa_kev,
                def.severity,
                def.confidence,
                def.weight,
                sig_id,
            );

            hot_rules.push(HotRule {
                priority_key,
                mode: def.mode,
                method_mask,
                excl_range: excl_start..excl_end,
                require_also_idx,
                regex_idx,
            });

            cold_meta.push(ColdMeta {
                id: def.id.clone(),
                name: def.name.clone(),
                category: def.category.clone(),
                source: def.source.clone(),
                cve_ids: def.cve_ids.clone(),
                in_cisa_kev: def.in_cisa_kev,
                severity: def.severity,
                status_code: def.status_code,
                content_type: def.content_type.clone(),
                decoy_body: def.decoy_body.as_bytes().to_vec(),
            });

            // Populate Stage 1 maps
            for m in &def.exact_methods {
                exact_methods
                    .entry(method_str_bit(m))
                    .or_default()
                    .push(sig_id);
            }
            for h in &def.headers_present {
                headers_present
                    .entry(h.to_ascii_lowercase().into_bytes().into_boxed_slice())
                    .or_default()
                    .push(sig_id);
            }
            for p in &def.path_exact {
                exact_paths
                    .entry(p.to_ascii_lowercase().into_bytes().into_boxed_slice())
                    .or_default()
                    .push(sig_id);
            }
            for ext in &def.backup_ext {
                let low = ext.to_ascii_lowercase().into_bytes();
                if low.len() < min_backup_ext_len {
                    min_backup_ext_len = low.len();
                }
                backup_exts
                    .entry(low.into_boxed_slice())
                    .or_default()
                    .push(sig_id);
            }

            // Populate Stage 2 prefix map
            for p in &def.path_prefix {
                prefix_map
                    .entry(p.to_ascii_lowercase().into_bytes())
                    .or_default()
                    .push(sig_id);
            }

            // Populate Stage 3 deduplicated MPM anchor maps (skipping anchors < 4 bytes)
            for a in &def.uri_anchors {
                if valid_anchor(a) {
                    uri_map
                        .entry(a.to_ascii_lowercase().into_bytes())
                        .or_default()
                        .push(sig_id);
                }
            }
            for a in &def.query_anchors {
                if valid_anchor(a) {
                    query_map
                        .entry(a.to_ascii_lowercase().into_bytes())
                        .or_default()
                        .push(sig_id);
                }
            }
            for a in &def.header_anchors {
                if valid_anchor(a) {
                    header_map
                        .entry(a.to_ascii_lowercase().into_bytes())
                        .or_default()
                        .push(sig_id);
                }
            }
            for a in &def.body_anchors {
                if valid_anchor(a) {
                    body_map
                        .entry(a.to_ascii_lowercase().into_bytes())
                        .or_default()
                        .push(sig_id);
                }
            }
        }

        stats.active_rules = hot_rules.len();
        stats.exact_paths = exact_paths.len();
        stats.unique_prefixes = prefix_map.len();
        stats.unique_uri_anchors = uri_map.len();
        stats.unique_query_anchors = query_map.len();
        stats.unique_header_anchors = header_map.len();
        stats.unique_body_anchors = body_map.len();

        let prefix_index = MpmIndex::build(prefix_map, true);
        let uri_mpm = MpmIndex::build(uri_map, true);
        let query_mpm = MpmIndex::build(query_map, true);
        let header_mpm = MpmIndex::build(header_map, true);
        let body_mpm = MpmIndex::build(body_map, false);

        stats.compile_ms = start.elapsed().as_millis() as u64;

        Self {
            profile,
            stats,
            max_inspect_body_bytes: 64 * 1024,
            hot_rules,
            exclusions_pool,
            require_also_pool,
            regex_pool,
            exact_methods,
            headers_present,
            exact_paths,
            backup_exts,
            min_backup_ext_len,
            prefix_index,
            uri_mpm,
            query_mpm,
            header_mpm,
            body_mpm,
            cold_meta,
        }
    }

    pub fn active_count(&self) -> usize {
        self.hot_rules.len()
    }

    pub fn list_summaries(&self) -> Vec<SigRuleSummary> {
        self.cold_meta
            .iter()
            .enumerate()
            .map(|(i, m)| SigRuleSummary {
                id: m.id.clone(),
                name: m.name.clone(),
                category: m.category.clone(),
                source: m.source.clone(),
                cve_ids: m.cve_ids.clone(),
                in_cisa_kev: m.in_cisa_kev,
                severity: m.severity,
                mode: self.hot_rules[i].mode,
                status_code: m.status_code,
            })
            .collect()
    }

    pub fn list_summaries_filtered(
        &self,
        q: &str,
        source: &str,
        limit: usize,
    ) -> (usize, Vec<SigRuleSummary>) {
        let ql = q.trim().to_ascii_lowercase();
        let src = source.trim().to_ascii_lowercase();
        let mut total = 0usize;
        let mut out = Vec::with_capacity(limit.min(500));
        for (i, m) in self.cold_meta.iter().enumerate() {
            if !src.is_empty() && m.source.to_ascii_lowercase() != src {
                continue;
            }
            if !ql.is_empty() {
                let hit = m.id.to_ascii_lowercase().contains(&ql)
                    || m.name.to_ascii_lowercase().contains(&ql)
                    || m.category.to_ascii_lowercase().contains(&ql)
                    || m.cve_ids.iter().any(|c| c.to_ascii_lowercase().contains(&ql));
                if !hit {
                    continue;
                }
            }
            total += 1;
            if out.len() < limit {
                out.push(SigRuleSummary {
                    id: m.id.clone(),
                    name: m.name.clone(),
                    category: m.category.clone(),
                    source: m.source.clone(),
                    cve_ids: m.cve_ids.clone(),
                    in_cisa_kev: m.in_cisa_kev,
                    severity: m.severity,
                    mode: self.hot_rules[i].mode,
                    status_code: m.status_code,
                });
            }
        }
        (total, out)
    }

    #[inline]
    fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
        memchr::memmem::find(haystack, needle).is_some()
    }

    /// Stage 4: verify candidate `SigId` against method mask, exclusions, secondary literal, and linear regex.
    #[inline]
    fn consider_candidate(
        &self,
        sig_id: SigId,
        stage: MatchedStage,
        m_bit: u16,
        path_lower: &[u8],
        full_haystack: &[u8],
        regex_haystack: &[u8],
        best: &mut Option<(u64, SigId, MatchedStage)>,
    ) {
        let rule = &self.hot_rules[sig_id as usize];
        // Fast reject if already beaten by a higher-priority hit!
        if let Some((best_prio, _, _)) = *best {
            if rule.priority_key <= best_prio {
                return;
            }
        }
        if rule.method_mask != 0 && (rule.method_mask & m_bit) == 0 {
            return;
        }
        if !rule.excl_range.is_empty() {
            for idx in rule.excl_range.start..rule.excl_range.end {
                if Self::contains_subslice(path_lower, &self.exclusions_pool[idx as usize]) {
                    return;
                }
            }
        }
        if let Some(req_idx) = rule.require_also_idx {
            let needle = &self.require_also_pool[req_idx as usize];
            if !Self::contains_subslice(full_haystack, needle) {
                return;
            }
        }
        if let Some(re_idx) = rule.regex_idx {
            if !self.regex_pool[re_idx as usize].is_match(regex_haystack) {
                return;
            }
        }
        *best = Some((rule.priority_key, sig_id, stage));
    }

    #[inline]
    fn scan_mpm(
        &self,
        index: &MpmIndex,
        input: &[u8],
        stage: MatchedStage,
        m_bit: u16,
        path_lower: &[u8],
        secondary_haystack: &[u8],
        best: &mut Option<(u64, SigId, MatchedStage)>,
    ) {
        for mat in index.ac.find_iter(input) {
            let sigs = &index.targets[mat.pattern().as_usize()];
            for &sig_id in sigs {
                self.consider_candidate(
                    sig_id,
                    stage,
                    m_bit,
                    path_lower,
                    secondary_haystack,
                    input,
                    best,
                );
            }
        }
    }

    /// Ultra-fast Stage 0–5 HTTP request inspection.
    /// Zero heap allocations on clean requests after `scratch` warmup!
    pub fn inspect_http(
        &self,
        method: &Method,
        uri: &Uri,
        headers: &HeaderMap,
        body: &[u8],
        scratch: &mut NormalizeScratch,
    ) -> Option<MatchResult<'_>> {
        self.inspect_raw(
            method,
            uri.path().as_bytes(),
            uri.query().unwrap_or("").as_bytes(),
            headers,
            body,
            scratch,
        )
    }

    /// Direct byte-slice inspection entry point (usable by Nginx mirror / Unix socket / benchmarks).
    pub fn inspect_raw(
        &self,
        method: &Method,
        raw_path: &[u8],
        raw_query: &[u8],
        headers: &HeaderMap,
        body: &[u8],
        scratch: &mut NormalizeScratch,
    ) -> Option<MatchResult<'_>> {
        scratch.reset_best();
        let m_bit = method_bit(method);

        // Normalize path/query (zero-copy when already lowercase, double-decode only if '%' present via memchr)
        let path_low = lower_into(raw_path, &mut scratch.path_lower);
        let path_dec = decode_twice_if_needed(path_low, &mut scratch.path_decoded);
        let query_low = if raw_query.is_empty() {
            &[][..]
        } else {
            lower_into(raw_query, &mut scratch.query_lower)
        };
        let query_dec = if query_low.is_empty() {
            None
        } else {
            decode_twice_if_needed(query_low, &mut scratch.query_decoded)
        };

        let check_path = path_dec.unwrap_or(path_low);
        let check_query = query_dec.unwrap_or(query_low);

        let best = &mut scratch.best;

        // Stage 1a: O(1) suspicious HTTP method (e.g. CONNECT)
        if let Some(sigs) = self.exact_methods.get(&m_bit) {
            for &sig_id in sigs {
                self.consider_candidate(
                    sig_id,
                    MatchedStage::ExactMethod,
                    m_bit,
                    path_low,
                    check_query,
                    path_low,
                    best,
                );
            }
        }

        // Stage 1b: O(1) suspicious header presence (e.g. Next-Action, X-Middleware-Subrequest)
        if !headers.is_empty() && !self.headers_present.is_empty() {
            for (hname, sigs) in &self.headers_present {
                if let Ok(key) = std::str::from_utf8(hname) {
                    if let Some(val) = headers.get(key) {
                        if !val.is_empty() {
                            for &sig_id in sigs {
                                self.consider_candidate(
                                    sig_id,
                                    MatchedStage::HeaderPresence,
                                    m_bit,
                                    path_low,
                                    check_query,
                                    val.as_bytes(),
                                    best,
                                );
                            }
                        }
                    }
                }
            }
        }

        // Stage 1c: O(1) exact path match
        if let Some(sigs) = self.exact_paths.get(check_path) {
            for &sig_id in sigs {
                self.consider_candidate(
                    sig_id,
                    MatchedStage::ExactPath,
                    m_bit,
                    check_path,
                    check_query,
                    check_path,
                    best,
                );
            }
        }

        // Stage 1d: O(1) backup/double-extension check (e.g. .php.bak, .php.inc, .php~)
        if !self.backup_exts.is_empty() && check_path.len() >= self.min_backup_ext_len {
            if let Some(pos) = memchr::memrchr(b'.', check_path) {
                let tail = &check_path[pos..];
                if let Some(sigs) = self.backup_exts.get(tail) {
                    for &sig_id in sigs {
                        self.consider_candidate(
                            sig_id,
                            MatchedStage::BackupExt,
                            m_bit,
                            check_path,
                            check_query,
                            check_path,
                            best,
                        );
                    }
                }
                // Check double extension like ".php.bak" / ".php.inc"
                if pos > 0 {
                    if let Some(prev_dot) = memchr::memrchr(b'.', &check_path[..pos]) {
                        let dbl = &check_path[prev_dot..];
                        if let Some(sigs) = self.backup_exts.get(dbl) {
                            for &sig_id in sigs {
                                self.consider_candidate(
                                    sig_id,
                                    MatchedStage::BackupExt,
                                    m_bit,
                                    check_path,
                                    check_query,
                                    check_path,
                                    best,
                                );
                            }
                        }
                    }
                }
            }
        }

        // Stage 2: Anchored prefix buckets (path starts with prefix followed by end or '/')
        if let Some(ref idx) = self.prefix_index {
            for mat in idx.ac.find_iter(check_path) {
                if mat.start() == 0 {
                    let end = mat.end();
                    let next = check_path.get(end).copied();
                    if next.is_none()
                        || next == Some(b'/')
                        || next == Some(b'.')
                        || next == Some(b'?')
                        || check_path[end - 1] == b'/'
                    {
                        for &sig_id in &idx.targets[mat.pattern().as_usize()] {
                            self.consider_candidate(
                                sig_id,
                                MatchedStage::PathPrefix,
                                m_bit,
                                check_path,
                                check_query,
                                check_path,
                                best,
                            );
                        }
                    }
                }
            }
        }

        // Stage 3a: Single-pass SIMD MPM on URI path (raw lowercase + decoded if '%')
        if let Some(ref idx) = self.uri_mpm {
            self.scan_mpm(
                idx,
                path_low,
                MatchedStage::UriMpm,
                m_bit,
                path_low,
                check_query,
                best,
            );
            if let Some(dec) = path_dec {
                self.scan_mpm(
                    idx,
                    dec,
                    MatchedStage::UriMpm,
                    m_bit,
                    dec,
                    check_query,
                    best,
                );
            }
        }

        // Stage 3b: Single-pass SIMD MPM on query string
        if !query_low.is_empty() {
            if let Some(ref idx) = self.query_mpm {
                self.scan_mpm(
                    idx,
                    query_low,
                    MatchedStage::QueryMpm,
                    m_bit,
                    check_path,
                    check_query,
                    best,
                );
                if let Some(dec) = query_dec {
                    self.scan_mpm(
                        idx,
                        dec,
                        MatchedStage::QueryMpm,
                        m_bit,
                        check_path,
                        dec,
                        best,
                    );
                }
            }
        }

        // Stage 3c: Single-pass SIMD MPM on high-signal headers
        if !headers.is_empty() {
            if let Some(ref idx) = self.header_mpm {
                for name in [
                    "user-agent",
                    "referer",
                    "x-api-version",
                    "x-forwarded-host",
                    "x-middleware-subrequest",
                ] {
                    if let Some(val) = headers.get(name) {
                        let hv = lower_into(val.as_bytes(), &mut scratch.hdr_lower);
                        self.scan_mpm(
                            idx,
                            hv,
                            MatchedStage::HeaderMpm,
                            m_bit,
                            check_path,
                            check_query,
                            best,
                        );
                    }
                }
            }
        }

        // Stage 3d: Single-pass SIMD MPM on request body (bounded by max_inspect_body_bytes)
        if !body.is_empty() {
            if let Some(ref idx) = self.body_mpm {
                let slice = &body[..body.len().min(self.max_inspect_body_bytes)];
                let bv = lower_into(slice, &mut scratch.body_lower);
                self.scan_mpm(
                    idx,
                    bv,
                    MatchedStage::BodyMpm,
                    m_bit,
                    check_path,
                    check_query,
                    best,
                );
            }
        }

        // Stage 5: Cold metadata lookup happens ONLY on a match!
        let (priority_key, sig_id, stage) = scratch.best?;
        Some(MatchResult {
            sig_id,
            priority_key,
            mode: self.hot_rules[sig_id as usize].mode,
            stage,
            meta: &self.cold_meta[sig_id as usize],
        })
    }
}

/// Thread-safe hot-reloadable handle (`swap()` replaces DB atomically with zero matching stall).
#[derive(Clone)]
pub struct SignatureDbHandle {
    inner: Arc<RwLock<Arc<CompiledSignatureDb>>>,
}

impl SignatureDbHandle {
    pub fn new(db: CompiledSignatureDb) -> Self {
        Self {
            inner: Arc::new(RwLock::new(Arc::new(db))),
        }
    }

    #[inline]
    pub fn load(&self) -> Arc<CompiledSignatureDb> {
        self.inner.read().expect("sigdb rwlock").clone()
    }

    pub fn swap(&self, new_db: CompiledSignatureDb) {
        let mut guard = self.inner.write().expect("sigdb rwlock");
        *guard = Arc::new(new_db);
    }
}
