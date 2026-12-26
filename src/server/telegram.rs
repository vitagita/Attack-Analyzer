use chrono::{DateTime, Utc};
use reqwest::Client;
use serde_json::json;
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, oneshot};
use tracing::{info, warn};

use crate::analyzer::{Engine, Event, NotifyMode};
use crate::cluster::ClusterState;
use crate::store::StateStore;

const MAX_DIGEST_BUCKETS: usize = 128;
const MAX_BUCKET_IPS: usize = 256;
const MAX_DIGEST_GROUPS_DISPLAYED: usize = 12;

fn redact_token(msg: &str, token: &str) -> String {
    let t = token.trim();
    if t.is_empty() {
        return msg.to_string();
    }
    msg.replace(t, "<REDACTED>")
}

fn truncate_chars(s: &str, max_chars: usize) -> String {
    let mut chars = s.chars();
    let out: String = chars.by_ref().take(max_chars).collect();
    if chars.next().is_some() {
        format!("{out}…")
    } else {
        out
    }
}

pub const DEFAULT_TELEGRAM_API_BASE: &str = "https://api.telegram.org";

pub fn normalize_telegram_api_base(raw: &str) -> String {
    let s = raw.trim().trim_end_matches('/');
    if s.is_empty() {
        DEFAULT_TELEGRAM_API_BASE.to_string()
    } else {
        s.to_string()
    }
}

/// Shared handle exposed to HTTP handlers for digest queue observability and manual flush.
pub struct TelegramWorkerHandle {
    pending_events: AtomicU64,
    pending_buckets: AtomicU64,
    last_flush_at: RwLock<Option<DateTime<Utc>>>,
    flush_tx: mpsc::Sender<oneshot::Sender<DigestFlushResult>>,
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct DigestFlushResult {
    pub sent: bool,
    pub events: u64,
    pub buckets: u64,
    pub via: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

impl TelegramWorkerHandle {
    pub fn pending_events(&self) -> u64 {
        self.pending_events.load(Ordering::Relaxed)
    }

    pub fn pending_buckets(&self) -> u64 {
        self.pending_buckets.load(Ordering::Relaxed)
    }

    pub fn last_flush_at(&self) -> Option<DateTime<Utc>> {
        *self.last_flush_at.read().unwrap()
    }

    pub async fn flush_now(&self) -> DigestFlushResult {
        let (tx, rx) = oneshot::channel();
        if self.flush_tx.send(tx).await.is_err() {
            return DigestFlushResult {
                sent: false,
                events: 0,
                buckets: 0,
                via: "unavailable".into(),
                error: Some("Telegram worker is not running".into()),
            };
        }
        rx.await.unwrap_or_else(|_| DigestFlushResult {
            sent: false,
            events: 0,
            buckets: 0,
            via: "unavailable".into(),
            error: Some("Telegram worker dropped flush response".into()),
        })
    }
}

#[derive(Debug, Clone)]
struct DigestBucket {
    severity: String,
    category: String,
    count: u64,
    auto_blocked: u64,
    layers: HashSet<String>,
    ip_counts: HashMap<String, u64>,
    overflow_ips: u64,
    sample_detail: String,
}

/// Bounded in-memory aggregator that groups noisy alerts (e.g. port/QUIC scanners)
/// by `(severity, category)` and summarizes repeat `dropped_by_nft` hits until the digest interval elapses.
#[derive(Debug, Default)]
pub struct DigestAccumulator {
    buckets: HashMap<(String, String), DigestBucket>,
    total_events: u64,
    overflow_events: u64,
    dropped_events: u64,
    dropped_ips: HashMap<String, u64>,
    dropped_overflow_ips: u64,
    dropped_categories: HashMap<String, u64>,
}

impl DigestAccumulator {
    pub fn push(&mut self, ev: &Event) {
        self.total_events = self.total_events.saturating_add(1);
        let cat = if ev.category.trim().is_empty() {
            "unknown".to_string()
        } else {
            ev.category.trim().to_string()
        };

        if ev.action == "dropped_by_nft" {
            self.dropped_events = self.dropped_events.saturating_add(1);
            if let Some(c) = self.dropped_categories.get_mut(&cat) {
                *c = c.saturating_add(1);
            } else if self.dropped_categories.len() < 32 {
                self.dropped_categories.insert(cat, 1);
            }
            let ip = ev.source_ip.trim();
            if !ip.is_empty() {
                if let Some(c) = self.dropped_ips.get_mut(ip) {
                    *c = c.saturating_add(1);
                } else if self.dropped_ips.len() < MAX_BUCKET_IPS {
                    self.dropped_ips.insert(ip.to_string(), 1);
                } else {
                    self.dropped_overflow_ips = self.dropped_overflow_ips.saturating_add(1);
                }
            }
            return;
        }

        let sev = ev.severity.to_ascii_lowercase();
        let key = (sev.clone(), cat.clone());

        if !self.buckets.contains_key(&key) && self.buckets.len() >= MAX_DIGEST_BUCKETS {
            self.overflow_events = self.overflow_events.saturating_add(1);
            return;
        }

        let bucket = self.buckets.entry(key).or_insert_with(|| DigestBucket {
            severity: sev,
            category: cat,
            count: 0,
            auto_blocked: 0,
            layers: HashSet::new(),
            ip_counts: HashMap::new(),
            overflow_ips: 0,
            sample_detail: truncate_chars(&ev.details, 100),
        });
        bucket.count = bucket.count.saturating_add(1);
        if ev.action.contains("auto_blocked_ip") {
            bucket.auto_blocked = bucket.auto_blocked.saturating_add(1);
        }
        if !ev.layer.trim().is_empty() && bucket.layers.len() < 6 {
            bucket.layers.insert(ev.layer.trim().to_string());
        }
        let ip = ev.source_ip.trim();
        if !ip.is_empty() {
            if let Some(c) = bucket.ip_counts.get_mut(ip) {
                *c = c.saturating_add(1);
            } else if bucket.ip_counts.len() < MAX_BUCKET_IPS {
                bucket.ip_counts.insert(ip.to_string(), 1);
            } else {
                bucket.overflow_ips = bucket.overflow_ips.saturating_add(1);
            }
        }
    }

    pub fn is_empty(&self) -> bool {
        self.total_events == 0
    }

    pub fn total_events(&self) -> u64 {
        self.total_events
    }

    pub fn bucket_count(&self) -> u64 {
        self.buckets.len() as u64 + u64::from(self.dropped_events > 0)
    }

    /// Formats a compact Russian Markdown summary and clears the accumulator.
    pub fn drain_formatted(&mut self, interval_minutes: u64) -> Option<(String, u64, u64)> {
        if self.total_events == 0 {
            return None;
        }
        let total = self.total_events;
        let dropped_total = self.dropped_events;
        let bucket_count = self.buckets.len() as u64 + u64::from(dropped_total > 0);
        let overflow = self.overflow_events;
        let mut items: Vec<DigestBucket> = self.buckets.drain().map(|(_, b)| b).collect();
        let dropped_ips = std::mem::take(&mut self.dropped_ips);
        let dropped_overflow_ips = self.dropped_overflow_ips;
        let dropped_cats = std::mem::take(&mut self.dropped_categories);
        self.total_events = 0;
        self.overflow_events = 0;
        self.dropped_events = 0;
        self.dropped_overflow_ips = 0;

        items.sort_by(|a, b| {
            severity_rank(&b.severity)
                .cmp(&severity_rank(&a.severity))
                .then_with(|| b.count.cmp(&a.count))
                .then_with(|| a.category.cmp(&b.category))
        });

        let total_auto_bans: u64 = items.iter().map(|b| b.auto_blocked).sum();
        let interval_label = if interval_minutes == 60 {
            "за 1 ч".to_string()
        } else if interval_minutes > 60 && interval_minutes % 60 == 0 {
            format!("за {} ч", interval_minutes / 60)
        } else {
            format!("за {} мин", interval_minutes)
        };

        let mut out = format!(
            "📊 *Attack Analyzer — Сводка ({interval_label})*\n\
             Событий: *{total}* • Категорий: *{bucket_count}* • Автобанов: *{total_auto_bans}*\n"
        );

        for b in items.iter().take(MAX_DIGEST_GROUPS_DISPLAYED) {
            let mut top_ips: Vec<(&String, &u64)> = b.ip_counts.iter().collect();
            top_ips.sort_by(|x, y| y.1.cmp(x.1).then_with(|| x.0.cmp(y.0)));
            let ip_preview = top_ips
                .iter()
                .take(3)
                .map(|(ip, cnt)| format!("{ip} ({cnt})"))
                .collect::<Vec<_>>()
                .join(", ");
            let uniq_ips = b.ip_counts.len() as u64 + b.overflow_ips;
            let layers = {
                let mut ls: Vec<&str> = b.layers.iter().map(String::as_str).collect();
                ls.sort();
                ls.join(",")
            };
            let ban_note = if b.auto_blocked > 0 {
                format!(", банов: {}", b.auto_blocked)
            } else {
                String::new()
            };
            out.push_str(&format!(
                "\n• *[{}]* `{}` — *{}* (IP: {}{})\n  Слой: `{}`",
                b.severity.to_uppercase(),
                b.category,
                b.count,
                uniq_ips,
                ban_note,
                if layers.is_empty() { "-" } else { &layers },
            ));
            if !ip_preview.is_empty() {
                out.push_str(&format!(" | Топ: {}", ip_preview));
            }
            if !b.sample_detail.is_empty() {
                out.push_str(&format!("\n  _{}_", b.sample_detail.replace('_', " ")));
            }
        }

        if items.len() > MAX_DIGEST_GROUPS_DISPLAYED {
            let rest = items.len() - MAX_DIGEST_GROUPS_DISPLAYED;
            out.push_str(&format!("\n\n… и ещё категорий: {rest}"));
        }
        if dropped_total > 0 {
            let uniq_ips = dropped_ips.len() as u64 + dropped_overflow_ips;
            let mut top_cats: Vec<(&String, &u64)> = dropped_cats.iter().collect();
            top_cats.sort_by(|x, y| y.1.cmp(x.1).then_with(|| x.0.cmp(y.0)));
            let cat_preview = top_cats
                .iter()
                .take(5)
                .map(|(cat, cnt)| format!("`{cat}` ({cnt})"))
                .collect::<Vec<_>>()
                .join(", ");
            let mut top_ips: Vec<(&String, &u64)> = dropped_ips.iter().collect();
            top_ips.sort_by(|x, y| y.1.cmp(x.1).then_with(|| x.0.cmp(y.0)));
            let ip_preview = top_ips
                .iter()
                .take(5)
                .map(|(ip, cnt)| format!("{ip} ({cnt})"))
                .collect::<Vec<_>>()
                .join(", ");
            out.push_str(&format!(
                "\n\n🧱 *Повторные блокировки (`dropped_by_nft`):* *{dropped_total}* (IP: *{uniq_ips}*)"
            ));
            if !cat_preview.is_empty() {
                out.push_str(&format!("\n  Категории: {cat_preview}"));
            }
            if !ip_preview.is_empty() {
                out.push_str(&format!("\n  Топ IP: {ip_preview}"));
            }
        }
        if overflow > 0 {
            out.push_str(&format!("\n… событий вне лимита категорий: {overflow}"));
        }

        Some((truncate_chars(&out, 3900), total, bucket_count))
    }
}

fn severity_rank(sev: &str) -> u8 {
    match sev {
        "critical" => 4,
        "high" => 3,
        "medium" => 2,
        "low" => 1,
        _ => 0,
    }
}

pub fn format_immediate_alert(ev: &Event) -> String {
    let src_display = if ev.source_port > 0 {
        format!("{}:{}", ev.source_ip, ev.source_port)
    } else {
        ev.source_ip.clone()
    };

    format!(
        "🛡️ *Attack Analyzer Alert* [{}]\n\n\
         • *Слой:* `{}`\n\
         • *Источник:* `{}`\n\
         • *Цель:* `{}`\n\
         • *Категория:* `{}`\n\
         • *Действие:* `{}`\n\
         • *Детали:* {}",
        ev.severity.to_uppercase(),
        ev.layer,
        src_display,
        ev.target,
        ev.category,
        ev.action,
        ev.details
    )
}

/// Sends a message via Telegram Bot API (`<api_base>/bot<token>/sendMessage`).
/// Tries Markdown first and falls back to plain text on HTTP 400 so underscores/brackets never drop alerts.
/// Never leaks `bot_token` inside returned error strings.
pub async fn send_telegram_message(
    client: &Client,
    api_base: &str,
    bot_token: &str,
    chat_id: &str,
    text: &str,
) -> Result<(), String> {
    let tok = bot_token.trim();
    let chat = chat_id.trim();
    if tok.is_empty() || chat.is_empty() {
        return Err("Telegram Bot Token или Chat ID не заданы".into());
    }
    let base = normalize_telegram_api_base(api_base);
    let endpoint = format!("{base}/bot{tok}/sendMessage");
    let md_payload = json!({
        "chat_id": chat,
        "text": text,
        "parse_mode": "Markdown",
    });
    match client.post(&endpoint).json(&md_payload).send().await {
        Ok(resp) if resp.status().is_success() => Ok(()),
        Ok(resp) if resp.status().as_u16() == 400 => {
            let plain_payload = json!({
                "chat_id": chat,
                "text": text.replace('*', "").replace('`', "").replace('_', ""),
            });
            match client.post(&endpoint).json(&plain_payload).send().await {
                Ok(r2) if r2.status().is_success() => Ok(()),
                Ok(r2) => Err(format!("Telegram HTTP {}", r2.status())),
                Err(e) => Err(format!(
                    "Telegram network error: {}",
                    redact_token(&e.to_string(), tok)
                )),
            }
        }
        Ok(resp) => Err(format!("Telegram HTTP {}", resp.status())),
        Err(e) => Err(format!(
            "Telegram network error: {}",
            redact_token(&e.to_string(), tok)
        )),
    }
}

pub fn base64_encode(input: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity((input.len() + 2) / 3 * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(T[((n >> 18) & 0x3F) as usize] as char);
        out.push(T[((n >> 12) & 0x3F) as usize] as char);
        out.push(if chunk.len() > 1 {
            T[((n >> 6) & 0x3F) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            T[(n & 0x3F) as usize] as char
        } else {
            '='
        });
    }
    out
}

pub fn base64_decode(input: &str) -> Result<Vec<u8>, String> {
    fn val(b: u8) -> Result<u32, String> {
        match b {
            b'A'..=b'Z' => Ok((b - b'A') as u32),
            b'a'..=b'z' => Ok((b - b'a' + 26) as u32),
            b'0'..=b'9' => Ok((b - b'0' + 52) as u32),
            b'+' => Ok(62),
            b'/' => Ok(63),
            _ => Err("invalid base64 character".into()),
        }
    }
    let clean: Vec<u8> = input.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if clean.len() % 4 != 0 {
        return Err("invalid base64 length".into());
    }
    let mut out = Vec::with_capacity(clean.len() / 4 * 3);
    for c in clean.chunks(4) {
        let a = val(c[0])?;
        let b = val(c[1])?;
        let pad2 = c[2] == b'=';
        let pad3 = c[3] == b'=';
        let c2 = if pad2 { 0 } else { val(c[2])? };
        let c3 = if pad3 { 0 } else { val(c[3])? };
        let n = (a << 18) | (b << 12) | (c2 << 6) | c3;
        out.push(((n >> 16) & 0xFF) as u8);
        if !pad2 {
            out.push(((n >> 8) & 0xFF) as u8);
        }
        if !pad3 {
            out.push((n & 0xFF) as u8);
        }
    }
    Ok(out)
}

pub fn format_ddos_chart_caption(rec: &crate::cluster::AgentRecord) -> String {
    let mut lines = vec![format!(
        "DDoS / PPS alert: {} ({})",
        rec.agent_id,
        if rec.region.is_empty() {
            "node"
        } else {
            &rec.region
        }
    )];
    lines.push(format!(
        "Now: {} pps | Peak: {} pps",
        rec.current_pps, rec.peak_pps
    ));
    if let Some(w) = &rec.wave {
        lines.push(format!(
            "Wave: {} pkt | HH: {} | Events: {} | Bans: {}",
            w.total_wave_packets, w.heavy_hitters_seen, w.smokescreen_events, w.wave_bans
        ));
        if !w.top_proto_ports.is_empty() {
            let p: Vec<String> = w
                .top_proto_ports
                .iter()
                .take(4)
                .map(|(k, v)| format!("{k} ({v})"))
                .collect();
            lines.push(format!("Ports: {}", p.join(", ")));
        } else if !w.top_ports.is_empty() {
            let p: Vec<String> = w
                .top_ports
                .iter()
                .take(4)
                .map(|(k, v)| format!(":{k} ({v})"))
                .collect();
            lines.push(format!("Ports: {}", p.join(", ")));
        }
        if !w.top_sources.is_empty() {
            let s: Vec<String> = w
                .top_sources
                .iter()
                .take(4)
                .map(|(ip, cnt)| format!("{ip} ({cnt})"))
                .collect();
            lines.push(format!("Top IP: {}", s.join(", ")));
        }
    }
    lines.join("\n")
}

/// Sends a PNG chart via Telegram Bot API (`<api_base>/bot<token>/sendPhoto`) using RFC 7578 multipart
/// with zero extra crate dependencies. Never leaks `bot_token` inside error strings.
pub async fn send_telegram_photo(
    client: &Client,
    api_base: &str,
    bot_token: &str,
    chat_id: &str,
    png_bytes: &[u8],
    caption: &str,
) -> Result<(), String> {
    let tok = bot_token.trim();
    let chat = chat_id.trim();
    if tok.is_empty() || chat.is_empty() {
        return Err("Telegram Bot Token или Chat ID не заданы".into());
    }
    let base = normalize_telegram_api_base(api_base);
    let endpoint = format!("{base}/bot{tok}/sendPhoto");
    let boundary = "----OBWGAttackAnalyzerChartBoundary7F3A";
    let mut body = Vec::with_capacity(png_bytes.len() + caption.len() + 512);
    body.extend_from_slice(
        format!(
            "--{boundary}\r\nContent-Disposition: form-data; name=\"chat_id\"\r\n\r\n{chat}\r\n"
        )
        .as_bytes(),
    );
    if !caption.trim().is_empty() {
        let cap: String = caption.chars().take(1000).collect();
        body.extend_from_slice(
            format!(
                "--{boundary}\r\nContent-Disposition: form-data; name=\"caption\"\r\n\r\n{cap}\r\n"
            )
            .as_bytes(),
        );
    }
    body.extend_from_slice(
        format!(
            "--{boundary}\r\nContent-Disposition: form-data; name=\"photo\"; filename=\"pps-chart.png\"\r\nContent-Type: image/png\r\n\r\n"
        )
        .as_bytes(),
    );
    body.extend_from_slice(png_bytes);
    body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());

    let ctype = format!("multipart/form-data; boundary={boundary}");
    match client
        .post(&endpoint)
        .header("Content-Type", ctype)
        .body(body)
        .send()
        .await
    {
        Ok(resp) if resp.status().is_success() => Ok(()),
        Ok(resp) => Err(format!("Telegram HTTP {}", resp.status())),
        Err(e) => Err(format!(
            "Telegram network error: {}",
            redact_token(&e.to_string(), tok)
        )),
    }
}

/// Sends a PNG chart directly or via an online foreign cluster relay node.
pub async fn send_telegram_photo_with_relay(
    client: &Client,
    cluster: &ClusterState,
    api_base: &str,
    bot_token: &str,
    chat_id: &str,
    png_bytes: &[u8],
    caption: &str,
) -> Result<String, String> {
    let base = normalize_telegram_api_base(api_base);
    match send_telegram_photo(client, &base, bot_token, chat_id, png_bytes, caption).await {
        Ok(()) => return Ok("direct".into()),
        Err(direct_err) => {
            if !direct_err.starts_with("Telegram network error") {
                return Err(direct_err);
            }
            let agents = cluster.list_agents();
            let mut candidates: Vec<_> = agents
                .into_iter()
                .filter(|a| a.status == "online" && !a.remote_ip.trim().is_empty())
                .collect();
            candidates.sort_by_key(|a| if a.region.eq_ignore_ascii_case("RU") { 1 } else { 0 });

            let photo_b64 = base64_encode(png_bytes);
            let mut last_err = direct_err;
            let relay_client = Client::builder()
                .timeout(Duration::from_secs(15))
                .no_proxy()
                .build()
                .unwrap_or_else(|_| client.clone());

            for ag in candidates {
                let url = format!("http://{}:9095/api/v1/cluster/telegram/relay", ag.remote_ip);
                let payload = json!({
                    "api_base": base,
                    "bot_token": bot_token.trim(),
                    "chat_id": chat_id.trim(),
                    "text": caption,
                    "caption": caption,
                    "photo_b64": photo_b64,
                });
                match relay_client
                    .post(&url)
                    .bearer_auth(cluster.agent_token())
                    .json(&payload)
                    .send()
                    .await
                {
                    Ok(resp) if resp.status().is_success() => {
                        return Ok(format!("relay:{}", ag.agent_id));
                    }
                    Ok(resp) => {
                        last_err = format!("relay {} HTTP {}", ag.agent_id, resp.status());
                    }
                    Err(e) => {
                        last_err = format!(
                            "relay {} failed: {}",
                            ag.agent_id,
                            redact_token(&e.to_string(), bot_token)
                        );
                    }
                }
            }
            Err(last_err)
        }
    }
}

/// Tries direct Telegram delivery first; on network/timeout failure (e.g. ISP block in RU),
/// automatically relays the alert through an online foreign edge agent over the encrypted OBWG tunnel.
pub async fn send_telegram_with_relay(
    client: &Client,
    cluster: &ClusterState,
    api_base: &str,
    bot_token: &str,
    chat_id: &str,
    text: &str,
) -> Result<String, String> {
    let base = normalize_telegram_api_base(api_base);
    match send_telegram_message(client, &base, bot_token, chat_id, text).await {
        Ok(()) => return Ok("direct".into()),
        Err(direct_err) => {
            // Only attempt cluster relay on network errors (not invalid token HTTP 401 / bad chat HTTP 400).
            if !direct_err.starts_with("Telegram network error") {
                return Err(direct_err);
            }
            let agents = cluster.list_agents();
            let mut candidates: Vec<_> = agents
                .into_iter()
                .filter(|a| a.status == "online" && !a.remote_ip.trim().is_empty())
                .collect();
            // Prefer non-RU exit nodes first.
            candidates.sort_by_key(|a| if a.region.eq_ignore_ascii_case("RU") { 1 } else { 0 });

            let mut last_err = direct_err;
            let relay_client = Client::builder()
                .timeout(Duration::from_secs(10))
                .no_proxy()
                .build()
                .unwrap_or_else(|_| client.clone());

            for ag in candidates {
                let url = format!("http://{}:9095/api/v1/cluster/telegram/relay", ag.remote_ip);
                let payload = json!({
                    "api_base": base,
                    "bot_token": bot_token.trim(),
                    "chat_id": chat_id.trim(),
                    "text": text,
                });
                match relay_client
                    .post(&url)
                    .bearer_auth(cluster.agent_token())
                    .json(&payload)
                    .send()
                    .await
                {
                    Ok(resp) if resp.status().is_success() => {
                        return Ok(format!("relay:{}", ag.agent_id));
                    }
                    Ok(resp) => {
                        last_err = format!("relay {} HTTP {}", ag.agent_id, resp.status());
                    }
                    Err(e) => {
                        last_err = format!(
                            "relay {} failed: {}",
                            ag.agent_id,
                            redact_token(&e.to_string(), bot_token)
                        );
                    }
                }
            }
            Err(last_err)
        }
    }
}

fn resolve_delivery_params(
    store: &StateStore,
    default_token: &str,
    default_chat_id: &str,
    default_api_base: &str,
) -> Option<(String, String, String)> {
    let (stored_tok, stored_chat) = store.telegram_settings();
    let bot_token = if !stored_tok.trim().is_empty() {
        stored_tok.trim().to_string()
    } else {
        default_token.trim().to_string()
    };
    let chat_id = if !stored_chat.trim().is_empty() {
        stored_chat.trim().to_string()
    } else {
        default_chat_id.trim().to_string()
    };
    if bot_token.is_empty() || chat_id.is_empty() {
        return None;
    }
    let api_base = {
        let s = store.telegram_api_base();
        if !s.trim().is_empty() {
            s
        } else {
            default_api_base.to_string()
        }
    };
    Some((api_base, bot_token, chat_id))
}

async fn flush_digest(
    digest: &mut DigestAccumulator,
    interval_min: u64,
    client: &Client,
    cluster: &ClusterState,
    store: &StateStore,
    default_tok: &str,
    default_chat: &str,
    default_base: &str,
) -> DigestFlushResult {
    let Some((msg, events, buckets)) = digest.drain_formatted(interval_min) else {
        return DigestFlushResult {
            sent: false,
            events: 0,
            buckets: 0,
            via: "empty".into(),
            error: None,
        };
    };
    let Some((api_base, bot_token, chat_id)) =
        resolve_delivery_params(store, default_tok, default_chat, default_base)
    else {
        return DigestFlushResult {
            sent: false,
            events,
            buckets,
            via: "unconfigured".into(),
            error: Some("Telegram Bot Token или Chat ID не заданы".into()),
        };
    };
    match send_telegram_with_relay(client, cluster, &api_base, &bot_token, &chat_id, &msg).await {
        Ok(via) => {
            info!("attack-analyzer: telegram digest sent ({events} events, via {via})");
            DigestFlushResult {
                sent: true,
                events,
                buckets,
                via,
                error: None,
            }
        }
        Err(e) => {
            warn!("attack-analyzer: telegram digest failed: {e}");
            DigestFlushResult {
                sent: false,
                events,
                buckets,
                via: "failed".into(),
                error: Some(e),
            }
        }
    }
}

/// Runs the dual-lane Telegram alert worker with policy-driven immediate delivery
/// and periodic grouped digest summaries (e.g. hourly for port/QUIC scanners).
pub fn spawn_telegram_worker(
    engine: Arc<Engine>,
    store: Arc<StateStore>,
    cluster: Arc<ClusterState>,
    default_token: String,
    default_chat_id: String,
    default_api_base: String,
    mut critical_rx: mpsc::Receiver<Event>,
    mut normal_rx: mpsc::Receiver<Event>,
) -> Arc<TelegramWorkerHandle> {
    let (flush_tx, mut flush_rx) = mpsc::channel::<oneshot::Sender<DigestFlushResult>>(8);
    let handle = Arc::new(TelegramWorkerHandle {
        pending_events: AtomicU64::new(0),
        pending_buckets: AtomicU64::new(0),
        last_flush_at: RwLock::new(None),
        flush_tx,
    });
    let worker_handle = Arc::clone(&handle);

    let client = Client::builder()
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap_or_else(|_| Client::new());

    tokio::spawn(async move {
        let mut digest = DigestAccumulator::default();
        let mut last_flush = Instant::now();
        let mut ticker = tokio::time::interval(Duration::from_secs(15));
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

        let sync_counters = |d: &DigestAccumulator, h: &TelegramWorkerHandle| {
            h.pending_events.store(d.total_events(), Ordering::Relaxed);
            h.pending_buckets.store(d.bucket_count(), Ordering::Relaxed);
        };

        loop {
            enum Action {
                Event(Event),
                ManualFlush(oneshot::Sender<DigestFlushResult>),
                Tick,
            }

            let act = tokio::select! {
                biased;
                Some(ev) = critical_rx.recv() => Action::Event(ev),
                Some(reply) = flush_rx.recv() => Action::ManualFlush(reply),
                Some(ev) = normal_rx.recv() => Action::Event(ev),
                _ = ticker.tick() => Action::Tick,
                else => break,
            };

            match act {
                Action::Event(ev) => {
                    let cfg = engine.config();
                    if !cfg.telegram_alerts {
                        continue;
                    }
                    let policy = engine.telegram_policy();
                    match policy.resolve_mode(&ev) {
                        NotifyMode::Off | NotifyMode::Inherit => continue,
                        NotifyMode::Digest => {
                            digest.push(&ev);
                            sync_counters(&digest, &worker_handle);
                        }
                        NotifyMode::Immediate => {
                            let Some((api_base, bot_token, chat_id)) = resolve_delivery_params(
                                &store,
                                &default_token,
                                &default_chat_id,
                                &default_api_base,
                            ) else {
                                continue;
                            };
                            let msg = format_immediate_alert(&ev);
                            match send_telegram_with_relay(
                                &client, &cluster, &api_base, &bot_token, &chat_id, &msg,
                            )
                            .await
                            {
                                Ok(via) => {
                                    if via != "direct" {
                                        info!("attack-analyzer: telegram alert delivered via {via}");
                                    }
                                }
                                Err(e) => {
                                    warn!("attack-analyzer: telegram alert failed: {e}");
                                }
                            }
                        }
                    }
                }
                Action::ManualFlush(reply) => {
                    let policy = engine.telegram_policy();
                    let res = flush_digest(
                        &mut digest,
                        policy.digest_interval_minutes,
                        &client,
                        &cluster,
                        &store,
                        &default_token,
                        &default_chat_id,
                        &default_api_base,
                    )
                    .await;
                    sync_counters(&digest, &worker_handle);
                    if res.sent {
                        last_flush = Instant::now();
                        *worker_handle.last_flush_at.write().unwrap() = Some(Utc::now());
                    }
                    let _ = reply.send(res);
                }
                Action::Tick => {
                    if digest.is_empty() {
                        continue;
                    }
                    if !engine.config().telegram_alerts {
                        continue;
                    }
                    let policy = engine.telegram_policy();
                    let interval = Duration::from_secs(policy.digest_interval_minutes.max(1) * 60);
                    if last_flush.elapsed() >= interval {
                        let res = flush_digest(
                            &mut digest,
                            policy.digest_interval_minutes,
                            &client,
                            &cluster,
                            &store,
                            &default_token,
                            &default_chat_id,
                            &default_api_base,
                        )
                        .await;
                        sync_counters(&digest, &worker_handle);
                        last_flush = Instant::now();
                        if res.sent {
                            *worker_handle.last_flush_at.write().unwrap() = Some(Utc::now());
                        }
                    }
                }
            }
        }
    });

    handle
}
