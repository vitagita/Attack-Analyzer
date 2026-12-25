use std::process::Stdio;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::AsyncWriteExt;
use tokio::process::Command;
use tokio::sync::mpsc;
use tracing::{debug, warn};

/// Batched firewall operation queued for Linux nftables named sets (or iptables fallback).
#[derive(Debug, Clone)]
pub enum FwOp {
    Ban {
        target: String,
        is_ipv4: bool,
        timeout_secs: u64,
    },
    Unban {
        target: String,
        is_ipv4: bool,
    },
    SyncWhitelist {
        cidrs: Vec<String>,
    },
}

/// Manages Linux kernel firewall synchronization using batched `nftables` named sets
/// (`type ipv4_addr; flags interval, timeout;`) with fallback to `iptables`/`ip6tables`.
/// On non-Linux hosts or when disabled, all operations are safe zero-cost no-ops.
#[derive(Clone)]
pub struct KernelFirewall {
    tx: Option<mpsc::Sender<FwOp>>,
    enabled: bool,
    chain: String,
    table: String,
    drop_packets: Arc<AtomicU64>,
    drop_bytes: Arc<AtomicU64>,
}

impl KernelFirewall {
    pub fn new(enabled: bool, chain: String, table: String, initial_whitelist: Vec<String>) -> Self {
        let chain = if chain.trim().is_empty() {
            "ATTACK_ANALYZER".to_string()
        } else {
            chain.trim().to_string()
        };
        let table = if table.trim().is_empty() {
            "attack_analyzer".to_string()
        } else {
            table.trim().to_string()
        };
        let drop_packets = Arc::new(AtomicU64::new(0));
        let drop_bytes = Arc::new(AtomicU64::new(0));

        let active = enabled && is_linux_root();
        if !active {
            return Self {
                tx: None,
                enabled: false,
                chain,
                table,
                drop_packets,
                drop_bytes,
            };
        }

        let (tx, rx) = mpsc::channel(4096);
        let worker_chain = chain.clone();
        let worker_table = table.clone();
        let dp = Arc::clone(&drop_packets);
        let db = Arc::clone(&drop_bytes);
        if tokio::runtime::Handle::try_current().is_ok() {
            tokio::spawn(async move {
                firewall_batch_worker(rx, worker_chain, worker_table, initial_whitelist, dp, db)
                    .await;
            });
        }

        Self {
            tx: Some(tx),
            enabled: true,
            chain,
            table,
            drop_packets,
            drop_bytes,
        }
    }

    pub fn drop_counters(&self) -> (u64, u64) {
        (
            self.drop_packets.load(Ordering::Relaxed),
            self.drop_bytes.load(Ordering::Relaxed),
        )
    }

    pub fn is_enabled(&self) -> bool {
        self.enabled
    }

    pub fn chain(&self) -> &str {
        &self.chain
    }

    pub fn table(&self) -> &str {
        &self.table
    }

    pub fn enqueue_ban(&self, target: String, is_ipv4: bool, timeout_secs: u64) {
        if let Some(tx) = &self.tx {
            let _ = tx.try_send(FwOp::Ban {
                target,
                is_ipv4,
                timeout_secs,
            });
        }
    }

    pub fn enqueue_unban(&self, target: String, is_ipv4: bool) {
        if let Some(tx) = &self.tx {
            let _ = tx.try_send(FwOp::Unban { target, is_ipv4 });
        }
    }

    pub fn sync_whitelist(&self, cidrs: Vec<String>) {
        if let Some(tx) = &self.tx {
            let _ = tx.try_send(FwOp::SyncWhitelist { cidrs });
        }
    }
}

fn is_linux_root() -> bool {
    #[cfg(target_os = "linux")]
    {
        // Check effective UID via /proc/self/status without requiring libc crate.
        if let Ok(status) = std::fs::read_to_string("/proc/self/status") {
            for line in status.lines() {
                if let Some(rest) = line.strip_prefix("Uid:") {
                    // Format: real effective saved fs
                    if let Some(euid) = rest.split_whitespace().nth(1) {
                        return euid == "0";
                    }
                }
            }
        }
        false
    }
    #[cfg(not(target_os = "linux"))]
    {
        false
    }
}

async fn has_command(bin: &str) -> bool {
    Command::new("which")
        .arg(bin)
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .await
        .map(|s| s.success())
        .unwrap_or(false)
}

async fn run_nft_script(script: &str) -> bool {
    let mut child = match Command::new("nft")
        .args(["-f", "-"])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
    {
        Ok(c) => c,
        Err(e) => {
            warn!("attack-analyzer: failed to spawn nft: {e}");
            return false;
        }
    };
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(script.as_bytes()).await;
    }
    match child.wait_with_output().await {
        Ok(out) if out.status.success() => true,
        Ok(out) => {
            debug!(
                "attack-analyzer: nft batch warning: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            );
            false
        }
        Err(e) => {
            warn!("attack-analyzer: nft wait error: {e}");
            false
        }
    }
}

async fn init_nft_sets(table: &str, whitelist: &[String]) {
    let mut script = format!(
        "add table inet {table}\n\
         add set inet {table} whitelist_v4 {{ type ipv4_addr; flags interval; auto-merge; }}\n\
         add set inet {table} whitelist_v6 {{ type ipv6_addr; flags interval; auto-merge; }}\n\
         add set inet {table} blocked_v4 {{ type ipv4_addr; flags interval, timeout; }}\n\
         add set inet {table} blocked_v6 {{ type ipv6_addr; flags interval, timeout; }}\n\
         add chain inet {table} input {{ type filter hook input priority -10; policy accept; }}\n\
         flush chain inet {table} input\n\
         add rule inet {table} input ct state established,related accept\n\
         add rule inet {table} input ip saddr @whitelist_v4 accept\n\
         add rule inet {table} input ip6 saddr @whitelist_v6 accept\n\
         add rule inet {table} input ip saddr @blocked_v4 counter drop\n\
         add rule inet {table} input ip6 saddr @blocked_v6 counter drop\n"
    );
    append_whitelist_nft(&mut script, table, whitelist);
    let _ = run_nft_script(&script).await;
}

fn append_whitelist_nft(script: &mut String, table: &str, cidrs: &[String]) {
    let v4: Vec<&str> = cidrs
        .iter()
        .map(String::as_str)
        .filter(|c| !c.contains(':'))
        .collect();
    let v6: Vec<&str> = cidrs
        .iter()
        .map(String::as_str)
        .filter(|c| c.contains(':'))
        .collect();
    script.push_str(&format!("flush set inet {table} whitelist_v4\n"));
    if !v4.is_empty() {
        script.push_str(&format!(
            "add element inet {table} whitelist_v4 {{ {} }}\n",
            v4.join(", ")
        ));
    }
    script.push_str(&format!("flush set inet {table} whitelist_v6\n"));
    if !v6.is_empty() {
        script.push_str(&format!(
            "add element inet {table} whitelist_v6 {{ {} }}\n",
            v6.join(", ")
        ));
    }
}

async fn init_iptables_chain(chain: &str, whitelist: &[String]) {
    for (bin, is_v6) in [("iptables", false), ("ip6tables", true)] {
        if !has_command(bin).await {
            continue;
        }
        let _ = Command::new(bin).args(["-N", chain]).status().await;
        let check = Command::new(bin)
            .args(["-C", "INPUT", "-j", chain])
            .status()
            .await;
        if !check.map(|s| s.success()).unwrap_or(false) {
            let _ = Command::new(bin)
                .args(["-I", "INPUT", "1", "-j", chain])
                .status()
                .await;
        }
        for cidr in whitelist {
            if cidr.contains(':') != is_v6 {
                continue;
            }
            let exists = Command::new(bin)
                .args(["-C", chain, "-s", cidr, "-j", "RETURN"])
                .status()
                .await
                .map(|s| s.success())
                .unwrap_or(false);
            if !exists {
                let _ = Command::new(bin)
                    .args(["-I", chain, "1", "-s", cidr, "-j", "RETURN"])
                    .status()
                    .await;
            }
        }
    }
}

async fn apply_iptables_op(chain: &str, op: &FwOp) {
    match op {
        FwOp::Ban {
            target, is_ipv4, ..
        } => {
            let bin = if *is_ipv4 { "iptables" } else { "ip6tables" };
            let exists = Command::new(bin)
                .args(["-C", chain, "-s", target, "-j", "DROP"])
                .status()
                .await
                .map(|s| s.success())
                .unwrap_or(false);
            if !exists {
                let _ = Command::new(bin)
                    .args(["-A", chain, "-s", target, "-j", "DROP"])
                    .status()
                    .await;
            }
        }
        FwOp::Unban { target, is_ipv4 } => {
            let bin = if *is_ipv4 { "iptables" } else { "ip6tables" };
            for _ in 0..4 {
                let ok = Command::new(bin)
                    .args(["-D", chain, "-s", target, "-j", "DROP"])
                    .status()
                    .await
                    .map(|s| s.success())
                    .unwrap_or(false);
                if !ok {
                    break;
                }
            }
        }
        FwOp::SyncWhitelist { cidrs } => {
            init_iptables_chain(chain, cidrs).await;
        }
    }
}

/// Parses `counter packets <N> bytes <M> drop` lines for `@blocked_v4`/`@blocked_v6`
/// from `nft list chain inet <table> input`.
pub fn parse_nft_drop_counters(output: &str) -> (u64, u64) {
    let mut packets = 0u64;
    let mut bytes = 0u64;
    for line in output.lines() {
        if !(line.contains("@blocked_v4") || line.contains("@blocked_v6")) {
            continue;
        }
        let tokens: Vec<&str> = line.split_whitespace().collect();
        for w in tokens.windows(2) {
            if w[0] == "packets" {
                if let Ok(p) = w[1].parse::<u64>() {
                    packets = packets.saturating_add(p);
                }
            } else if w[0] == "bytes" {
                if let Ok(b) = w[1].parse::<u64>() {
                    bytes = bytes.saturating_add(b);
                }
            }
        }
    }
    (packets, bytes)
}

async fn poll_nft_drop_counters(table: &str, drop_packets: &AtomicU64, drop_bytes: &AtomicU64) {
    let out = Command::new("nft")
        .args(["list", "chain", "inet", table, "input"])
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .output()
        .await;
    if let Ok(o) = out {
        if o.status.success() {
            let text = String::from_utf8_lossy(&o.stdout);
            let (p, b) = parse_nft_drop_counters(&text);
            drop_packets.store(p, Ordering::Relaxed);
            drop_bytes.store(b, Ordering::Relaxed);
        }
    }
}

async fn firewall_batch_worker(
    mut rx: mpsc::Receiver<FwOp>,
    chain: String,
    table: String,
    initial_whitelist: Vec<String>,
    drop_packets: Arc<AtomicU64>,
    drop_bytes: Arc<AtomicU64>,
) {
    let use_nft = has_command("nft").await;
    if use_nft {
        init_nft_sets(&table, &initial_whitelist).await;
    } else {
        init_iptables_chain(&chain, &initial_whitelist).await;
    }

    let mut batch: Vec<FwOp> = Vec::with_capacity(128);
    let mut interval = tokio::time::interval(Duration::from_millis(50));
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    let mut last_poll = Instant::now() - Duration::from_secs(10);

    loop {
        tokio::select! {
            maybe_op = rx.recv() => {
                match maybe_op {
                    Some(op) => {
                        batch.push(op);
                        while batch.len() < 512 {
                            match rx.try_recv() {
                                Ok(next) => batch.push(next),
                                Err(_) => break,
                            }
                        }
                    }
                    None => break,
                }
            }
            _ = interval.tick() => {}
        }

        if use_nft && last_poll.elapsed() >= Duration::from_secs(5) {
            last_poll = Instant::now();
            poll_nft_drop_counters(&table, &drop_packets, &drop_bytes).await;
        }

        if batch.is_empty() {
            continue;
        }

        if use_nft {
            let mut script = String::with_capacity(batch.len() * 64);
            for op in batch.drain(..) {
                match op {
                    FwOp::Ban {
                        target,
                        is_ipv4,
                        timeout_secs,
                    } => {
                        let set_name = if is_ipv4 { "blocked_v4" } else { "blocked_v6" };
                        if timeout_secs > 0 {
                            script.push_str(&format!(
                                "add element inet {table} {set_name} {{ {target} timeout {timeout_secs}s }}\n"
                            ));
                        } else {
                            script.push_str(&format!(
                                "add element inet {table} {set_name} {{ {target} }}\n"
                            ));
                        }
                    }
                    FwOp::Unban { target, is_ipv4 } => {
                        let set_name = if is_ipv4 { "blocked_v4" } else { "blocked_v6" };
                        script.push_str(&format!(
                            "delete element inet {table} {set_name} {{ {target} }}\n"
                        ));
                    }
                    FwOp::SyncWhitelist { cidrs } => {
                        append_whitelist_nft(&mut script, &table, &cidrs);
                    }
                }
            }
            if !script.is_empty() {
                if !run_nft_script(&script).await && script.lines().count() > 1 {
                    // Retry line-by-line so one overlapping/missing element cannot drop the whole batch.
                    for line in script.lines() {
                        let trimmed = line.trim();
                        if !trimmed.is_empty() {
                            let _ = run_nft_script(&format!("{trimmed}\n")).await;
                        }
                    }
                }
            }
        } else {
            for op in batch.drain(..) {
                apply_iptables_op(&chain, &op).await;
            }
        }
    }
}
