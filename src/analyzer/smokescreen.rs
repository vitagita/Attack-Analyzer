//! Smokescreen DDoS Defense: fixed-memory Count-Min Sketch (~128 KB, zero hot-path allocations),
//! automatic `UNDER_ATTACK` mode, `FloodWaveSummary`, and safe `/24` CIDR auto-aggregation.

use chrono::{DateTime, Utc};
use rustc_hash::{FxHashMap, FxHashSet};
use serde::Serialize;
use std::net::{IpAddr, Ipv4Addr};
use std::time::{Duration, Instant};

const CMS_ROWS: usize = 4;
const CMS_COLS: usize = 8192; // 4 * 8192 * 4B = 128 KB fixed RAM
const AGG_WINDOW: Duration = Duration::from_secs(60);
const MAX_AGG_SUBNETS: usize = 4_096;

/// Fixed-memory probabilistic frequency estimator immune to spoofed-IP map exhaustion.
pub struct CountMinSketch {
    table: Box<[[u32; CMS_COLS]; CMS_ROWS]>,
    seeds: [u64; CMS_ROWS],
}

impl Default for CountMinSketch {
    fn default() -> Self {
        Self::new()
    }
}

impl CountMinSketch {
    pub fn new() -> Self {
        Self {
            table: Box::new([[0u32; CMS_COLS]; CMS_ROWS]),
            seeds: [
                0x9e37_79b9_7f4a_7c15,
                0xbf58_476d_1ce4_e5b9,
                0x94d0_49bb_1331_11eb,
                0xd6e8_feb8_6659_fd93,
            ],
        }
    }

    #[inline]
    fn hash_ip(ip: IpAddr, seed: u64) -> usize {
        let mut h = seed;
        match ip {
            IpAddr::V4(v4) => {
                h ^= u32::from_be_bytes(v4.octets()) as u64;
                h = h.wrapping_mul(0x9e37_79b9_7f4a_7c15);
            }
            IpAddr::V6(v6) => {
                let b = v6.octets();
                let hi = u64::from_be_bytes(b[0..8].try_into().unwrap());
                let lo = u64::from_be_bytes(b[8..16].try_into().unwrap());
                h ^= hi;
                h = h.wrapping_mul(0xbf58_476d_1ce4_e5b9);
                h ^= lo;
                h = h.wrapping_mul(0x94d0_49bb_1331_11eb);
            }
        }
        h ^= h >> 30;
        h = h.wrapping_mul(0xbf58_476d_1ce4_e5b9);
        h ^= h >> 27;
        (h as usize) & (CMS_COLS - 1)
    }

    #[inline]
    pub fn increment(&mut self, ip: IpAddr) -> u32 {
        let mut min_val = u32::MAX;
        for r in 0..CMS_ROWS {
            let c = Self::hash_ip(ip, self.seeds[r]);
            let v = self.table[r][c].saturating_add(1);
            self.table[r][c] = v;
            if v < min_val {
                min_val = v;
            }
        }
        min_val
    }

    #[inline]
    pub fn estimate(&self, ip: IpAddr) -> u32 {
        let mut min_val = u32::MAX;
        for r in 0..CMS_ROWS {
            let c = Self::hash_ip(ip, self.seeds[r]);
            min_val = min_val.min(self.table[r][c]);
        }
        min_val
    }

    pub fn clear(&mut self) {
        for row in self.table.iter_mut() {
            row.fill(0);
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct FloodWaveSummary {
    pub under_attack: bool,
    pub started_at: Option<DateTime<Utc>>,
    pub last_seen: Option<DateTime<Utc>>,
    pub current_pps: u64,
    pub peak_pps: u64,
    pub total_wave_packets: u64,
    pub heavy_hitters_seen: u64,
    pub top_ports: Vec<(u16, u64)>,
}

struct SubnetAggBucket {
    started: Instant,
    ips: FxHashSet<Ipv4Addr>,
}

/// Coordinates Count-Min Sketch flood detection, `UNDER_ATTACK` state, and `/24` auto-aggregation.
pub struct SmokescreenDetector {
    cms: CountMinSketch,
    threshold_pps: u64,
    auto_agg_24_threshold: usize,
    window_start: Instant,
    window_packets: u64,
    current_pps: u64,
    peak_pps: u64,
    total_wave_packets: u64,
    heavy_hitters_seen: u64,
    under_attack: bool,
    attack_started_at: Option<DateTime<Utc>>,
    attack_last_seen: Option<DateTime<Utc>>,
    cooldown_until: Option<Instant>,
    port_counts: FxHashMap<u16, u64>,
    agg_24: FxHashMap<[u8; 3], SubnetAggBucket>,
}

impl SmokescreenDetector {
    pub fn new(threshold_pps: u64, auto_agg_24_threshold: usize) -> Self {
        Self {
            cms: CountMinSketch::new(),
            threshold_pps: threshold_pps.max(10),
            auto_agg_24_threshold,
            window_start: Instant::now(),
            window_packets: 0,
            current_pps: 0,
            peak_pps: 0,
            total_wave_packets: 0,
            heavy_hitters_seen: 0,
            under_attack: false,
            attack_started_at: None,
            attack_last_seen: None,
            cooldown_until: None,
            port_counts: FxHashMap::default(),
            agg_24: FxHashMap::default(),
        }
    }

    pub fn is_under_attack(&self) -> bool {
        self.under_attack
    }

    /// Observes one packet (zero allocations on hot path unless tracking top ports during flood).
    /// Returns `(is_under_attack, estimated_ip_pps_in_window)`.
    pub fn observe_packet(&mut self, src_ip: IpAddr, dst_port: u16, now: Instant) -> (bool, u32) {
        let elapsed = now.duration_since(self.window_start);
        if elapsed >= Duration::from_secs(1) {
            self.current_pps = self.window_packets;
            if self.current_pps >= self.threshold_pps {
                if !self.under_attack {
                    self.attack_started_at = Some(Utc::now());
                    self.total_wave_packets = 0;
                    self.peak_pps = 0;
                    self.port_counts.clear();
                }
                self.under_attack = true;
                self.attack_last_seen = Some(Utc::now());
                self.cooldown_until = Some(now + Duration::from_secs(15));
                self.peak_pps = self.peak_pps.max(self.current_pps);
            } else if self.under_attack
                && self.cooldown_until.map(|u| now >= u).unwrap_or(true)
            {
                self.under_attack = false;
            }
            self.window_start = now;
            self.window_packets = 0;
            self.cms.clear();
        }

        self.window_packets = self.window_packets.saturating_add(1);
        if self.window_packets >= self.threshold_pps && !self.under_attack {
            self.under_attack = true;
            self.attack_started_at = Some(Utc::now());
            self.attack_last_seen = Some(Utc::now());
            self.cooldown_until = Some(now + Duration::from_secs(15));
            self.current_pps = self.window_packets;
            self.peak_pps = self.peak_pps.max(self.window_packets);
        }

        let est = self.cms.increment(src_ip);
        if self.under_attack {
            self.total_wave_packets = self.total_wave_packets.saturating_add(1);
            if est == 200 {
                self.heavy_hitters_seen = self.heavy_hitters_seen.saturating_add(1);
            }
            if self.port_counts.len() < 128 || self.port_counts.contains_key(&dst_port) {
                *self.port_counts.entry(dst_port).or_insert(0) += 1;
            }
        }
        (self.under_attack, est)
    }

    /// Tracks confirmed attacking IPv4 addresses for safe optional `/24` auto-aggregation.
    /// Returns `Some("a.b.c.0/24")` when >= `auto_agg_24_threshold` unique IPs attacked in 60s.
    pub fn record_attacker_for_agg(&mut self, ip: IpAddr, now: Instant) -> Option<String> {
        if self.auto_agg_24_threshold == 0 {
            return None;
        }
        let IpAddr::V4(v4) = ip else {
            return None; // Never auto-aggregate IPv6 wider than /64
        };
        if self.agg_24.len() > MAX_AGG_SUBNETS {
            self.agg_24
                .retain(|_, b| now.duration_since(b.started) < AGG_WINDOW);
        }
        let o = v4.octets();
        let prefix = [o[0], o[1], o[2]];
        let bucket = self.agg_24.entry(prefix).or_insert_with(|| SubnetAggBucket {
            started: now,
            ips: FxHashSet::default(),
        });
        if now.duration_since(bucket.started) >= AGG_WINDOW {
            bucket.started = now;
            bucket.ips.clear();
        }
        bucket.ips.insert(v4);
        if bucket.ips.len() >= self.auto_agg_24_threshold {
            bucket.ips.clear();
            return Some(format!("{}.{}.{}.0/24", o[0], o[1], o[2]));
        }
        None
    }

    pub fn summary(&self) -> FloodWaveSummary {
        let mut ports: Vec<(u16, u64)> = self.port_counts.iter().map(|(&p, &c)| (p, c)).collect();
        ports.sort_by(|a, b| b.1.cmp(&a.1));
        ports.truncate(10);
        FloodWaveSummary {
            under_attack: self.under_attack,
            started_at: self.attack_started_at,
            last_seen: self.attack_last_seen,
            current_pps: self.current_pps.max(self.window_packets),
            peak_pps: self.peak_pps,
            total_wave_packets: self.total_wave_packets,
            heavy_hitters_seen: self.heavy_hitters_seen,
            top_ports: ports,
        }
    }
}
