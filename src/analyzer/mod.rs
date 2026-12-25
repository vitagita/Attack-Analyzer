pub mod decoy;
pub mod engine;
pub mod firewall;
pub mod ipset;
pub mod l7_proto;
pub mod log_watch;
pub mod netflow;
pub mod smokescreen;
pub mod sniffer;
pub mod tls_fp;
pub mod udp;

pub use engine::{
    classify_event_group, normalize_block_duration_seconds, BlockedEntry, Config, Engine,
    EngineOptions, Event, NotifyMode, Snapshot, Stats, TelegramNotifyPolicy,
    DEFAULT_WHITELIST_CIDRS,
};
pub use ipset::{canonicalize_ip, is_intrinsic_safe_ip, parse_target, IpSet, TargetAddr};
pub use udp::{
    build_dns_refused_reply, build_quic_version_negotiation_reply, classify_udp_probe,
    is_known_udp_scanner_probe, is_quic_scanner_signature, start_udp_sensor, UdpSensor,
};
