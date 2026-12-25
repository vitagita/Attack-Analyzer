//! Active TCP & UDP Decoy Port Listeners (zero false-positive honeypot ports).
//! Bounded concurrency (`Semaphore`), short read timeouts, realistic service banners,
//! payload capture, and instant banning of non-whitelisted external probes.

use chrono::Utc;
use serde::Serialize;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::{watch, Semaphore};
use tracing::{info, warn};

use crate::analyzer::{Engine, Event};

const MAX_CONCURRENT_TCP_DECOYS: usize = 64;
const DECOY_READ_TIMEOUT: Duration = Duration::from_secs(3);

#[derive(Debug, Clone, Serialize, Default)]
pub struct DecoyStats {
    pub tcp_ports: Vec<u16>,
    pub udp_ports: Vec<u16>,
    pub hits: u64,
}

#[derive(Clone)]
pub struct DecoyHandle {
    tcp_ports: Vec<u16>,
    udp_ports: Vec<u16>,
    hits: Arc<AtomicU64>,
    shutdown_tx: watch::Sender<bool>,
}

impl DecoyHandle {
    pub fn inactive() -> Self {
        let (tx, _rx) = watch::channel(false);
        Self {
            tcp_ports: Vec::new(),
            udp_ports: Vec::new(),
            hits: Arc::new(AtomicU64::new(0)),
            shutdown_tx: tx,
        }
    }

    pub fn stats(&self) -> DecoyStats {
        DecoyStats {
            tcp_ports: self.tcp_ports.clone(),
            udp_ports: self.udp_ports.clone(),
            hits: self.hits.load(Ordering::Relaxed),
        }
    }

    pub fn shutdown(&self) {
        let _ = self.shutdown_tx.send(true);
    }
}

pub fn parse_port_list(spec: &str) -> Vec<u16> {
    let mut out = Vec::new();
    for part in spec.split(',') {
        let t = part.trim();
        if let Ok(p) = t.parse::<u16>() {
            if p > 0 && !out.contains(&p) {
                out.push(p);
            }
        }
    }
    out
}

fn tcp_banner(port: u16) -> &'static [u8] {
    match port {
        23 | 2323 => b"Ubuntu 22.04.4 LTS\r\nlogin: ",
        2375 | 2376 => b"HTTP/1.1 404 Not Found\r\nContent-Type: application/json\r\nContent-Length: 29\r\n\r\n{\"message\":\"page not found\"}\n",
        6379 => b"-ERR unknown command\r\n",
        3306 => b"\x4a\x00\x00\x00\x0a8.0.36\x00",
        _ => b"SSH-2.0-OpenSSH_8.9p1\r\n",
    }
}

/// Starts async TCP and UDP decoy listeners on `0.0.0.0:<port>` (or `127.0.0.1:<port>` for tests).
pub async fn start_decoy_listeners(
    bind_ip: &str,
    tcp_ports: &[u16],
    udp_ports: &[u16],
    engine: Arc<Engine>,
) -> DecoyHandle {
    let (shutdown_tx, shutdown_rx) = watch::channel(false);
    let hits = Arc::new(AtomicU64::new(0));
    let sem = Arc::new(Semaphore::new(MAX_CONCURRENT_TCP_DECOYS));
    let mut active_tcp = Vec::new();
    let mut active_udp = Vec::new();

    for &port in tcp_ports {
        let addr = format!("{bind_ip}:{port}");
        let Ok(listener) = TcpListener::bind(&addr).await else {
            warn!("decoy TCP bind failed on {addr}");
            continue;
        };
        let bound_port = listener.local_addr().map(|a| a.port()).unwrap_or(port);
        active_tcp.push(bound_port);
        info!("decoy TCP listener active on {bind_ip}:{bound_port}");

        let eng = Arc::clone(&engine);
        let h = Arc::clone(&hits);
        let s = Arc::clone(&sem);
        let mut rx = shutdown_rx.clone();

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = rx.changed() => {
                        if *rx.borrow() {
                            break;
                        }
                    }
                    res = listener.accept() => {
                        let Ok((mut stream, peer)) = res else { continue; };
                        let ip = peer.ip().to_string();
                        if eng.is_whitelisted_str(&ip) {
                            continue;
                        }
                        let Ok(permit) = s.clone().try_acquire_owned() else {
                            continue;
                        };
                        let eng_c = Arc::clone(&eng);
                        let h_c = Arc::clone(&h);
                        tokio::spawn(async move {
                            let _p = permit;
                            let _ = stream.write_all(tcp_banner(bound_port)).await;
                            let mut buf = [0u8; 512];
                            let n = tokio::time::timeout(DECOY_READ_TIMEOUT, stream.read(&mut buf))
                                .await
                                .ok()
                                .and_then(|r| r.ok())
                                .unwrap_or(0);
                            h_c.fetch_add(1, Ordering::Relaxed);
                            let dur = eng_c.config().block_duration_seconds;
                            if !eng_c.is_learning_mode_active() {
                                eng_c.block_target_with_duration(
                                    &ip,
                                    &format!("decoy_tcp_port:{bound_port}"),
                                    1,
                                    dur,
                                );
                            }
                            eng_c.record_passive_event(Event {
                                id: String::new(),
                                timestamp: Utc::now(),
                                layer: "decoy_tcp".into(),
                                category: "decoy_port_probe".into(),
                                severity: "critical".into(),
                                source_ip: ip,
                                source_port: peer.port(),
                                target: format!("tcp/{bound_port}"),
                                action: if eng_c.is_learning_mode_active() {
                                    "learning_audit".into()
                                } else {
                                    "decoy_instant_ban".into()
                                },
                                details: format!("Connection to active TCP decoy port {bound_port} ({n}B payload)"),
                                payload_hex: hex::encode(&buf[..n]),
                                user_agent: String::new(),
                            });
                        });
                    }
                }
            }
        });
    }

    for &port in udp_ports {
        let addr = format!("{bind_ip}:{port}");
        let Ok(sock) = UdpSocket::bind(&addr).await else {
            warn!("decoy UDP bind failed on {addr}");
            continue;
        };
        let bound_port = sock.local_addr().map(|a| a.port()).unwrap_or(port);
        active_udp.push(bound_port);
        info!("decoy UDP listener active on {bind_ip}:{bound_port}");

        let eng = Arc::clone(&engine);
        let h = Arc::clone(&hits);
        let mut rx = shutdown_rx.clone();

        tokio::spawn(async move {
            let mut buf = [0u8; 1024];
            loop {
                tokio::select! {
                    _ = rx.changed() => {
                        if *rx.borrow() {
                            break;
                        }
                    }
                    res = sock.recv_from(&mut buf) => {
                        let Ok((n, peer)) = res else { continue; };
                        let ip = peer.ip().to_string();
                        if eng.is_whitelisted_str(&ip) {
                            continue;
                        }
                        h.fetch_add(1, Ordering::Relaxed);
                        let dur = eng.config().block_duration_seconds;
                        if !eng.is_learning_mode_active() {
                            eng.block_target_with_duration(
                                &ip,
                                &format!("decoy_udp_port:{bound_port}"),
                                1,
                                dur,
                            );
                        }
                        eng.record_passive_event(Event {
                            id: String::new(),
                            timestamp: Utc::now(),
                            layer: "decoy_udp".into(),
                            category: "decoy_port_probe".into(),
                            severity: "high".into(),
                            source_ip: ip,
                            source_port: peer.port(),
                            target: format!("udp/{bound_port}"),
                            action: if eng.is_learning_mode_active() {
                                "learning_audit".into()
                            } else {
                                "decoy_instant_ban".into()
                            },
                            details: format!("Datagram to active UDP decoy port {bound_port} ({n}B payload)"),
                            payload_hex: hex::encode(&buf[..n.min(256)]),
                            user_agent: String::new(),
                        });
                    }
                }
            }
        });
    }

    DecoyHandle {
        tcp_ports: active_tcp,
        udp_ports: active_udp,
        hits,
        shutdown_tx,
    }
}
