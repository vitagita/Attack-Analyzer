# OBWG Attack Analyzer Constitution & Engineering Specification

## Core Principles

### I. Pure Rust Zero-GC Performance & Set-Oriented Data Structures
- The project is implemented in **Pure Rust** (zero C/FFI runtime dependencies: `rustls` instead of OpenSSL, pure-Rust `aho-corasick` / `regex-automata` / `ipnet` / `tokio` / `axum`), producing a single compact binary with deterministic, GC-free latency under DDoS and high-concurrency loads.
- **Lists/Sets Over Single Entries (Mandatory):**
  - IP/CIDR blacklists and whitelists MUST operate on **set structures** (`IpSet`: O(1) `HashSet<IpAddr>` + CIDR prefix lists / LPM trie), supporting both individual IPs and whole subnets (`/24`, `/16`, IPv6 `/48`) as well as batch operations (`block-batch`).
  - Linux kernel firewall enforcement MUST use **batched `nftables` named sets** (`type ipv4_addr; flags interval, timeout;`, atomic `nft -f -` transactions drained every 50ms) rather than per-IP `fork/exec` rules, with `iptables`/`ip6tables` retained only as fallback when `nft` is unavailable.
  - Signature and trap matching MUST compile patterns into **multi-pattern structures** (SIMD `aho-corasick`, prefix tries, header maps, `regex-automata` DFA/RegexSet with zero ReDoS backtracking) swapped atomically on reload.
- All in-memory telemetry structures MUST remain strictly bounded: strike table capped (`max_strikes = 16384`, TTL `5m`), event ring capped (`250` entries), dedicated **protected `critical_incidents` lane** (`250` entries — immune to eviction by low/medium flood noise), bounded alert channels (separate priority channel for `critical` exploits vs `high` noise), and bounded SSE broadcast buffers.

### II. Safety-First Whitelist, Isolation & Anti-Amplification Invariants
- **Unbreakable Whitelist:** Loopback (`127.0.0.0/8`, `::1`), RFC 1918 private networks (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`), link-local, operator range `188.143.0.0/16`, configured `whitelist_cidrs`, and dynamic `trusted_ips` MUST NEVER be trapped, auto-banned, or manually blocked. Any CIDR ban overlapping a whitelisted range MUST be rejected. Adding a CIDR or trusted IP MUST immediately unban any matching currently blocked IP/CIDR.
- **Kernel Firewall Isolation:** Linux firewall integration MUST remain opt-in (`--firewall`, root Linux only), MUST place `whitelist_v4`/`whitelist_v6` `accept`/`RETURN` rules BEFORE any `drop` rule in chain `ATTACK_ANALYZER` / table `inet attack_analyzer`, and MUST NEVER collide with OBWG's `OBWG_HONEYPOT` / `obwg_honeypot` chains or Nginx `$obwg_trap_*` variables.
- **Reverse-Proxy Spoofing Guard:** `X-Real-IP` and `X-Forwarded-For` headers MUST ONLY be trusted when the direct TCP peer (`SocketAddr`) is loopback or private LAN.
- **UDP Anti-Amplification:** Every UDP mimicry response (`quic_h3`, `dns_refused`, `sip_404`) MUST strictly obey `reply.len() <= probe.len()` and per-source rate limiting (`>= 2s` between replies).
- **False-Positive Guards:** Detection signatures MUST enforce explicit context exclusions (e.g., Git web repository viewer routes `/src/`, `/raw/`, `/blob/`, `/blame/` for `.php`/script probes) and authenticated management API bypasses.

### III. Spec-Driven Full-Stack & Cluster Extensibility (TCP + UDP + HTTP, Agent + Central Server)
- Every major capability MUST follow the Spec-Kit lifecycle: Constitution -> Specification (`specs/<NNN-feature>/spec.md`) -> Plan (`plan.md`) -> Tasks (`tasks.md`) -> Implementation -> Verification.
- **Local-First Autonomy (Cluster Invariant):** In distributed `agent` + `server` deployments, edge agents MUST NEVER depend on synchronous RPC to the Central Server on the hot traffic path; they MUST maintain local compiled signature bundles and local `nftables` sets so protection remains 100% operational during Central Server downtime or DDoS. Central bans MUST enforce Anti-Poisoning checks against the global Whitelist (including all cluster node IPs and `188.143.0.0/16`).
- **Smokescreen DDoS Resilience:** Flood noise MUST be aggregated (`flood_summary`) and counted in bounded fixed-memory sketches (`Count-Min Sketch`), while critical exploits (`CISA KEV`, RCE, Honeytoken, `smokescreen_suspect`) ALWAYS flow through protected priority event and alert lanes that flood traffic cannot evict.
- Planned progression:
  - `001-attack-analyzer-core` *(Implemented v2.0.0)*: Pure Rust standalone engine, set-based IP/CIDR blacklists & batch `nftables` sets, SIMD HTTP/CVE traps, UDP/DPI sensor & mimicry, REST/SSE API, embedded Liquid Stealth UI.
  - `002-exploit-signature-db` *(Specified / Draft)*: Unified versioned Exploit Signature Database (`http` + `tcp` + `udp` + `l4`), CISA KEV + EPSS + Nuclei + OWASP CRS + ET Open + Custom importers, SIMD `aho-corasick` + `regex-automata` compiler, signed bundles (`manifest + sha256`), `audit`/`strike`/`instant_ban` modes, Nginx `mirror` `/api/v1/inspect`.
  - `003-agent-server-cluster` *(Specified / Draft)*: Single binary in `--mode standalone|server|agent`, Local-First edge agents, collective IP/CIDR ban delta sync, signed signature bundle distribution, cross-node low-and-slow correlation, Anti-Poisoning & per-agent token revocation.
  - `004-tcp-udp-packet-sensor` *(Specified / Draft)*: Passive `AF_PACKET` (`TPACKET_V3`) & optional eBPF XDP (`aya`) full-stack TCP+UDP capture, L4 port-scan/flood & Smokescreen DDoS detector (Count-Min Sketch + `/24` auto-aggregation), active TCP/UDP decoy listeners, TLS JA3/JA4 + SNI & L7 protocol decoders.

### IV. Verification & Profiler-Gated Quality Standard
- Every change MUST pass:
  1. `cargo clippy --all-targets` (no warnings in core logic)
  2. `cargo test --all-targets`
  3. `cargo build --release`
- Hot-path changes (IP/CIDR lookup, UDP classification, SIMD signature matching, packet capture, SSE fan-out) MUST include benchmark verification (`cargo bench` / criterion) and memory/task leak verification prior to release.
- Changes to this repository MUST NEVER mutate sibling repositories (`../obwg`, `../web-ui_obwg`).

### V. Standalone Operability & Security-by-Default
- Management endpoints (`/api/v1/*` except `/api/v1/health`) MUST enforce constant-time Bearer token verification (`subtle::ConstantTimeEq`) by default; disabling auth requires an explicit `--no-auth` flag.
- On-disk state (`state.json`) MUST be written atomically (`*.tmp` with `0600` permissions + `rename`).
- The embedded **Liquid Stealth** Web UI (`web/index.html`, embedded via `include_str!`) MUST require zero external CDN assets and update in real time via SSE (`/api/v1/stream`).

## Technology Stack & Build Specification

- **Language & Runtime:** Rust (`edition = "2021"`, local toolchain `rustc 1.100.0` / `cargo 1.100.0` on Apple Silicon `darwin/arm64`), async runtime `tokio`, HTTP/SSE `axum`, SIMD multi-pattern `aho-corasick`, CIDR sets `ipnet`, pure-Rust TLS `reqwest` (`rustls-tls`).
- **Default Listeners:** HTTP/API/UI/Traps `127.0.0.1:9095`; optional standalone UDP sensor (`--udp`, disabled unless set).
- **Linux Cross-Compilation / Build:** Build natively on Linux (`cargo build --release`) or cross-compile from macOS using `cargo-zigbuild` / `musl` targets (`x86_64-unknown-linux-musl`, `aarch64-unknown-linux-musl`).
- **Deployment Artifacts:** `deploy/nginx/attack-analyzer-maps.conf`, `deploy/nginx/attack-analyzer-traps.conf`, `deploy/systemd/attack-analyzer.service`.

## Governance

- This Constitution supersedes ad-hoc conventions in `obwg-attack-analyzer`.
- Amendments require updating this document with a bumped semantic version and `Last Amended` date, and keeping [`AGENTS.md`](../../AGENTS.md) synchronized.

**Version**: 2.1.0 | **Ratified**: 2026-12-22 | **Last Amended**: 2026-12-22
