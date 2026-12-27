# 아키텍처

**언어 / Languages:** [English](Architecture) · [Русский](RU-Architecture) · [中文](ZH-CN-Architecture) · [Español](ES-Architecture) · [Français](FR-Architecture) · [Deutsch](DE-Architecture) · [Português](PT-BR-Architecture) · [العربية](AR-Architecture) · [हिन्दी](HI-Architecture) · [日本語](JA-Architecture) · **한국어**

![OBWG Attack Analyzer Architecture](../docs/images/architecture-overview.jpg)

분석기는 세 가지 모드를 가진 단일 Pure Rust 바이너리로 실행됩니다:

- **독립형(`standalone`)**: 단일 프로세스에서 로컬 탐지, 방화벽, 영구 저장, UI 및 API 제공
- **서버(`server`)**: 클러스터 제어 평면, 에이전트 레지스트리, 차단 델타 저널, 시그니처 제어 및 UI
- **에이전트(`agent`)**: 주기적 서버 동기화를 동반한 로컬 우선(local-first) 탐지 및 방화벽 제어

```mermaid
flowchart TD
  Traffic[네트워크 트래픽] --> Packet[AF_PACKET 또는 HTTPS 미러]
  Packet --> Detector[L4, UDP, HTTP 및 시그니처 탐지기]
  Detector --> Engine[엔진 및 화이트리스트 검사]
  Engine -->|신규 차단| Firewall[nftables 또는 iptables 배치]
  Engine --> Events[이벤트 레인 및 SSE]
  Engine --> Cluster[클러스터 보고 또는 차단 델타]
  Cluster --> Agents[다른 에이전트]
  Events --> Telegram[Telegram 정책 및 요약]
```

## 탐지 흐름

1. Ethernet/VLAN 또는 원시 IP 프레임을 파싱합니다.
2. TCP 이상 징후, UDP 프로브, 평문 HTTP, TLS 메타데이터 또는 미러링된 HTTPS 요청을 탐지합니다.
3. 시그니처 데이터베이스를 통해 입력을 정규화하고 평가합니다.
4. 화이트리스트, 학습, 감사 및 영구 차단 규칙을 적용합니다.
5. 이벤트를 기록하고 적절한 경우 로컬 방화벽 차단을 적용합니다.
6. 이벤트를 SSE, Telegram 및 클러스터 동기화로 전송합니다.

## 핵심 모듈

| 영역 | 역할 |
|---|---|
| `src/analyzer/engine.rs` | 점수 계산, 스트라이크, TTL, 화이트리스트, 이벤트 레인 |
| `src/analyzer/ipset.rs` | IP/CIDR 매칭 및 중첩 검사 |
| `src/analyzer/firewall.rs` | nftables/iptables 배치 업데이트 및 카운터 |
| `src/analyzer/sniffer.rs` | 패시브 Linux `AF_PACKET` 캡처 및 `--iface` 바인딩 |
| `src/analyzer/smokescreen.rs` | Count-Min Sketch (128 KB), Space-Saving Top-K (16슬롯), `top_proto_ports`, `/24` 집계 |
| `src/analyzer/tls_fp.rs` | TLS `ClientHello` 파싱 (`SNI`, `ALPN`, `JA3`, `JA4`) |
| `src/analyzer/l7_proto.rs` | L7 프로브 (SSH, Redis, Docker API, SMB, RDP, NTP, SNMP, SSDP, Memcached, DNS `ANY`) |
| `src/analyzer/netflow.rs` | NetFlow v5/v9 및 IPFIX 수집기 |
| `src/analyzer/decoy.rs` | 활성 TCP/UDP 디코이 리스너 |
| `src/analyzer/udp.rs` | UDP 프로브 분류 및 모방(mimicry) |
| `src/analyzer/log_watch.rs` | logrotate 지원 `tail -F` 감시기 |
| `src/sigdb/` | 규칙 컴파일, 피드, 번들, 학습 |
| `src/cluster/` | 하트비트, `wave`, `pps_history`, 델타 및 번들 배포 |
| `src/server/` | REST, SSE, UI, Telegram (`sendPhoto`), PNG 차트 렌더러, FastNetMon, SSH 배포 |
| `src/store/` | 원자적 `state.json` 영구 저장 |

## 보안 불변식

- 루프백 및 RFC1918 대역은 절대 차단 대상이 되지 않습니다.
- 화이트리스트 검사는 설정된 CIDR, 신뢰 IP 및 등록된 에이전트 주소를 포괄합니다.
- 영구 차단 및 더 긴 TTL 차단은 절대 하향 조정되지 않습니다.
- 감사 및 학습 이벤트는 스트라이크를 누적하거나 자동 차단하지 않습니다.
- 서버 자동 차단은 반드시 클러스터 차단 델타 저널을 통해 게시되어야 합니다.
- 이미 차단된 IP에서 드롭된 패킷은 재차단하지 않고 `dropped_by_nft`로 집계됩니다.
- Bearer 토큰은 상수 시간(constant-time)으로 비교됩니다.

## 운영 버퍼

- `strikes`: 제한된 크기 및 짧은 수명
- `events`: 제한된 링 버퍼
- `critical_incidents`: 보호되는 고우선순위 레인
- `deltas`: 전체 동기화 폴백을 지원하는 제한된 클러스터 저널
- HTTPS 검사: 최대 64 KiB
- 패시브 HTTP 페이로드: 최대 2 KiB
