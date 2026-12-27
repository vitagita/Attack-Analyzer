# 센서 및 방화벽

**언어 / Languages:** [English](Sensor-and-Firewall) · [Русский](RU-Sensor-and-Firewall) · [中文](ZH-CN-Sensor-and-Firewall) · [Español](ES-Sensor-and-Firewall) · [Français](FR-Sensor-and-Firewall) · [Deutsch](DE-Sensor-and-Firewall) · [Português](PT-BR-Sensor-and-Firewall) · [العربية](AR-Sensor-and-Firewall) · [हिन्दी](HI-Sensor-and-Firewall) · [日本語](JA-Sensor-and-Firewall) · **한국어**

## AF_PACKET 센서

Linux용 패시브 센서는 `SOCK_RAW`와 `ETH_P_ALL`을 사용합니다. Ethernet II, VLAN 및 원시 L3 IPv4/IPv6 프레임을 파싱할 수 있습니다.

다음 설정으로 활성화합니다:

```bash
ATTACK_ANALYZER_SNIFF=true
ATTACK_ANALYZER_SNIFF_AUTOBAN=true
ATTACK_ANALYZER_IFACE=all
```

root 권한 또는 `CAP_NET_RAW`가 필요합니다.

## 탐지 신호

- TCP XMAS, NULL, SYN-FIN 및 대량 포트 스캔
- DPI 능동 프로브
- UDP/443의 GREASE QUIC 프로브
- SIP 스캐너
- HTTP-over-UDP 스캐너
- 평문 HTTP 익스플로잇 시그니처
- TLS ClientHello 메타데이터 및 핑거프린트 신호

이미 차단된 IP에서 반복적으로 유입되는 패킷은 `dropped_by_nft`로 표시되며 기존 TTL을 연장하지 않습니다.

## nftables

방화벽은 차단 및 화이트리스트 IPv4/IPv6 주소에 대해 이름 지정된 집합(named sets)을 사용합니다. 업데이트는 50 ms마다 배치 처리되며 카운터는 5초마다 수집됩니다.

규칙 순서는 다음과 같습니다:

1. Established/related 연결
2. 화이트리스트
3. `counter drop`이 적용된 차단 IP/CIDR 집합

root 권한 또는 `CAP_NET_ADMIN`이 필요합니다.

## CIDR 중첩 처리

차단 집합은 구간 중첩 오류를 피하기 위해 `auto-merge`를 사용하지 않습니다. 넓은 CIDR을 추가하기 전에 겹치는 단일 IP 항목을 먼저 제거하세요.

## iptables 폴백

nftables를 사용할 수 없는 경우 분석기는 IPv4 및 IPv6용 `ATTACK_ANALYZER` 체인을 유지할 수 있습니다. 이 폴백은 구형 iptables 버전에서 호환성 제한이 있습니다.

## PPS 급증 추적 (Smokescreen CMS)

고정 크기 128 KB Count-Min Sketch와 16슬롯 Space-Saving Top-K 추적기가 `ATTACK_ANALYZER_UNDER_ATTACK_PPS`(기본값 `5000`) 기준으로 트래픽을 감시합니다. 임계값을 초과하면 에이전트는 `peak_at`, `total_wave_packets`, `heavy_hitters_seen`, `top_proto_ports`(예: `443/udp`, `443/syn`), `top_sources`, `smokescreen_events`, `wave_bans`를 기록합니다.

높은 PPS만으로는 주소를 차단하지 않으며, 시그니처나 L4 휴리스틱에 일치하는 트래픽만 차단합니다. `ATTACK_ANALYZER_AUTO_AGG_24`(예: `5`)를 설정하면 60초 안에 해당 수만큼의 고유 공격자가 유입될 때 IPv4 `/24` 대역을 자동 차단합니다(화이트리스트와 겹치는 대역은 거부됨).

`AF_PACKET`과 `nftables`는 Linux 전용입니다.

## UDP 센서 및 디코이

선택적 UDP 리스너는 QUIC, DNS 또는 SIP 모방(mimicry)을 제공할 수 있습니다. 응답 크기는 절대 프로브 크기를 초과할 수 없으며, 각 IP는 2초당 최대 1회의 모방 응답으로 제한됩니다.

능동 TCP/UDP 디코이 포트는 `ATTACK_ANALYZER_DECOY_TCP` 및 `ATTACK_ANALYZER_DECOY_UDP`를 통해 설정할 수도 있습니다.
