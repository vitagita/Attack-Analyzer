# 설치

**언어 / Languages:** [English](Installation) · [Русский](RU-Installation) · [中文](ZH-CN-Installation) · [Español](ES-Installation) · [Français](FR-Installation) · [Deutsch](DE-Installation) · [Português](PT-BR-Installation) · [العربية](AR-Installation) · [हिन्दी](HI-Installation) · [日本語](JA-Installation) · **한국어**

## 요구 사항

- Linux 또는 지원되는 Unix 계열 운영 체제
- 번들 활성화 프로세스 기준 최소 128 MiB RAM
- 방화벽 연동을 위한 `nftables` 또는 `iptables`
- 방화벽 변경을 위한 root 권한 또는 `CAP_NET_ADMIN`
- `AF_PACKET`을 위한 root 권한 또는 `CAP_NET_RAW`
- 다중 노드 배포를 위한 별도의 클러스터 에이전트 토큰

## 오프라인 배포

저장소 릴리스 tarball에는 `attack-analyzer` 바이너리, 시그니처 번들, systemd 유닛 및 설치 안내서가 포함되어야 합니다. 대상 호스트로 복사한 뒤 설치 전에 `SHA256SUMS`를 검증하세요.

```bash
tar -tzf attack-analyzer-v2.0.0.tar.gz
sha256sum -c SHA256SUMS
```

## 독립형(Standalone)

```bash
ATTACK_ANALYZER_MODE=standalone \
ATTACK_ANALYZER_HTTP=127.0.0.1:9095 \
ATTACK_ANALYZER_STATE=/var/lib/attack-analyzer/state.json \
ATTACK_ANALYZER_TOKEN="<ADMIN_TOKEN>" \
./attack-analyzer
```

`--no-auth`는 로컬 개발 전용입니다.

## 중앙 서버

```bash
ATTACK_ANALYZER_MODE=server \
ATTACK_ANALYZER_HTTP=0.0.0.0:777 \
ATTACK_ANALYZER_STATE=/var/lib/attack-analyzer/state.json \
ATTACK_ANALYZER_TOKEN="<ADMIN_TOKEN>" \
ATTACK_ANALYZER_AGENT_TOKEN="<AGENT_TOKEN>" \
./attack-analyzer
```

중앙 서버가 의도적으로 엣지 방화벽 역할을 하지 않는 한 `nftables`를 활성화하지 마세요. 프로덕션 서버는 일반적으로 `--firewall=false`를 사용합니다.

## 엣지 에이전트

```bash
ATTACK_ANALYZER_MODE=agent \
ATTACK_ANALYZER_SERVER_URL="http://10.0.0.1:777" \
ATTACK_ANALYZER_AGENT_ID="edge-01" \
ATTACK_ANALYZER_REGION="EU" \
ATTACK_ANALYZER_AGENT_TOKEN="<AGENT_TOKEN>" \
ATTACK_ANALYZER_HTTP=0.0.0.0:9095 \
ATTACK_ANALYZER_SNIFF=true \
ATTACK_ANALYZER_SNIFF_AUTOBAN=true \
ATTACK_ANALYZER_IFACE=eth0 \
ATTACK_ANALYZER_UNDER_ATTACK_PPS=15000 \
ATTACK_ANALYZER_AUTO_AGG_24=5 \
ATTACK_ANALYZER_FIREWALL=true \
./attack-analyzer
```

내부 VPN이나 루프백 트래픽이 PPS 측정값을 부풀리지 않도록 `ATTACK_ANALYZER_IFACE`를 외부 NIC로 설정하세요.

## HTTPS 미러

`:443` 요청이 `POST /api/v1/inspect`로 복사되도록 Nginx 또는 Angie 미러 구성을 배치하세요. 분석기가 중단되어도 항상 `204 No Content`를 반환하도록 fail-open으로 유지하세요. 자세한 내용은 [프로토콜 문서](../docs/protocols.md)를 참고하세요.

## systemd

예제 유닛은 [`deploy/systemd`](../deploy/systemd/)에 있습니다. 업데이트 서비스와 타이머는 설정된 UTC 일정에 따라 피드 갱신 및 번들 게시를 실행해야 합니다.
