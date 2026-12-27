# 문제 해결

**언어 / Languages:** [English](Troubleshooting) · [Русский](RU-Troubleshooting) · [中文](ZH-CN-Troubleshooting) · [Español](ES-Troubleshooting) · [Français](FR-Troubleshooting) · [Deutsch](DE-Troubleshooting) · [Português](PT-BR-Troubleshooting) · [العربية](AR-Troubleshooting) · [हिन्दी](HI-Troubleshooting) · [日本語](JA-Troubleshooting) · **한국어**

## 상태 확인

```bash
curl http://127.0.0.1:9095/api/v1/health
```

런타임 세부 정보는 관리자 Bearer 토큰과 함께 `/api/v1/status`를 사용하세요.

## 인증 실패

- 관리자 엔드포인트의 `ATTACK_ANALYZER_TOKEN` 확인
- 클러스터 엔드포인트의 `ATTACK_ANALYZER_AGENT_TOKEN` 확인
- 해지된 에이전트는 `/api/v1/cluster/agents`에서 확인
- 브라우저 EventSource 요청은 `?token=`을 사용할 수 있음

## 방화벽이 트래픽을 차단하지 않음

다음을 확인하세요:

- 프로세스에 root 권한 또는 `CAP_NET_ADMIN`이 있는지
- `ATTACK_ANALYZER_FIREWALL=true` 설정 여부
- nftables 또는 iptables 설치 여부
- 대상이 화이트리스트에 포함되어 있지 않은지
- 기존 차단 TTL이 영구적이거나 요청한 차단보다 길지 않은지
- 넓은 CIDR에 대해 구간 중첩이 없는지

## 패킷 센서가 트래픽을 감지하지 못함

다음을 확인하세요:

- 프로세스에 root 권한 또는 `CAP_NET_RAW`가 있는지
- `ATTACK_ANALYZER_SNIFF=true` 설정 여부
- 인터페이스 설정이 올바른지
- 미러링된 트래픽이 노드에 도달하는지
- 호스트가 원시 소켓 접근 권한이 없는 컨테이너 내부에 있지 않은지

## 에이전트가 오프라인 상태임

다음을 확인하세요:

- `ATTACK_ANALYZER_SERVER_URL`
- `ATTACK_ANALYZER_AGENT_ID`
- 클러스터 토큰 불일치 여부
- 서버 연결 가능 여부
- 에이전트 하트비트 로그

## 번들 검증 실패

다음을 확인하세요:

- 공개 키가 서명용 개인 키와 일치하는지
- 번들의 SHA-256 및 Ed25519 값이 손상되지 않았는지
- 번들 디렉터리를 읽을 수 있는지
- 롤백용 이전 번들이 존재하는지

## 정상 트래픽에 잘못된 `DDoS` 배지가 표시됨

- 내부 VPN이나 루프백 패킷이 집계되지 않도록 `ATTACK_ANALYZER_IFACE`를 외부 NIC(예: `eth0` 또는 `ens160`)로 설정하세요.
- `ATTACK_ANALYZER_UNDER_ATTACK_PPS`를 노드의 평소 피크 트래픽보다 높게 올리세요.
- 에이전트 카드의 파동 세부 정보를 확인하세요. 위협 `0`, 차단 `0`으로 표시되면 해당 급증은 정상 트래픽입니다.

## Telegram 알림이 전송되지 않음

다음을 확인하세요:

- 봇 토큰 및 채팅 ID
- `ATTACK_ANALYZER_TG_API_BASE`
- 카테고리 정책 및 요약 간격
- 클러스터 릴레이 연결 가능 여부 (PNG 차트의 경우 릴레이 에이전트가 `photo_b64`를 지원하는 빌드인지 확인하세요)

실제 봇 토큰이나 개인 키를 GitHub 이슈나 로그 발췌문에 절대 붙여넣지 마세요.
