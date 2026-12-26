# 학습 및 로그

**언어 / Languages:** [English](Learning-and-Logs) · [Русский](RU-Learning-and-Logs) · [中文](ZH-CN-Learning-and-Logs) · [Español](ES-Learning-and-Logs) · [Français](FR-Learning-and-Logs) · [Deutsch](DE-Learning-and-Logs) · [Português](PT-BR-Learning-and-Logs) · [العربية](AR-Learning-and-Logs) · [हिन्दी](HI-Learning-and-Logs) · [日本語](JA-Learning-and-Logs) · **한국어**

학습 하위 시스템은 오탐을 줄이고 알려진 트래픽을 기준으로 탐지기 동작을 보정합니다.

## 학습 모드

학습 모드는 1시간에서 720시간까지 활성화할 수 있습니다:

```http
POST /api/v1/learning/mode
{"duration_hours":24}
```

학습 모드에서 표시된 이벤트는 감사 전용이며 스트라이크를 누적하거나 자동 차단을 트리거하지 않습니다.

## 원클릭 피드백

- **공격 아님(Not an attack)**: 대상 차단을 해제하고 해당되는 경우 허용 경로/코퍼스에 추가하며 관련 규칙을 비활성화하거나 감사 모드로 전환합니다.
- **공격 확인(Confirm attack)**: 대상을 차단하고 클러스터 델타를 전송하며 관련 규칙의 등급을 올립니다.

## 허용 경로

`allow_paths.json`에는 검증된 요청 경로가 포함됩니다. 허용 예외가 적용되기 전에도 경로 탐색(traversal), 인코딩, 셸 메타문자 및 제어 문자를 포함한 우회 형태는 여전히 검사됩니다.

## 클린 코퍼스

`clean_corpus.json`은 정상으로 확인된 요청을 FP 안전 게이트에 제공합니다. 또한 번들 재빌드 시 오탐이 다시 도입되는 것을 방지하는 데 사용됩니다.

## 로그 감시기

Pure Rust tail 감시기는 다음을 추적할 수 있습니다:

- Nginx 및 Angie
- SSH 및 SFTP 인증 로그
- FreePBX, FreeSWITCH 및 VoIP 로그
- 사용자 지정 선형 regex-automata 패턴

Python이나 셸 tail 래퍼 없이 logrotate 교체 및 inode 변경을 추적합니다.

## 보정

프로덕션 동작을 변경하기 전에 읽기 전용 로그 보정을 사용하세요:

```bash
./attack-analyzer --learn-log /var/log/nginx/access.log \
  --learn-format nginx \
  --learn-max-lines 100000
```

보정은 차단을 생성하거나 상태를 변경하지 않고 매칭 결과만 보고합니다.
