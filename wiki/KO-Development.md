# 개발

**언어 / Languages:** [English](Development) · [Русский](RU-Development) · [中文](ZH-CN-Development) · [Español](ES-Development) · [Français](FR-Development) · [Deutsch](DE-Development) · [Português](PT-BR-Development) · [العربية](AR-Development) · [हिन्दी](HI-Development) · [日本語](JA-Development) · **한국어**

## 요구 사항

- Rust 2021 툴체인
- 빌드 호스트에 캐시된 오프라인 Cargo 의존성
- 내장 JavaScript 검증 전용 Node.js
- 패킷/방화벽 통합 테스트를 위한 Linux 권한

## 빌드 및 테스트

```bash
cargo check --all-targets
cargo test --offline --all-targets
cargo build --release --offline
```

재현 가능한 저장소 빌드를 위해 오프라인 플래그를 사용하세요.

## 내장 UI 검증

```bash
awk '/<script>/{flag=1;next}/<\/script>/{flag=0}flag' web/index.html > /tmp/aa.js
node --check /tmp/aa.js
rm -f /tmp/aa.js
```

## 벤치마크

```bash
cargo run --release --example bench_sigdb
```

## 테스트 위치

- 통합 테스트: `tests/`
- 시그니처 성능 벤치마크: `examples/bench_sigdb.rs`
- 파싱 및 상태 동작 검증: 모듈 수준 단위 테스트

## 프로덕션 변경 전 체크리스트

1. 변경된 동작에 대한 집중 테스트 추가
2. 모든 타깃 테스트 실행
3. 릴리스 바이너리 빌드
4. UI 코드가 변경된 경우 내장 JavaScript 검증
5. 화이트리스트 및 클러스터 불변식 확인
6. 피드 코드가 변경된 경우 시그니처 번들 빌드 및 검증
7. 번들 승격 시 FP 안전 게이트 및 카나리 롤아웃 사용

## 기여 경계

- Pure Rust 전용: Python 런타임, 임포터, 빌드 스크립트 또는 설치 스크립트 금지
- 화이트리스트 및 오염 방지 불변식 유지
- 비밀 값은 소스 제어 외부에 보관
- 관련 없는 워크트리나 운영자 인프라는 수정하지 않음
