# Cuttle — Claude Code 프로젝트 지침

외부 LLM API 앞단의 마스킹 게이트웨이입니다. 현재 상태와 남은 일은 `docs/HANDOFF.md`를 먼저 읽으세요.

## 구조
- Rust 워크스페이스. 크레이트는 `crates/cuttle-guard` 하나 (Anthropic Messages API 호환 프록시).
- 문서: `docs/proposal.md`(제안서 v0.2), `docs/review-notes.md`, `docs/enforcement.md`, `docs/HANDOFF.md`.

## 명령
- 테스트: `cargo test` (전부 통과해야 함)
- 알려진 우회 사례: `cargo test --test known_bypasses -- --ignored` (현재 9개 실패가 정상)
- 린트: `cargo clippy --all-targets` (경고 0 유지), `cargo fmt`
- 실행: `cargo run -- serve -c cuttle.local.toml` (환경변수 `CUTTLE_HMAC_KEY`, `CUTTLE_UPSTREAM_API_KEY` 필요)

## 반드시 지킬 보안 불변식
1. **자격증명은 복원용 매핑을 만들지 않는다.** `Kind::Credential`은 되돌릴 수 없는 `CUTTLE_REDACTED_*` 마커로만 치환한다.
2. **복원은 이번 요청에서 만든 매핑만 사용한다.** 다른 출처의 가명은 복원하지 않는다.
3. **PII는 기본 `text_only`**: tool_use 인자에는 복원하지 않는다.
4. **가명은 HMAC으로 결정론적이어야 한다.** 같은 입력은 바이트 단위로 같은 업스트림 페이로드를 만든다(프롬프트 캐시).
5. **fail-closed**: 모르는 엔드포인트, 필드, 블록 타입, 스캔할 수 없는 콘텐츠는 통과시키지 말고 스캔하거나 차단한다.
6. **원문은 로그·디스크에 남기지 않는다.** 감사 로그에는 라벨, 건수, 키 기반 HMAC 지문만 기록한다.

## 작업 규칙
- 새 탐지·처리 경로를 추가하면 "원문이 업스트림 페이로드에 남지 않는다"는 테스트를 함께 추가한다.
- 우회 사례를 고치면 `tests/known_bypasses.rs`의 해당 `#[ignore]`를 지운다. 새로 찾은 우회는 같은 파일에 `#[ignore]` 테스트로 추가한다.
- 정규식은 `regex` 크레이트만 쓴다(선형 시간, ReDoS 방지).
- `unsafe` 코드는 쓰지 않는다. 단, "unsafe 없음"을 안전 보증으로 간주하지 않는다(컴파일러 soundness 버그와 공급망 위험, HANDOFF §5.2).
- 사내 사전·실제 키가 담긴 설정 파일은 커밋하지 않는다(`*.local.toml` 사용).
- 문서는 한국어로 쓴다.
