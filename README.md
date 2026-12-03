# Cuttle

외부 LLM API 앞단에서 사내 기밀을 가명으로 치환해 보내고, 응답은 정책이 허용하는 범위에서만 원문으로 복원하는 마스킹 게이트웨이입니다.

- 제안서: [`docs/proposal.md`](docs/proposal.md) · 검토 의견: [`docs/review-notes.md`](docs/review-notes.md)
- 강제 방안(MCP 우회·복원 유출 대응): [`docs/enforcement.md`](docs/enforcement.md)
- **인수인계·현재 상태·남은 일**: [`docs/HANDOFF.md`](docs/HANDOFF.md)

## Phase 1 PoC: `cuttle-guard`

Rust로 작성한 Anthropic Messages API 호환 프록시입니다.

| 기능 | 상태 |
| :--- | :--- |
| `/v1/messages` 비스트리밍·스트리밍(SSE) 중계, `count_tokens`, `models` | 구현 |
| 1단계 정형 규칙: 클라우드·SaaS 키, JWT, 개인키, `password=` 류, 이메일, 휴대폰, 주민번호, 카드번호(Luhn), 사설 IP, 내부 도메인 | 구현 |
| 2단계 사내 사전: Aho-Corasick, 대소문자·`snake_case`·`camelCase`·띄어쓰기 변형, 한국어 조사 경계 | 구현 |
| 결정론적 HMAC 가명 (턴 간 일관성·프롬프트 캐시 유지) | 구현 |
| 블록 단위 해시 캐시 (매 턴 재전송되는 이력은 다시 스캔하지 않음) | 구현 |
| 스트리밍 홀드백 버퍼 복원 (text_delta, input_json_delta) | 구현 |
| 복원 정책: 자격증명 복원 불가, PII는 텍스트에서만, 요청 범위 매핑 | 구현 |
| Block 정책, 사내 토큰 인증·업스트림 키 보관, 엔드포인트 허용 목록 | 구현 |
| 비식별 감사 로그 (키 기반 HMAC 지문, JSON lines) | 구현 |
| 3단계 사내 LLM 탐지, OpenAI 호환 API, MCP 서버·Skill, 조사 보정 | Phase 2 |

Phase 1은 **볼트가 필요 없습니다.** 코딩 에이전트는 매 턴 전체 대화를 다시 보내므로 복원에 필요한 원문이 항상 요청 안에 있고, 가명은 HMAC으로 결정되기 때문입니다. 게이트웨이는 상태를 갖지 않으며(캐시 제외), 원문을 디스크에 쓰지 않습니다. 독립된 `mask`/`unmask` 호출이 필요한 MCP 경로(Phase 2)에서는 암호화 볼트가 필요합니다.

### 빌드와 테스트

```bash
cargo test            # 단위 19개 + 게이트웨이 종단간 5개 + 우회 기준선 1개
cargo test --test known_bypasses -- --ignored   # 알려진 우회 사례 9개 (현재 실패가 정상)
cargo build --release
```

### 실행

```bash
cp cuttle.example.toml cuttle.toml          # 사전·내부 도메인·클라이언트 편집
export CUTTLE_HMAC_KEY=$(openssl rand -hex 32)   # 운영에서는 KMS/시크릿 매니저에서 주입
export CUTTLE_UPSTREAM_API_KEY=sk-ant-...        # 실제 키는 게이트웨이만 보유
echo -n 'alice-internal-token' | ./target/release/cuttle-guard hash-token   # → [[clients]].token_sha256
./target/release/cuttle-guard serve -c cuttle.toml
```

Claude Code에서 사용:

```bash
ANTHROPIC_BASE_URL=http://127.0.0.1:8787 ANTHROPIC_API_KEY=alice-internal-token claude
```

규칙 튜닝용 스캔:

```bash
echo '알파에서는 DB_PASSWORD=Tr0ub4dor&3xyz, kim@company.co.kr' | ./target/release/cuttle-guard scan -c cuttle.toml
# 출력 예 (id는 HMAC 키에 따라 달라짐):
# prjevxpe62에서는 DB_PASSWORD=CUTTLE_REDACTED_SECRET_ASSIGNMENT_hq6dwm52, user-tsapyk@example.invalid
```

### 가명 형식

| 유형 | 예시 | 복원 |
| :--- | :--- | :--- |
| 자격증명 | `CUTTLE_REDACTED_AWS_ACCESS_KEY_k7q2m3ab` | 불가 (매핑 없음) |
| 이메일 / 전화 / 주민번호 / 카드 | `user-k7q2m3@example.invalid`, `phone-k7q2m3` | 텍스트만 |
| 사설 IP / 내부 호스트 | `ip-k7q2m3.cuttle.invalid`, `host-k7q2m3.cuttle.invalid` | 텍스트·tool 인자 |
| 사전 용어 | `alpha_service` → `prjk7q2m31_service`, `AlphaService` → `Prjk7q2m31Service` | 항목별 설정 |

### 알려진 한계 (Phase 1)

- 이미지·PDF(base64)는 스캔하지 않습니다. 이미지는 기본 허용, 문서는 기본 차단입니다(`[policy]`).
- 한국어 조사 보정은 없습니다. 가명 뒤 조사가 원문 받침과 맞지 않을 수 있습니다(예: `오리온는`).
- `thinking` 블록은 서명 때문에 수정하지 않으므로 가명이 그대로 보입니다.
- 실제 Anthropic API·Claude Code와의 종단간 검증은 아직 하지 않았습니다(테스트는 모의 업스트림 기준).
- 알려진 마스킹 우회 9건이 있습니다(객체 키, `thinking`, 모르는 최상위 필드, 도구 스키마, base64, 유니코드 회피, 블록 분할). [`docs/HANDOFF.md`](docs/HANDOFF.md) §5 참고.
