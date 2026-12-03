# Cuttle 인수인계 문서 (2026-12-03)

클라우드 세션에서 진행한 모든 작업을 개인 PC에서 이어가기 위한 문서입니다. 이 파일 하나만 읽으면 현재 상태, 실행 방법, 남은 일을 모두 알 수 있도록 정리했습니다.

---

## 1. 저장소 위치

| 항목 | 값 |
| :--- | :--- |
| GitHub 저장소 | https://github.com/kkcskill-dot/cuttle |
| 작업 브랜치 | `ccr-5098680f-vafxzg` |
| 브랜치 보기 | https://github.com/kkcskill-dot/cuttle/tree/ccr-5098680f-vafxzg |
| 커밋 기록 | https://github.com/kkcskill-dot/cuttle/commits/ccr-5098680f-vafxzg |
| 이 문서 | https://github.com/kkcskill-dot/cuttle/blob/ccr-5098680f-vafxzg/docs/HANDOFF.md |

저장소에는 아직 기본 브랜치(`main`)가 없고, 모든 작업이 위 브랜치에만 있습니다. 비공개 저장소라면 GitHub 로그인(또는 `gh auth login`)이 필요합니다.

### 커밋 기록

| 커밋 | 내용 |
| :--- | :--- |
| `def8940` | 원본 제안서 초안(v0.1) |
| `a0c2cf3` | 제안서 v0.2 개정 + 검토 의견 |
| `2de47f0` | Phase 1 PoC (`cuttle-guard`, Rust) + 강제 방안 문서 |
| (이 커밋) | 인수인계 문서, CLAUDE.md, 알려진 우회 사례 테스트 |

---

## 2. PC로 가져오기

### 2.1 클론

```bash
git clone -b ccr-5098680f-vafxzg https://github.com/kkcskill-dot/cuttle.git
cd cuttle
```

### 2.2 (권장) 기본 브랜치 정리

브랜치 이름이 클라우드 세션용이라 PC에서 계속 쓰기 불편합니다. `main`으로 만들어 두는 것을 권합니다.

```bash
git checkout -b main
git push -u origin main
# 이후 GitHub 저장소 Settings → General → Default branch를 main으로 변경
```

### 2.3 Rust 설치

클라우드 세션은 Rust 1.97로 빌드·테스트했습니다.

- macOS / Linux: `curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh`
- Windows: https://rustup.rs 에서 `rustup-init.exe` 실행 (Visual Studio C++ Build Tools 필요)
- 확인: `rustc --version` (1.97 이상 권장), `rustup component add clippy rustfmt`

### 2.4 빌드와 테스트

```bash
cargo test                       # 단위 19 + 종단간 5 + 우회 기준선 1 통과, 우회 사례 9개는 ignored
cargo clippy --all-targets       # 경고 0
cargo fmt --check
cargo build --release            # → target/release/cuttle-guard
```

알려진 우회 사례(§5)를 직접 확인하려면 다음을 실행합니다. **9개 모두 실패하는 것이 현재 정상**입니다.

```bash
cargo test --test known_bypasses -- --ignored
```

---

## 3. 실행 방법

### 3.1 설정

```bash
cp cuttle.example.toml cuttle.toml        # cuttle.toml은 .gitignore 대상이 아니므로 사내 사전은 커밋하지 말 것
```

`cuttle.toml`에서 편집할 것:
- `internal_domains`: 사내 도메인 (TOML 규칙상 **모든 `[테이블]`보다 위에** 있어야 함)
- `[[dictionary]]`: 프로젝트 코드명, 고객사명 등 (`restore`, `action` 지정)
- `[[block]]`: 반출 금지 마커 정규식
- `[[clients]]`: 사용자별 사내 토큰의 SHA-256

> 주의: `.gitignore`는 `*.local.toml`만 제외합니다. 실제 사전을 담은 설정은 `cuttle.local.toml`처럼 이름을 지어 커밋되지 않게 하세요.

### 3.2 비밀값 (환경변수)

```bash
export CUTTLE_HMAC_KEY=$(openssl rand -hex 32)    # 가명 생성 키. 바뀌면 모든 가명이 바뀜 → 고정해서 보관
export CUTTLE_UPSTREAM_API_KEY=sk-ant-...         # 실제 Anthropic API 키 (게이트웨이만 보유)
```

Windows PowerShell은 `$env:CUTTLE_HMAC_KEY = "..."` 형식입니다. HMAC 키는 운영에서 KMS나 시크릿 매니저로 주입해야 합니다.

### 3.3 사내 토큰 발급

```bash
echo -n 'alice-internal-token' | ./target/release/cuttle-guard hash-token
# 출력된 64자리 hex를 cuttle.local.toml의 [[clients]].token_sha256에 넣음
```

### 3.4 게이트웨이 실행과 Claude Code 연결

```bash
./target/release/cuttle-guard serve -c cuttle.local.toml
# 다른 터미널
ANTHROPIC_BASE_URL=http://127.0.0.1:8787 ANTHROPIC_API_KEY=alice-internal-token claude
```

감사 로그는 JSON lines로 표준출력에 나옵니다(`target: cuttle::audit`). `RUST_LOG=debug`로 상세 로그를 켤 수 있습니다.

### 3.5 규칙 튜닝용 스캔

```bash
echo '알파에서는 DB_PASSWORD=Tr0ub4dor&3xyz, kim@company.co.kr' | ./target/release/cuttle-guard scan -c cuttle.local.toml
```

---

## 4. 문서 지도

| 파일 | 내용 |
| :--- | :--- |
| `README.md` | 프로젝트 개요, 기능 표, 실행 방법, 알려진 한계 |
| `docs/proposal.md` | 제안서 v0.2 (위협 모델, 아키텍처, 복원 정책, 로드맵, KPI) |
| `docs/review-notes.md` | v0.1 검토 의견(치명 A1~A4, 높음 B1~B7, 보통 C1~C4)과 반영 위치 |
| `docs/enforcement.md` | A1(MCP 경로 무력화)·A2(복원 경로 유출) 강제 방안 |
| `docs/HANDOFF.md` | 이 문서 |
| `CLAUDE.md` | PC의 Claude Code가 자동으로 읽는 프로젝트 지침 |
| `cuttle.example.toml` | 설정 예시 |

### 코드 지도 (`crates/cuttle-guard/src/`)

| 파일 | 역할 |
| :--- | :--- |
| `main.rs` | CLI: `serve`, `scan`, `hash-token` |
| `config.rs` | TOML 설정, 비밀값은 환경변수에서 읽음 |
| `detect/rules.rs` | 1단계 정형 규칙 (자격증명, PII, 사설 IP, 내부 호스트, 차단 규칙) |
| `detect/dictionary.rs` | 2단계 사내 사전 (Aho-Corasick, 표기 변형, 경계 검사) |
| `detect/korean.rs` | 한국어 조사 경계 휴리스틱 |
| `detect/mod.rs` | 탐지 종류(`Kind`)와 겹침 해소 |
| `surrogate.rs` | HMAC 결정론적 가명, 대소문자 스타일 유지, 감사용 지문 |
| `mask.rs` | 요청 본문 마스킹, 블록 해시 캐시 |
| `restore.rs` | 정책 기반 복원, 스트리밍 홀드백 복원기 |
| `sse.rs` | SSE 이벤트 단위 복원 (text_delta, input_json_delta) |
| `proxy.rs` | axum 게이트웨이, 사내 토큰 인증, 엔드포인트 허용 목록 |
| `audit.rs` | 비식별 감사 로그 |

테스트: `tests/gateway.rs`(모의 업스트림 종단간), `tests/known_bypasses.rs`(알려진 우회 사례).

---

## 5. 2026-12-03 분석: Rust 컴파일러 논리 버그 소식과 Cuttle

### 5.1 배경

Anthropic이 Claude에게 "safe Rust가 타입 안전하다"는 것을 증명하게 했더니, Rust 컴파일러가 해제된 메모리 접근을 허용하는 논리 버그 수십 개를 찾았다는 글이 공유됐습니다(eBPF 검증기 사례 포함). 글의 예제는 다음과 같습니다.

```rust
fn main() {
    let mut arr = [[Box::new(42)]];
    let alias = &mut arr[0][{ let [row] = arr; drop(row); 0 }];
    println!("{}", **alias); // use-after-free of arr's dead stack slot
}
```

**재현 결과**: rustc 1.97에서 경고 없이 컴파일되고, 실행하면 42 대신 `1626147845`를 출력했습니다. PC에서도 `rustc main.rs && ./main`으로 확인할 수 있습니다.

### 5.2 Cuttle에 대한 직접 영향: 낮음

- 이 버그는 **소스 코드를 쓰는 쪽만** 일으킬 수 있습니다. Cuttle에 들어오는 데이터(프롬프트, 외부 LLM 응답)로는 일으킬 수 없습니다.
- 남는 위험은 **공급망**입니다. 악성 크레이트가 `unsafe` 없이도 메모리를 오염시킬 수 있으므로 "unsafe 없음" 감사는 보증이 아닙니다.
  - 할 일: 의존성 최소화와 `Cargo.lock` 고정(커밋돼 있음), `cargo-deny`·`cargo-vet` 도입, rustc 수정 릴리스 추적.

### 5.3 진짜 교훈: Cuttle도 검증기이고, 실패는 논리 버그다

Rust가 막는 건 메모리 버그뿐이고, Cuttle의 실패(탐지 누락, 잘못된 복원, 정책 우회)는 전부 논리 버그입니다. 같은 관점으로 PoC를 공격한 결과 **10개 사례 중 9개에서 원문이 외부로 나갔습니다.** 모두 `tests/known_bypasses.rs`에 `#[ignore]` 테스트로 들어 있습니다.

| 사례 | 원인 | 분류 | 우선순위 |
| :--- | :--- | :--- | :--- |
| tool_use 입력의 객체 키 | 값만 스캔 | fail-open 버그 | 1 |
| `thinking` 블록 | "모델은 원문을 못 봤다"는 가정. 위조 가능, 거부돼도 이미 전송됨 | fail-open 버그 | 1 |
| 모르는 최상위 필드 (`mcp_servers` 토큰 등) | `system`/`messages`/`tools`만 처리 | fail-open 버그 | 1 |
| `tools` 스키마 `enum` 등 | `description`만 마스킹 | fail-open 버그 | 1 |
| base64 인코딩 값 | 디코딩 스캔 없음. **Kubernetes Secret에서 흔함** | 탐지 공백 | 2 |
| 제로폭 문자 (키·코드명) | 정규화 없음 | 회피 | 3 |
| 전각 문자 | NFKC 정규화 없음 | 회피 | 3 |
| 텍스트 블록 간 분할 | 블록 단위 스캔 | 회피 | 3 |

### 5.4 수정 계획

1. **허용 목록 기반 fail-closed**: 구조를 아는 필드만 정해진 방식으로 처리하고, 모르는 최상위 필드·블록·스키마 값은 모두 스캔하거나 차단합니다. 객체 키도 스캔합니다(키를 바꾸면 의미가 깨질 수 있으므로 탐지 시 차단이 안전한 기본값). `thinking`은 서명 때문에 수정할 수 없으니 탐지 결과가 있으면 요청을 차단합니다.
2. **정규화**: 탐지 전에 NFKC 정규화와 제로폭 문자 제거를 하고, 원문 위치로 되돌리는 오프셋 매핑을 둡니다(`unicode-normalization` 크레이트).
3. **인코딩 디코딩 스캔**: 일정 길이 이상의 base64·hex 문자열을 디코딩해 스캔하고, 탐지되면 인코딩 문자열 전체를 자격증명으로 처리합니다. 인접 텍스트 블록은 이어 붙여 스캔합니다.
4. **불변식 + 기계 공격**: "탐지된 원문은 업스트림 페이로드에 없다", "자격증명은 복원되지 않는다", "스트리밍 = 일괄 복원" 등을 `proptest` 속성 테스트와 `cargo-fuzz`로 검증합니다.
5. **레드팀 정례화**: Claude에게 "Cuttle 우회 요청을 찾아라"를 맡기는 단계를 Phase 0 평가셋과 KPI(우회 테스트 통과율)에 넣습니다.

각 항목을 고치면 해당 테스트의 `#[ignore]`를 지워 회귀 테스트로 전환합니다.

---

## 6. 그 밖에 남은 일

### 6.1 PoC 검증
- **실제 Anthropic API와 Claude Code로 종단간 검증** (지금까지는 모의 업스트림만). 특히 확인할 것: 프롬프트 캐시 적중률 유지, `thinking` 사용 시 동작, 403 차단 시 Claude Code의 반응(재시도 여부).
- Phase 1 알려진 한계: 이미지·PDF 미스캔, 한국어 조사 보정 없음, `thinking`에 가명 노출.

### 6.2 Phase 2 범위 (제안서 §5)
- 3단계 사내 LLM 탐지 (비동기·캐시), OpenAI 호환 API, MCP 서버(`cuttle-mcp`)·Skill, 암호화 볼트(MCP 경로용), 한국어 조사 보정.

### 6.3 착수 전 의사결정 (제안서 §6)
1. 대상 클라이언트 확정 (Cursor 등 벤더 백엔드 경유형 IDE는 프록시 가능 여부 검증 필요)
2. 사내 LLM 인프라
3. 기밀 분류와 타입별 복원 정책, 반출 금지 저장소 목록
4. 매핑 키 범위 (테넌트 단일 vs 사용자·팀별)
5. 장애 정책 (fail-open / fail-closed)
6. 법무 검토 (가명정보의 국외 전송, 외부 LLM 약관)
7. 사전 관리 주체

### 6.4 강제 방안 실행 (`docs/enforcement.md`)
- 네트워크팀: 외부 LLM 도메인 이그레스를 게이트웨이 호스트만 허용
- MDM: Claude Code 관리형 설정으로 `ANTHROPIC_BASE_URL` 배포 (경로와 우선순위는 https://code.claude.com/docs/en/settings 에서 확인)

### 6.5 확인하지 못한 사항
- 제안서의 벤치마킹 저장소 3개(Anonproxy, mcp-server-conceal, PII-Shield)와 동명 저장소 정보: 클라우드 환경에서 GitHub 접근이 막혀 검증하지 못함. **코드 차용 전 라이선스 확인 필수.**
- crates.io 이름: `cuttle`은 사용 중, `cuttle-guard`·`cuttle-mcp`는 2026-12-02 기준 비어 있음. 공개 배포 계획이 있으면 미리 확보.

---

## 7. PC의 Claude Code로 이어가기

저장소 루트의 `CLAUDE.md`를 Claude Code가 자동으로 읽습니다. 바로 시작하려면 저장소에서 `claude`를 실행하고 예를 들어 다음처럼 요청하면 됩니다.

> docs/HANDOFF.md §5.4 수정 계획 1~3번을 구현하고, 고친 사례는 known_bypasses.rs에서 #[ignore]를 지워줘.
