# AGENTS.md — Fission Plugin API

이 파일은 저장소 전체에 적용되는 개발·검증 표준입니다. 각 크레이트에서 작업하기
전에 해당 크레이트의 `AGENTS.md`도 함께 읽습니다.

- 프로토콜: [`crates/fission-plugin-protocol/AGENTS.md`](crates/fission-plugin-protocol/AGENTS.md)
- 네이티브 SDK: [`crates/fission-plugin-sdk/AGENTS.md`](crates/fission-plugin-sdk/AGENTS.md)
- 참조 호스트: [`crates/fission-plugin-host/AGENTS.md`](crates/fission-plugin-host/AGENTS.md)
- Windows 디버그 공급자: [`crates/fission-provider-windbg/AGENTS.md`](crates/fission-provider-windbg/AGENTS.md)

## 저장소 경계

- 이 저장소는 Fission의 내부 Rust 구현에 의존하지 않는 **확장 프로토콜과 SDK**를
  유지합니다. 프로토콜 타입은 `serde`와 `serde_json` 외의 의존성을 갖지 않습니다.
- 와이어 계약의 기준 문서는 [`docs/PROTOCOL.md`](docs/PROTOCOL.md),
  설계 배경과 공급자 경계는 [`docs/rfcs/0001-general-extension-protocol.md`](docs/rfcs/0001-general-extension-protocol.md)입니다.
- v0 동작은 호환성을 위해 유지합니다. 첫 요청이 `version: 0`이면 세션 전체가
  v0로 동작해야 하며, v1 변경은 같은 메이저 버전 안에서 추가만 허용합니다.
- 분석 결과는 Fission의 결과를 그대로 전달합니다. 지원하지 않는 연산은 빈 결과나
  추측으로 채우지 말고 `unsupported`/`not_found`/`analysis_failed` 등으로
  명시적으로 실패해야 합니다.
- Python 클라이언트는 현재 호환 프로필용 얇은 클라이언트입니다. 독립 Python
  SDK는 `fission-python` 저장소로 분리하는 방향을 유지합니다.
- 사용자 문서와 주요 설계 안내는 한국어(`docs/ko/`)로 작성합니다. 기존 영문
  프로토콜/호환성 문서를 수정할 때는 해당 문서의 언어와 형식을 따릅니다.

## 검증 방식 표준

모든 크레이트는 아래 배치와 목적을 따릅니다. 카테고리에 해당하는 코드를 추가할 때
위치를 새로 만들지 말고 이 표준 위치를 사용합니다.

| 검증 방식 | 관리 위치 | 목적 | 현재 상태 / 규칙 |
| --- | --- | --- | --- |
| Unit test | `src/` (`#[cfg(test)]`) | 내부 함수 검증 | 공개 API가 아닌 파서·헬퍼·상태 전이를 테스트 |
| Integration test | `tests/` | 공개 API 검증 | 크레이트 외부 소비자 관점에서 공개 API를 호출 |
| Regression test | `tests/` | 기존 결함 재발 방지 | 버그·호환성 회귀는 `tests/regression.rs` 또는 원인을 드러내는 이름으로 추가 |
| Property-based test | `tests/` | 불변식 검증 | 현재는 외부 의존성 없는 결정적 생성 테스트. 새 프레임워크 도입 시 이 위치 유지 |
| Snapshot test | `tests/` | IR·와이어·출력 변화 추적 | 프로토콜 JSON 스냅샷은 `tests/snapshot.rs`, 와이어 트랜스크립트는 루트 `tests/transcripts/` |
| Microbenchmark | `benches/` | 개별 알고리즘 성능 | `benches/micro.rs`, 한 연산의 `ns/op` 출력 |
| Scaling benchmark | `benches/` | 입력 크기에 따른 성능 변화 | `benches/scaling.rs`, 여러 입력 크기의 `ns/op`와 `ns/item` 출력 |
| Allocation benchmark | `benches/` | 메모리 할당량 분석 | `benches/allocation.rs`, `allocs/op`와 `bytes/op` 출력 |
| Fuzz test | 루트 `fuzz/` | 비정상 입력에 대한 견고성 검증 | `cargo-fuzz` 중첩 프로젝트. 프로토콜 프레임/호스트 파서 타깃과 주간 워크플로 |
| Doc test | Rust 문서 주석 (`///`, `//!`) | 공개 API 예제 검증 | 공개 API에 실행 가능한 예제를 두고 `cargo test --doc`로 검증 |
| Example | `examples/` | 라이브러리 활용 방법 검증 | Rust 라이브러리 예제는 크레이트의 `examples/`, 호환 프로필 스크립트는 루트 `examples/` |

### 크레이트 표준 레이아웃

```text
crates/<crate>/
  AGENTS.md
  Cargo.toml
  src/              # 구현 + unit test (mod tests)
  tests/            # integration / regression / property / snapshot
  benches/          # micro / scaling / allocation / API (harness = false)
    common/         # 벤치마크 공통 하네스 (Cargo 타깃 아님)
  examples/         # 필요 시 Rust 사용 예제
fuzz/               # 루트 cargo-fuzz 프로젝트 (workspace에서 제외)
corpus/             # 외부/자사 플러그인 호환성 측정 manifest와 runner
```

- 벤치마크는 현재 외부 벤치마크 크레이트 없이 표준 라이브러리만 사용합니다.
  `std::hint::black_box`로 최적화 제거를 막고, 각 벤치 실행은 몇 초 안에 끝나야
  합니다. 새 벤치마크 의존성을 추가하려면 먼저 이 표준과 CI 비용을 검토합니다.
- `tests/`의 테스트는 가능한 한 결정적이고 외부 네트워크나 실제 Fission 바이너리
  없이 실행되어야 합니다. 실제 Fission CLI 검증은 `FISSION_CLI`가 있을 때만
  실행되는 루트 계약 테스트가 담당합니다.
- 스냅샷/트랜스크립트를 의도적으로 변경할 때는 와이어 호환성 영향과 v0 호환성
  검증을 같은 변경에 포함합니다.
- 공개 API를 바꾸면 해당 크레이트의 unit/integration/doc test 중 필요한 검증을
  함께 갱신하고, 와이어 변경이면 `docs/PROTOCOL.md`도 갱신합니다.

## 공통 명령

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo bench --workspace --no-run
cargo build --workspace

# 개별 벤치마크 실행
cargo bench -p fission-plugin-protocol --bench micro
cargo bench -p fission-plugin-sdk --bench scaling
cargo bench -p fission-plugin-host --bench allocation
cargo bench -p fission-plugin-host --bench api

# Python 클라이언트/호환성 테스트와 코퍼스
PYTHONPATH=python python3 -m unittest discover -s tests -v
python3 corpus/run_corpus.py

# 퍼즈 (nightly)
cargo +nightly fuzz build
```

- 변경 사항에는 항상 관련 테스트를 추가하거나 갱신합니다.
- 커밋/PR은 작은 단위로 유지하고, draft PR은 만들지 않습니다.
- 각 크레이트의 `AGENTS.md`는 그 크레이트의 구조나 검증 방식이 바뀌면 함께
  갱신합니다.
