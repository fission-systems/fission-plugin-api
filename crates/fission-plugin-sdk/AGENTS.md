# AGENTS.md — fission-plugin-sdk

## 책임

- 호출자가 제공한 JSON-lines 트랜스포트(`BufRead`/`Write`) 위에서 동작하는 동기
  Rust SDK입니다. 프로세스 생성, 네트워크, 임의 실행 로직을 SDK에 넣지 않습니다.
- `Client::new`는 v0 기본 동작을 유지하고, `Client::v1`/`hello_v1`/`negotiate`는
  v1 협상과 v0 폴백을 담당합니다. v0 피어에서의 동작을 깨지 않습니다.
- 알 수 없는 오류 코드는 `backend`로 정규화하되 메시지와 `data`를 보존합니다.
- 프로토콜 타입은 `fission-plugin-protocol`에서 재노출합니다. SDK에 별도 와이어
  타입을 복제하지 않습니다.
- 타입 있는 분석 메서드(`functions`, `info`, `sections`, `imports`, `exports`,
  `strings`, `read`, `disasm_*`, `decompile`, `xrefs_*`)의 결과는 프로토콜
  타입과 일치해야 합니다.

## 검증 표준 적용

| 검증 방식 | 위치 | 이 크레이트에서의 내용 |
| --- | --- | --- |
| Unit test | `src/lib.rs` `#[cfg(test)]` | 응답 ID 검증, v1 프레이밍, 알림 큐, 오류 정규화, v0 폴백 |
| Integration test | `tests/public_api.rs` | 공개 `Client`로 v1 협상과 타입 메서드 호출 검증 |
| Regression test | `tests/regression.rs` | v0 전용 피어 폴백, 오류 `data` 보존, 알림 순서/응답 소비 방지 |
| Property-based test | `tests/` (해당 테스트 추가 시) | 요청 ID 증가, 알림 순서, 프레임 왕복 등 불변식 |
| Snapshot test | `tests/` 및 루트 `tests/transcripts/` | SDK가 소비하는 와이어 형태는 프로토콜 스냅샷/트랜스크립트로 검증 |
| Microbenchmark | `benches/micro.rs` | 인메모리 트랜스포트에서 `functions.list`/`memory.read` 호출, `Client::new` |
| Scaling benchmark | `benches/scaling.rs` | `functions.list` 응답 크기별 클라이언트 디코딩 비용 |
| Allocation benchmark | `benches/allocation.rs` | 빈 응답과 100개 함수 응답 호출의 할당량 |
| Fuzz test | 루트 `fuzz/` | `cargo-fuzz` 타깃으로 비정상 JSON/프레임 파싱 견고성 검증 |
| Doc test | `src/lib.rs` 크레이트 문서 예제 | 인메모리 v0 클라이언트 호출 예제 |
| Example | `examples/` (필요 시) | 실제 호스트 대신 인메모리 트랜스포트 예제 권장 |

## 명령

```sh
cargo test -p fission-plugin-sdk
cargo bench -p fission-plugin-sdk --bench micro
cargo bench -p fission-plugin-sdk --bench scaling
cargo bench -p fission-plugin-sdk --bench allocation
```

- 테스트는 실제 프로세스나 네트워크 없이 `Cursor`/`Vec` 기반 인메모리
  트랜스포트를 사용합니다.
- 벤치마크 공통 하네스와 할당 카운터는 `benches/common/`에 있으며 Cargo 벤치
  타깃이 아닙니다.
