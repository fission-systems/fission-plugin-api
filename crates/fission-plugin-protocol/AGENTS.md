# AGENTS.md — fission-plugin-protocol

## 책임

- Fission 내부 구현에 의존하지 않는 버전별 와이어 타입, 오류 코드, `hello` 협상,
  주소 파싱/포맷 등 순수 프로토콜 로직만 둡니다.
- 의존성은 `serde`와 `serde_json`으로 제한합니다. 프로세스 실행, 파일 시스템,
  네트워크, Fission 분석 로직을 추가하지 않습니다.
- `src/debug.rs`는 `debug/1`의 타입입니다. 계약 문서는
  [`docs/namespaces/debug.md`](../../docs/namespaces/debug.md)이며, 타입·JSON
  Schema(`schemas/debug/1`)·트랜스크립트(`tests/transcripts/debug`)를 함께
  갱신합니다. params 타입은 알 수 없는 필드를 거부하고, 결과 타입은
  무시합니다.
- v0 타입과 상수(`VERSION`, v0 `Hello` 등)의 의미를 유지합니다. 호환성을 깨는
  변경은 새 메이저 버전/네임스페이스 규칙과 문서 갱신을 함께 검토합니다.
- 공개 타입을 바꾸면 `docs/PROTOCOL.md`와 루트 `tests/transcripts/`의 와이어
  검증을 함께 확인합니다.

## 검증 표준 적용

| 검증 방식 | 위치 | 이 크레이트에서의 내용 |
| --- | --- | --- |
| Unit test | `src/lib.rs` `#[cfg(test)]` | 주소 파싱, 오류 정규화, `hello` serde, 프로토콜 협상 |
| Integration test | `tests/public_api.rs`, `tests/debug_contract.rs` | 외부 소비자 관점의 공개 타입·함수 검증, `debug/1` 타입이 상대에게 보장하는 동작 |
| Regression test | `tests/regression.rs` | v0 상수, 알 수 없는 결과 필드 무시, `hello` 파라미터 거부 |
| Property-based test | `tests/property.rs` | 생성 주소 왕복, 오류 정규화의 전역성/멱등성, JSON 왕복 |
| Snapshot test | `tests/snapshot.rs` | v0 요청, 오류 `data` 생략, v1 알림/응답 JSON 형태 고정 |
| Microbenchmark | `benches/micro.rs` | 주소 파싱/포맷, 정규화, 협상, 요청 인코딩/디코딩 |
| Scaling benchmark | `benches/scaling.rs` | `functions.list` 직렬화/역직렬화의 입력 크기별 비용 |
| Allocation benchmark | `benches/allocation.rs` | 주소 포맷, 요청 인코딩/디코딩, 함수 목록 디코딩 할당량 |
| Fuzz test | 루트 `fuzz/` | `cargo-fuzz` 타깃으로 비정상 JSON/프레임 파싱 견고성 검증 |
| Doc test | `src/lib.rs`, `src/debug.rs` 문서 예제 | 주소 왕복, 협상, 오류 정규화, `Stop` 왕복 예제 |
| Example | 루트 `examples/` 및 문서 예제 | 프로토콜은 별도 Rust 예제 대신 doc test 사용 |

## 명령

```sh
cargo test -p fission-plugin-protocol
cargo bench -p fission-plugin-protocol --bench micro
cargo bench -p fission-plugin-protocol --bench scaling
cargo bench -p fission-plugin-protocol --bench allocation
```

- 스냅샷(`tests/snapshot.rs`)이나 프로퍼티 테스트를 깨는 변경은 의도적인 와이어
  변경인지 먼저 확인하고, 의도적이면 v0 호환성과 문서를 함께 갱신합니다.
- 벤치마크 공통 하네스는 `benches/common/`에 있으며 Cargo 벤치 타깃이 아닙니다.
