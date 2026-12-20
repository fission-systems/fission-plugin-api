# AGENTS.md — fission-provider-windbg

RFC 0001 §7.1 `debug/1` 외부 공급자(provider) 크레이트입니다.
Windows에서는 `DbgEng` COM 인터페이스(`IDebugClient`, `IDebugControl`,
`IDebugDataSpaces`, `IDebugRegisters`, `IDebugSymbols`, `IDebugSystemObjects`)를
감싸며, 비-Windows 호스트에서는 `codes::UNSUPPORTED`로 명시적으로 실패합니다.

## 검증 위치

- `src/lib.rs` — `debug/1` 디스패처, 상태 머신(`bad_state`), 16진수 코덱 및 단위 테스트
- `src/dbgeng.rs` — Windows 전용 `DbgEng` 래퍼 (`// SAFETY:` 필수)
- `src/stub.rs` — 비-Windows fail-closed 스텁
- `src/main.rs` — stdio JSON-lines 서버 (`hello` v1 협상, `debug.stopped` 알림)
- `tests/integration.rs` — 모의 백엔드 기반 `debug/1` 프로토콜 적합성·음성 대조 테스트

## 공통 명령

```sh
cargo test -p fission-provider-windbg
cargo clippy -p fission-provider-windbg --all-targets -- -D warnings
```
