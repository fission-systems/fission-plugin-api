# AGENTS.md — fission-provider-windbg

RFC 0001 §7.1 `debug/1` 외부 공급자(provider) 크레이트입니다.
Windows에서는 `DbgEng` COM 인터페이스(`IDebugClient`, `IDebugControl`,
`IDebugDataSpaces`, `IDebugRegisters`, `IDebugSymbols`, `IDebugSystemObjects`)를
감싸며, 비-Windows 호스트에서는 `codes::UNSUPPORTED`로 명시적으로 실패합니다.

## 검증 위치

- `src/lib.rs` — 프레임 처리(`handle_frame`), `debug/1` 디스패처, 메서드별 허용
  파라미터(`allowed_params`), 상태 머신(`bad_state`), 16진수 코덱 및 단위 테스트
- `src/dbgeng.rs` — Windows 전용 `DbgEng` 래퍼 (`// SAFETY:` 필수)
- `src/stub.rs` — 비-Windows fail-closed 스텁
- `src/main.rs` — stdio 입출력만 담당하는 진입점 (세션 규칙은 `src/lib.rs`)
- `tests/integration.rs` — 모의 백엔드 기반 `debug/1` 프로토콜 적합성·음성 대조 테스트
- `tests/stdio.rs` — 실제 바이너리로 알림, `$/shutdown`, 피어 프레임 상한 검증
- `tests/live_target.rs` — Windows 전용. 실제 바이너리와 DbgEng로 살아 있는
  프로세스에 붙어 `debug.detach`, `$/shutdown`, stdin 종료가 대상을 디버거 없이
  계속 실행되게 풀어 주는지 검증. 비-Windows에서는 빈 테스트이므로, `src/dbgeng.rs`를
  바꾸면 Windows에서 실행하거나 CI의 `conformance (windows-latest)` 결과를 확인합니다.

메서드나 선택적 파라미터를 추가하면 `DEBUG_METHODS`와 `allowed_params`를 함께
갱신합니다. 모르는 파라미터는 무시하지 않고 `invalid_params`로 거부합니다.

## 공통 명령

```sh
cargo test -p fission-provider-windbg
cargo clippy -p fission-provider-windbg --all-targets -- -D warnings
```
