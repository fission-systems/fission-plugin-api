# AGENTS.md — fission-provider-windbg

RFC 0001 §7.1 `debug/1` 외부 공급자(provider) 크레이트입니다.
Windows에서는 `DbgEng` COM 인터페이스(`IDebugClient`, `IDebugControl`,
`IDebugDataSpaces`, `IDebugRegisters`, `IDebugSymbols`, `IDebugSystemObjects`)를
감싸며, 비-Windows 호스트에서는 `codes::UNSUPPORTED`로 명시적으로 실패합니다.

## 검증 위치

- `src/lib.rs` — 프레임 처리(`handle_frame`), `debug/1` 디스패처, 메서드별 허용
  파라미터(`allowed_params`), 상태 머신(`bad_state`), 16진수 코덱 및 단위 테스트
- `src/dbgeng.rs` — Windows 전용 `DbgEng` 래퍼 (`// SAFETY:` 필수). 엔진은 전용
  스레드(`Engine`)에서만 쓰고, `DbgEngBackend`는 그 스레드에 요청을 보냅니다.
- `src/stub.rs` — 비-Windows fail-closed 스텁
- `src/main.rs` — stdin을 읽는 스레드와 `serve`를 연결하는 진입점 (세션 규칙은
  `src/lib.rs`)
- `tests/integration.rs` — 모의 백엔드 기반 `debug/1` 프로토콜 적합성·음성 대조 테스트
- `tests/stdio.rs` — 실제 바이너리로 알림, `$/shutdown`, 피어 프레임 상한 검증
- `tests/live_target.rs` — Windows 전용. 실제 바이너리와 DbgEng로 살아 있는
  프로세스에 붙어 `debug.continue`가 바로 응답하는지, `debug.interrupt`·중단점·
  감시점·예외·종료가 맞는 사유의 `debug.stopped` 하나로 오는지, `debug.detach`·
  `$/shutdown`·stdin 종료가 대상을 디버거 없이 계속 실행되게 풀어 주는지 검증.
  `hardware` 중단점, 레지스터의 실제 폭과 값, 없는 `context`, 엔진이 할 수 없는
  요청의 거부도 여기서 검증합니다. x86-64 Windows 전용이며 그 밖에서는 빈
  테스트이므로, `src/dbgeng.rs`를 바꾸면 Windows에서 실행하거나 CI의
  `conformance (windows-latest)` 결과를 확인합니다.

## 무시하지 않고 지어내지 않기

- 받은 파라미터를 적용할 수 없으면 거부합니다. 거부하는 요청의 목록은
  [`README.md`](README.md)에 있으며, 바꾸면 함께 갱신합니다.
- DbgEng가 성공이라고 답해도 믿을 수 없는 경우가 있습니다. 넓은 값은 잘라서
  쓰고, `ymm`·`zmm`에는 128비트 타입을 붙이며, 디버그 레지스터를 넘는 중단점은
  받아 놓고 실행할 때 대상을 잃습니다. 엔진을 부르기 전에 확인합니다.
- `software` 중단점도 같습니다. 엔진은 어느 주소든 받고 실행할 때에야
  `WriteProcessMemory`로 명령을 쓰며, 실패하면 대기가 실패해 세션이 끝납니다.
  그래서 설정할 때 한 바이트를 읽어 그대로 다시 씁니다.
  - 읽기만으로는 읽기 전용 메모리를 거르지 못합니다.
  - DbgEng의 `WriteVirtual`로 시험하면 안 됩니다. `.rdata`, PE 헤더, 읽기 전용
    매핑 뷰에는 `WriteVirtual`이 성공하지만 중단점 삽입은 실패합니다.
  - 한 번 삽입한 뒤에 해제하거나 보호 속성을 바꾼 메모리는 엔진이 넘어가므로
    `continue`에서 다시 검사하지 않습니다.
- 레지스터 폭은 값의 타입이 아니라 `GetDescription`으로 정합니다. `al` 같은 부분
  레지스터는 타입이 상위 레지스터와 같고 `SubregLength`만 다릅니다.
- 값을 얻지 못하면 기본값이나 만든 이름으로 채우지 않고 요청 전체를 실패시킵니다.

## 실행 중인 대상

- `debug.continue`는 바로 응답하고, `serve`가 `DebugProvider::poll`로 정지를 기다려
  `debug.stopped`를 보냅니다. 실행 중에는 `debug.interrupt`, `debug.detach`,
  `$/shutdown`만 허용하고 나머지는 `bad_state`입니다.
- `WaitForEvent`를 짧은 시간 제한으로 반복하지 않습니다. 시간 초과 뒤에는
  `SetInterrupt`가 대상을 멈추지 못하고, 중단점이 있으면 다음 대기에서 엔진이
  비정상 종료합니다. 대상이 멈출 때까지 한 번만 기다리고, 그동안 다른 스레드에서는
  `SetInterrupt`만 호출합니다.
- 정지 사유와 PC, 스레드는 엔진에서 읽은 값만 보고합니다. 정지를 알 수 없게 되면
  사유를 지어내지 않고 세션을 끝냅니다.

메서드나 선택적 파라미터를 추가하면 `DEBUG_METHODS`와 `allowed_params`를 함께
갱신합니다. 모르는 파라미터는 무시하지 않고 `invalid_params`로 거부합니다.

## 공통 명령

```sh
cargo test -p fission-provider-windbg
cargo clippy -p fission-provider-windbg --all-targets -- -D warnings
```
