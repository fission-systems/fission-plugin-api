# Fission Plugin SDK 개발자 가이드

이 문서는 외부 플러그인 개발자와 Fission Core 유지보수자가 SDK 경계를
이해하고 사용할 수 있도록 현재 구현과 설계 원칙을 정리합니다. 상세한
프로토콜 규칙은 [PROTOCOL.md](../PROTOCOL.md), 공급자·권한·생명주기 설계는
[RFC 0001](../rfcs/0001-general-extension-protocol.md)을 기준으로 합니다.

## 1. 현재 구현 상태

- **프로토콜 v1 (P1)**: `hello` 버전 협상, `analysis/1` 네임스페이스,
  알림과 `$/cancel`·`$/progress`·`$/log`·`$/shutdown`, v1 오류 코드,
  프레임 크기 제한이 구현되어 있습니다.
- **v0 호환**: 첫 요청의 `version: 0`인 세션은 기존 v0 동작과 응답 형식을
  그대로 유지합니다. Rust SDK와 Python 클라이언트는 먼저 v1을 시도하고,
  `version_mismatch`를 받으면 연결을 새로 열어 v0로 내려갑니다.
- **Rust SDK**: `fission-plugin-sdk`가 v0/v1 호출, 알림 보관, 타입이 있는
  분석 결과 조회 메서드(`functions`, `info`, `sections`, `imports`,
  `exports`, `strings`, `read`, `disasm_*`, `decompile`, `xrefs_*`)를
  제공합니다.
- **참조 호스트**: `fission-plugin-host`가 fixture 또는 Fission CLI 백엔드로
  v0/v1 세션을 처리합니다. 세션 동안 분석 목록·함수/Xref 인덱스·반복
  디스어셈블/디컴파일 결과를 캐시합니다. Fission CLI가 영속 실행기를 제공하기
  전까지 캐시되지 않은 함수별 호출은 CLI 프로세스를 새로 실행합니다.
- **실험적 트랜잭션 편집 (`edit/1`)**: fixture 호스트에서 revision 기반
  optimistic concurrency, 함수 이름/주석/타입 스테이징, 원자적 commit과
  rollback을 제공합니다. Fission CLI 백엔드는 읽기 전용이므로 `edit.*`를
  `unsupported`로 거부합니다.
- **호환성 코퍼스와 퍼즈**: `corpus/`에 플러그인 호환성 manifest/runner가
  있으며 `fuzz/`에 프로토콜/호스트 파서용 `cargo-fuzz` 타깃이 있습니다.
  크레이트 메타데이터, MSRV 1.88, `CHANGELOG.md`, 릴리스 워크플로가 준비되어
  있습니다.
- **Python 클라이언트**: [`python/fission_plugin_api`](../../python/fission_plugin_api/__init__.py)는
  호환 프로필을 실행하는 얇은 클라이언트입니다. 향후 독립 Python SDK는
  `fission-python` 저장소로 분리하고, 이 저장소의 언어 독립적 프로토콜만
  공유하는 것을 권장합니다.
- **바이트 순서와 xref 출처**: `binary.info`의 선택적 `endianness`를 우선
  사용하고, ARM/AArch64처럼 양쪽 바이트 순서를 지원하는 아키텍처는 명시적인
  값이 없으면 다중 바이트 읽기를 거부합니다. 프로필의 참조 필터는
  `instruction`/`data` 출처만 표시합니다.
- **아직 구현되지 않은 것**: Fission Core 측 provider runner, manifest 설치와
  권한 집행, OS 샌드박스, 요청 타임아웃/중단 후 강제 종료, 분석 DB 쓰기와
  트랜잭션은 RFC 0001의 후속 마일스톤입니다.

## 2. 책임과 공개 API 경계

```text
외부 스크립트 / 네이티브 SDK 클라이언트
        │  JSON-lines protocol (v0 | v1)
        ▼
fission-plugin-host (참조 호스트)
        │  공개된 Fission CLI 계약 (--contract v1)
        ▼
Fission 분석 엔진
```

- **Fission Core의 책임**: 분석 결과의 기준값(함수 경계, 명령어, 의사코드,
  xref, 문자열, 섹션 등)을 소유합니다. SDK는 내부 Rust trait나 IR 구조체에
  의존하지 않습니다.
- **프로토콜의 책임**: 언어 독립적인 메시지 형식, 버전/기능 협상, 오류
  어휘, 생명주기 규칙을 정의합니다. 프로토콜 타입은 `serde`와
  `serde_json` 외의 의존성을 갖지 않습니다.
- **SDK의 책임**: 전송 계층 위에서 타입 안전한 호출과 버전 협상을 제공합니다.
  같은 와이어 계약을 Python 등 다른 언어 바인딩이 재사용할 수 있습니다.
- **프로필/공급자의 책임**: 다른 도구의 API 모양을 번역할 뿐, 분석 결과를
  자체적으로 만들지 않습니다. Fission이 제공하지 않는 정보는 빈 결과가 아니라
  `unsupported` 오류로 알립니다.

## 3. 버전 협상과 호환성

- 연결의 첫 요청이 세션 버전을 고정합니다. v1 세션은 반드시 `hello`로
  시작합니다.
- `hello`의 `protocol` 범위에서 양쪽이 지원하는 가장 높은 버전을
  선택합니다. 범위가 겹치지 않으면 `version_mismatch`, 범위 자체가 잘못되면
  `invalid_params`입니다.
- 표준 네임스페이스는 정수 메이저 버전을 가집니다. 현재 v0 분석 메서드는
  이름과 의미를 유지한 채 `analysis/1`로 묶입니다.
- 같은 메이저 버전 안에서는 메서드, 선택적 파라미터(기능 광고를 통해서만
  사용), 결과 필드, 기능 키의 추가만 허용합니다. 삭제·이름 변경·의미 변경은
  새 메이저 버전(`debug2.*`처럼 접미사)이 필요합니다.
- 호출자는 결과의 모르는 필드를 무시해야 하고, 피호출자는 모르는 파라미터를
  `invalid_params`로 거부해야 합니다. 모르는 오류 코드는 `backend`로
  간주하되 원래 코드를 보존합니다.

## 4. 생명주기와 오류 처리

- 한 연결에서 각 피어는 자신의 요청 ID를 0부터 매기며, 응답은 요청 ID를
  그대로 반환합니다. v1에서는 양쪽 모두 요청과 알림을 보낼 수 있습니다.
- 알림은 ID가 없고 응답을 받지 않습니다. `$/cancel`은 최선 노력 방식이며,
  취소된 요청도 정확히 한 번 응답해야 합니다. 참조 호스트는 동기 방식이라
  현재 호출을 마친 뒤 읽은 취소 알림을 무시합니다.
- `$/shutdown` 요청은 미완료 작업을 정리하고 `{}`를 응답한 뒤 종료합니다.
  클라이언트가 표준 입력을 닫아도 호스트는 종료합니다.
- 잘못된 프레임이나 알림 규칙 위반은 세션을 종료합니다. 프레임이 수신자의
  `max_frame_bytes`를 넘으면 `resource_exhausted`로 세션을 종료합니다.
  참조 호스트의 한도는 1 MiB이며 16 MiB를 넘는 프레임은 읽지 않습니다.
  큰 목록 결과는 `analysis/1`의 `paging` 기능과 `analysis.page` 메서드로
  페이지 단위로 전송하며, Rust/Python 클라이언트는 자동으로 페이지를 모아
  반환합니다. 직접 목록 메서드를 호출해 프레임 한도를 넘으면 크기를 키우는
  대신 `resource_exhausted`를 반환합니다.
- 오류 코드는 `version_mismatch`, `invalid_params`, `unmapped`, `not_found`,
  `analysis_failed`, `timeout`, `unsupported`, `backend`, `transport`와 v1
  추가 코드(`cancelled`, `permission_denied`, `resource_exhausted`,
  `bad_state`, `target`)입니다. 오류에는 선택적 `data` 객체가 붙을 수 있습니다.

## 5. 권한과 리소스 제한 설계

RFC 0001은 공급자(provider)를 별도 프로세스로 실행하고 다음을 적용하도록
정의합니다. 현재 저장소의 참조 호스트는 프로토콜 프레임 제한과 정직한 오류
보고만 집행하며, 아래 항목은 Fission Core의 provider runner와 함께 구현됩니다.

- **명시적 설치와 실행**: 공급자는 manifest로만 등록하고 `--provider`로
  명시했을 때만 실행합니다. 자동 검색·다운로드·암시적 실행은 없습니다.
- **권한 선언**: manifest에 네트워크 대상, 파일 읽기/쓰기 경로, 환경 변수,
  자식 프로세스 허용 여부, 타임아웃과 프레임 한도를 선언하고 정책이
  허용합니다. 기본값은 네트워크 없음, 임시/캐시 디렉터리 밖 쓰기 없음,
  자식 프로세스 없음입니다.
- **집행 위임**: Fission 측 코드는 `unsafe`를 금지하므로 Linux의
  `bwrap`/`prlimit`, macOS의 `sandbox-exec` 같은 외부 실행기를 통해 제한을
  적용합니다. 각 권한은 실제 집행 여부를 `enforced`, `declared_only`,
  `unconfined`로 정직하게 기록하고 결과 provenance에 포함합니다.
- **출력/시간 제한**: 프레임 상한, 세션 총 수신량, 알림 속도, 요청
  타임아웃, 유휴 종료, stderr 링 버퍼를 둡니다. 타임아웃 시 `$/cancel` 후
  유예 시간이 지나면 프로세스를 종료합니다.
- **신뢰 경계**: 프로세스 분리는 충돌 격리이지 완전한 보안 샌드박스가
  아닙니다. 공급자 코드는 신뢰된 코드로 취급하며, 어떤 권한이 실제로
  집행됐는지 숨기지 않습니다.

## 6. 사용 예

### Python 클라이언트 (v1 자동 협상, v0 폴백)

```python
from fission_plugin_api import Client

with Client(["target/debug/fission-plugin-host", "--fixture", "fixtures/minimal.json"]) as client:
    print(client.protocol, client.backend)
    analysis = client.require_namespace("analysis", 1)
    print(analysis["methods"])
    print(client.functions())
```

### Rust SDK

```rust
use fission_plugin_sdk::{negotiate, HelloParams, NamespaceRef, Peer};
use std::io::Cursor;

let params = HelloParams::new(
    Peer { name: "my-plugin".into(), version: "0.1.0".into() },
    vec![NamespaceRef { namespace: "analysis".into(), versions: vec![1] }],
);
// connect()는 새 트랜스포트를 여는 클로저입니다. v0 피어면 한 번 다시 연결합니다.
let connect = || Ok((Cursor::new(&b""[..]), Vec::new()));
let (mut client, negotiated) = negotiate(connect, params)?;
println!("protocol {}", negotiated.version());
```

## 7. 검증 방법

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo bench --workspace --no-run
cargo build --workspace
cargo +1.88.0 check --workspace --all-targets --locked
PYTHONPATH=python python3 -m unittest discover -s tests -v
python3 corpus/run_corpus.py
cargo +nightly fuzz build
cargo bench -p fission-plugin-host --bench api
```

검증 방식별 배치와 마이크로·확장·할당 벤치마크 표준은
[루트 AGENTS.md](../../AGENTS.md)와 각 크레이트의 `AGENTS.md`에 정리되어
있습니다.

와이어 수준 회귀 테스트는 `tests/transcripts/analysis/*.jsonl`과
`tests/transcript_runner.py`에 있으며, `tests/test_protocol_v1.py`가
비-hello 첫 요청, 알 수 없는 파라미터, 과대 프레임, 프로토콜 범위 불일치,
v0 전용 피어 폴백을 검증합니다. 실제 Fission CLI와의 계약 검증은
`fission.pin.json`에 고정된 릴리스로 CI에서 수행합니다.
