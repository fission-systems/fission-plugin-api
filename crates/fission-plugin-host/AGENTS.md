# AGENTS.md — fission-plugin-host

## 책임

- 참조 호스트 바이너리(`src/main.rs`)와 Fission CLI 계약 파서 라이브러리
  (`src/lib.rs` → `src/fission.rs`)로 구성됩니다.
- 호스트는 Fission이 공개한 계약(`--contract v1`, `fission.pin.json`의 릴리스)만
  소비합니다. 내부 IR나 비공개 API를 읽지 않고, 분석 결과를 추측해서 만들지
  않습니다.
- fixture 백엔드는 재현 가능한 테스트용이며, 파일이 제공하는 메서드만 광고합니다.
- v0/v1 세션 규칙, 프레임 상한, 오류 코드 매핑(`address_unmapped` → `unmapped`
  등), 정규식 없는 정확한 JSON 파싱을 유지합니다.
- 아직 보안 샌드박스가 아닙니다. 샌드박스·권한 집행은 Fission Core provider
  runner 범위이며, 호스트가 보장하지 않는 것을 문서에서 과장하지 않습니다.

## 검증 표준 적용

| 검증 방식 | 위치 | 이 크레이트에서의 내용 |
| --- | --- | --- |
| Unit test | `src/fission.rs`, `src/main.rs` `#[cfg(test)]` | Fission CLI payload 파싱, fixture 함수 포함 관계, 오류 매핑 |
| Integration test | `tests/cli.rs` | 실제 바이너리를 실행해 v0/v1 CLI 프로토콜 검증 |
| Regression test | `tests/cli.rs` + 루트 `tests/` | v0 세션 호환, 알 수 없는 v1 파라미터 거부, Python 와이어 회귀 |
| Property-based test | 루트 `tests/` 및 크레이트 `tests/` | 프로토콜 수준 불변식은 루트 트랜스크립트/테스트에서 검증 |
| Snapshot test | 루트 `tests/transcripts/analysis/*.jsonl` | fixture 응답과 v0/v1 세션 트랜스크립트 고정 |
| Microbenchmark | `benches/micro.rs` | `decode_hex`, 기록된 `list`/`xrefs` 계약 파싱 |
| API call benchmark | `benches/api.rs` | fixture 호스트 프로세스와 SDK로 실제 요청/응답·인덱스·캐시 비용 측정 |
| Scaling benchmark | `benches/scaling.rs` | `list` 행 수에 따른 계약+함수 파싱 비용 |
| Allocation benchmark | `benches/allocation.rs` | `decode_hex`와 100행 `list` 파싱 할당량 |
| Fuzz test | 루트 `fuzz/` | `cargo-fuzz` 타깃으로 비정상 JSON/프레임 파싱 견고성 검증 |
| Doc test | `src/lib.rs` 크레이트 문서 예제 | 공개 계약 파서 `decode_hex` 예제 |
| Example | 루트 `examples/` | 호환 프로필 스크립트와 fixture/바이너리 사용 예 |

## 명령

```sh
cargo test -p fission-plugin-host
cargo bench -p fission-plugin-host --bench api
cargo bench -p fission-plugin-host --bench micro
cargo bench -p fission-plugin-host --bench scaling
cargo bench -p fission-plugin-host --bench allocation
```

- `src/lib.rs`는 통합 테스트와 벤치마크가 `fission` 계약 파서를 직접 호출하기
  위한 최소 라이브러리 타깃입니다. 실행 로직은 `src/main.rs`에 둡니다.
- `fission.pin.json`의 계약/스키마 버전을 올리면 `fixtures/fission-cli/` 기록과
  루트의 `test_fission_contract.py` 검증을 함께 확인합니다.
- 벤치마크는 실제 `fission_cli` 없이 기록된 fixture와 합성 envelope를 사용합니다.
  공통 하네스는 `benches/common/`에 있습니다.
