# RFC 0002: transactional analysis edits (`edit/1`)

- **Status:** Draft, experimental in the fixture reference host (2026-12-22)
- **Scope:** protocol v1 `edit/1` namespace, reference host fixture overlay.
  Fission analysis-db integration and profile write APIs are later work.

## Summary

Read-only analysis can answer questions without changing the program model.
Annotations, function names and types need writes with explicit transactions:
a caller reads a revision, stages changes, and commits atomically only if the
base revision is still current. A failed or abandoned transaction must not
leak partial state into later analysis calls.

## Namespace

`edit/1` is advertised in `hello` only by backends that support writes. The
Fission CLI contract is read-only, so its backend omits `edit/1` and rejects
`edit.*` with `unsupported` rather than pretending to persist changes.

Methods:

- `edit.begin {base_revision?}` → `{transaction, base_revision}`
- `edit.set_name {transaction, address, name}` → `{}`
- `edit.set_annotation {transaction, address, text}` → `{}`
- `edit.set_type {transaction, address, type_name}` → `{}`
- `edit.commit {transaction}` → `{revision, changes}`
- `edit.rollback {transaction}` → `{}`
- `edit.snapshot {}` → `{revision, names, annotations, types}`

## Semantics

- The session has a monotonically increasing revision starting at 0. A
  transaction records its base revision at `edit.begin`.
- All writes are staged inside the transaction. Analysis reads (`functions.list`,
  `analysis.page`, `function_at`, etc.) see only committed state.
- `edit.commit` checks that the transaction's base revision equals the current
  revision, applies all staged maps atomically, increments the revision, and
  returns the number of staged changes. A revision conflict returns
  `bad_state` and leaves committed state unchanged.
- A stale transaction may still be rolled back; staging after a conflict also
  returns `bad_state`.
- `address` values in write params are canonical lowercase hex and are
  validated before staging. `edit.set_name` resolves the address through the
  session function index and rejects blank names; `edit.set_type` rejects blank
  type names.
- Rollback discards only the named transaction. Unknown transaction IDs return
  `bad_state`.
- `edit.snapshot` exposes the committed maps for deterministic tests and
  diagnostics. A future Fission adapter will replace the fixture overlay with
  the analysis database transaction log and permission scopes.
