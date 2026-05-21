# Requirements

`privacy-core` requirements are intentionally strict. The project exists to preserve a
minimal, offline, post-quantum-ready privacy core with no observable residue beyond the
mathematical state root.

## Non-negotiable privacy requirements

- No logs, debug prints, telemetry, analytics, or runtime diagnostics.
- No metadata emission or retention: no timestamps, counters, heights, sessions, IDs, or context trails.
- No exposed traces: panic hooks and public failures must not narrate internals.
- No network surface: no sockets, HTTP, LAN, TCP, UDP, RPC, or remote fallback.
- No persistent runtime state: no cache, database, session file, or recovery artifact.
- All transient secrets must be zeroized or overwritten as soon as possible.
- Invalid verification data must fail closed with `false`/`None` or wipe behavior.

## Cryptographic requirements

Default core:

- SHAKE256 hash-domain primitives.
- Deterministic root transitions.
- Explicit seed/root buffers.
- PQ-ready signature abstraction without mandatory heavy formal dependencies.

Optional formal PQ backends:

- `formal_mldsa`: ML-DSA-65 / FIPS 204.
- `formal_slhdsa`: SLH-DSA-SHAKE-128f / FIPS 205.
- `formal_pq`: both formal backends.

SLH-DSA encoded secret keys must be structurally valid:

```text
SK.seed || SK.prf || PK.seed || PK.root
```

Use seed material helper APIs instead of arbitrary 64-byte test keys.

## Build requirements

- Rust toolchain compatible with current dependencies.
- `no_std` library posture by default.
- `std` feature only for explicitly std-dependent binary/runtime behavior.
- Optional formal PQ crates are feature-gated and must not become default dependencies.

## Dependency requirements

Allowed default crates:

- `sha3`
- `getrandom`
- `zeroize`

Allowed optional formal crates:

- `ml-dsa`
- `slh-dsa`

Disallowed unless explicitly justified and approved:

- logging/tracing crates
- async/network runtimes
- HTTP/RPC clients
- telemetry/crash reporting
- metadata-heavy serialization
- verbose error-context frameworks
- hidden state/cache managers

## Verification requirements

Minimum verification matrix after code or docs touching public behavior:

```bash
cargo fmt
cargo check --no-default-features
cargo check --no-default-features --features formal_pq
cargo test --no-default-features
cargo test --no-default-features --features formal_mldsa
cargo test --no-default-features --features formal_slhdsa
cargo test --no-default-features --features formal_pq
```

If only Markdown changed, still run at least:

```bash
cargo fmt
cargo check --no-default-features --features formal_pq
```

## Documentation requirements

Docs must state the privacy boundary clearly and must not overclaim. In particular:

- Do not claim external audit unless one exists.
- Do not claim absolute anonymity from code alone.
- Do not soften the no-log/no-metadata/no-network rules.
- Do not hide feature-gated dependency behavior.
- Do not document debugging paths that create traces.
