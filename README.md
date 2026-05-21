# privacy-core

> **"Give me noise, give me math, and I will give you a state that never leaves a trace."**

`privacy-core` is a privacy-first, post-quantum-ready Rust core for stateless state transitions.
It harvests entropy, folds it through SHAKE256-domain math, updates a root, verifies transitions,
and wipes transient material. The library is designed around one hard line: **nothing observable
should remain except the mathematically necessary output.**

## Philosophy — absolute, non-negotiable

- **NO logs.** No `println!`, no `eprintln!`, no `log`, no `tracing`, no debug output.
- **NO metadata.** No counters, timestamps, heights, analytics, telemetry, identities, or implicit context.
- **NO traces.** No exposed stack traces, verbose panic messages, or error chains that reveal internals.
- **NO persistent state.** No sessions, caches, databases, background index, or recovery residue.
- **NO network surface.** No sockets, LAN, TCP, UDP, HTTP, telemetry, or remote fallback.
- **NO unnecessary abstraction.** Math first. Small surface. Explicit data flow.
- **WIPE over recover.** Anything outside the trusted transition boundary is zeroized or rejected.
- **Silence over explanation.** Runtime failure should not narrate secrets.
- **Post-quantum readiness over convenience.** Prefer hash-domain and NIST PQ primitives over classical shortcuts.

This project is not trying to be a framework. It is a minimal privacy core: entropy in, root out,
residue wiped.

## Architecture — 7 layers, top-down only

| # | Layer | Role |
|---|-------|------|
| 1 | `entropy` | Hardware/software entropy, SHAKE256 mixing, seed rolling |
| 2 | `crypto` | SHAKE256 hash-domain primitives and scalar derivation |
| 3 | `consensus` | Immutable root state and deterministic transitions |
| 4 | `storage` | Merkle/ORAM components with metadata-minimized access |
| 5 | `execution` | MicroVM root transformation from bytecode |
| 6 | `verification` | Transition proofs plus PQ signature backends |
| 7 | `interface` | Offline interface boundary and optional secure display |

Data flow is strict:

```text
entropy -> crypto -> consensus -> storage -> execution -> verification -> interface
```

Do not cross layers arbitrarily. Do not add side channels to make debugging easier.

## Post-quantum model

Default core:

- SHAKE256-domain hashing and scalar derivation.
- Hash-based, deterministic transition verification scaffold.
- No elliptic-curve discrete-log security assumption for the privacy core boundary.
- No RSA/ECDSA/EdDSA dependency in the core path.

Optional formal PQ signature backends:

| Feature | Backend | Standard | Parameter set | Purpose |
|---------|---------|----------|---------------|---------|
| `formal_mldsa` | ML-DSA | FIPS 204 | ML-DSA-65 | Formal lattice-based signatures |
| `formal_slhdsa` | SLH-DSA | FIPS 205 | SLH-DSA-SHAKE-128f | Formal hash-based signatures |
| `formal_pq` | ML-DSA + SLH-DSA | FIPS 204/205 | Both above | Full formal PQ verification build |

The formal backends are **feature-gated**. The default build stays dependency-light and no_std-oriented.

### Important SLH-DSA key note

An encoded SLH-DSA-SHAKE-128f secret key is not arbitrary random bytes. It is:

```text
SK.seed || SK.prf || PK.seed || PK.root
```

`PK.root` must be derived consistently from the seed material. Use:

```rust
SlhDsaShake128fSigner::secret_key_from_seed_material(...)
```

when constructing deterministic test/dev keys.

## Features

```toml
secure_display = []
std = []
formal_mldsa = ["dep:ml-dsa"]
formal_slhdsa = ["dep:slh-dsa"]
formal_pq = ["formal_mldsa", "formal_slhdsa"]
```

- `secure_display`: enable only for controlled secure display mode.
- `std`: enables std-dependent process behavior such as panic hook installation.
- `formal_mldsa`: enables ML-DSA/FIPS 204 wrapper.
- `formal_slhdsa`: enables SLH-DSA/FIPS 205 wrapper.
- `formal_pq`: enables both formal PQ wrappers.

## Dependencies policy

Default allowed dependencies:

- `sha3` — SHAKE256 hash-domain primitive.
- `getrandom` — OS/hardware random source.
- `zeroize` — explicit wiping of sensitive buffers.

Feature-gated formal dependencies:

- `ml-dsa` — optional ML-DSA/FIPS 204 implementation.
- `slh-dsa` — optional SLH-DSA/FIPS 205 implementation.

Never add these without a hard privacy justification:

- logging stacks: `log`, `tracing`, `env_logger`, `simplelog`, `slog`
- async/network runtimes: `tokio`, `async-std`, HTTP clients
- telemetry/analytics/reporting crates
- serialization that introduces metadata by default
- error frameworks that encourage verbose context leakage

## Quick start

```bash
cargo build --release
./target/release/privacy-core
```

Default tests:

```bash
cargo test --no-default-features
```

Formal PQ tests:

```bash
cargo test --no-default-features --features formal_mldsa
cargo test --no-default-features --features formal_slhdsa
cargo test --no-default-features --features formal_pq
```

On small Android/Termux devices, SLH-DSA tests can take noticeably longer because
SLH-DSA-SHAKE-128f signatures are large and hash-heavy. That is expected.

## Public verification API snapshot

Default PQ-ready scaffold:

- `SlhDsaReadySigner`
- `PqSigner`
- `PqPublicKey`
- `PqSecretKey`
- `PqSignature`

Formal ML-DSA, behind `formal_mldsa`:

- `MlDsa65Signer`
- `MlDsa65SecretSeed`
- `MlDsa65PublicKey`
- `MlDsa65Signature`

Formal SLH-DSA, behind `formal_slhdsa`:

- `SlhDsaShake128fSigner`
- `SlhDsaShake128fSeedMaterial`
- `SlhDsaShake128fSecretKey`
- `SlhDsaShake128fPublicKey`
- `SlhDsaShake128fSignature`

## Runtime discipline

- Panic hook must not expose internals.
- Invalid verification returns `false`/`None`, not an explanatory leak.
- Transient secrets must be zeroized after use.
- No runtime log line is acceptable.
- No networking is acceptable.
- No persistent artifact is acceptable unless explicitly part of a test/build output.

## Current verification checklist

```bash
cargo fmt
cargo check --no-default-features
cargo check --no-default-features --features formal_pq
cargo test --no-default-features
cargo test --no-default-features --features formal_mldsa
cargo test --no-default-features --features formal_slhdsa
cargo test --no-default-features --features formal_pq
```

## License

MIT
