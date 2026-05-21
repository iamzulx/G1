# privacy-core — CLAUDE.md

## Read this before changing anything

This repository is built around a blunt privacy philosophy:

> no logs, no metadata, no trace, stateless core transitions, aggressive autowipe/zeroize,
> absolute privacy orientation, and post-quantum readiness.

Do not dilute that philosophy for ergonomics, debugging, observability, or framework convenience.

---

## Core philosophy — absolute, non-negotiable

- **NO logging.** No `log::*`, `println!`, `eprintln!`, `dbg!`, `tracing`, debug output, telemetry, or analytics.
- **NO metadata.** No counters, timestamps, heights, IDs, sessions, cache keys, implicit context, or verbose serialization.
- **NO traces.** No exposed stack traces. No panic text that leaks internals. No rich error chain crossing public boundaries.
- **NO persistent state.** No cache, database, session, recovery file, background index, or retained temp material.
- **NO network surface.** No sockets, HTTP, LAN, TCP, UDP, RPC, telemetry, or remote fallback.
- **WIPE outside boundary.** If data crosses or fails a trusted transition boundary, zeroize it or reject it.
- **Verification through entropy + mathematics.** Avoid trust in runtime narrative, logs, or external state.
- **Math over abstraction.** Add abstraction only when it preserves or strengthens the privacy proof surface.
- **Silence over explanation.** Runtime failure should not explain secrets.

---

## Architecture — do not restructure casually

Layer 1 - `entropy`      → entropy pool, hardware/software RNG, SHAKE256 mixing
Layer 2 - `crypto`       → SHAKE256 hash-domain primitives, scalar derivation
Layer 3 - `consensus`    → root state, deterministic transition
Layer 4 - `storage`      → Merkle tree, ORAM
Layer 5 - `execution`    → MicroVM root transformation
Layer 6 - `verification` → transition proofs, PQ signature abstraction/backends
Layer 7 - `interface`    → offline CLI/display boundary

Data flows strictly top-down:

```text
1 -> 2 -> 3 -> 4 -> 5 -> 6 -> 7
```

Never cross layers arbitrarily. Never add a side channel to simplify debugging.

---

## Dependencies policy

Default approved dependencies:

- `sha3` — SHAKE256 post-quantum hash-domain primitive
- `getrandom` — OS/hardware random source
- `zeroize` — wiping secrets

Feature-gated approved PQ dependencies:

- `ml-dsa` behind `formal_mldsa` — ML-DSA/FIPS 204
- `slh-dsa` behind `formal_slhdsa` — SLH-DSA/FIPS 205

Feature map:

```toml
secure_display = []
std = []
formal_mldsa = ["dep:ml-dsa"]
formal_slhdsa = ["dep:slh-dsa"]
formal_pq = ["formal_mldsa", "formal_slhdsa"]
```

Never add or suggest without explicit approval:

- `log`, `tracing`, `env_logger`, `simplelog`, `slog`
- `tokio`, `async-std`, HTTP clients, RPC stacks
- telemetry, analytics, crash reporters
- metadata-heavy serialization by default
- verbose error frameworks that leak context
- hidden state managers, caches, background services

---

## Verification module rules

Default scaffold:

- `SlhDsaReadySigner` is a PQ-ready hash-domain interface scaffold, not a formal FIPS signature.
- It exists to keep higher-level code stable while formal backends remain feature-gated.

Formal backends:

- `MlDsa65Signer` behind `formal_mldsa` uses ML-DSA-65/FIPS 204.
- `SlhDsaShake128fSigner` behind `formal_slhdsa` uses SLH-DSA-SHAKE-128f/FIPS 205.
- `formal_pq` enables both.

SLH-DSA key invariant:

```text
encoded secret = SK.seed || SK.prf || PK.seed || PK.root
seed material  = SK.seed || SK.prf || PK.seed
```

Do not fabricate an encoded SLH-DSA secret key from arbitrary 64 bytes. Use:

```rust
SlhDsaShake128fSigner::secret_key_from_seed_material(...)
```

Invalid keys/signatures must return `None` or `false`. Do not expose why.

---

## When fixing errors

1. Read the relevant file.
2. Edit the file directly.
3. Run the smallest relevant check.
4. Fix new errors.
5. Repeat until clean.
6. Run the final verification matrix if feature behavior changed.

Use:

```bash
cargo fmt
cargo check --no-default-features
cargo check --no-default-features --features formal_pq
cargo test --no-default-features
cargo test --no-default-features --features formal_mldsa
cargo test --no-default-features --features formal_slhdsa
cargo test --no-default-features --features formal_pq
```

SLH-DSA tests are slow on Termux/Android. Do not remove them just because they are slow.

---

## When adding code

- Keep functions stateless unless the type is explicitly a root/state container.
- Do not emit logs, diagnostics, telemetry, or debug prints.
- Do not add network, filesystem persistence, or hidden caches.
- Zeroize transient secrets after use.
- Avoid `unwrap()`/`expect()` in public paths.
- Prefer `Option`/`bool` failure for verification boundaries.
- Keep public comments precise: describe invariants, not operational secrets.
- Prefer small, auditable APIs over clever generic machinery.

---

## When updating documentation

Documentation must preserve the philosophy:

- no logs
- no metadata
- no trace
- stateless transitions
- aggressive wipe/zeroize
- post-quantum readiness
- offline/no-network boundary

Do not market the project as fully audited unless an actual external audit exists. Say what is implemented and verified by tests, not more.

---

## When in doubt

- Wipe > leak
- Refuse > guess
- Math > abstraction
- Silence > explanation
- Smaller surface > convenience
- Feature gate > default dependency
