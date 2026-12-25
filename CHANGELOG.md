# Changelog

All notable changes to this project are documented here.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
adheres to the breaking-change and deprecation rules in
[`STABILITY.md`](./STABILITY.md) rather than strict SemVer prior to `1.0.0` — see that
document for what counts as breaking inside `0.x`.

## Yanked versions

Seven versions are yanked. Each line gives the date it was yanked, from the crates.io audit
log, and the reason. No reason was written down when these yanks were made, so each says
"reason not recorded". Where this changelog documents a defect in that version, the line
names it, without claiming it was the reason. Each was yanked after its successor was
published.

- **0.1.0**: yanked 2026-09-03, when 0.3.0 was published. Reason not recorded. Its `fndsa`
  feature linked `pqcrypto-falcon`, which carried three unmaintained-upstream advisories
  (RUSTSEC-2026-0162/0163/0165), fixed in 0.2.0.
- **0.2.0**: yanked 2026-09-03, when 0.3.0 was published. Reason not recorded. Its README and
  doc examples pinned `pqc-sig = "0.1"`, so following the Quick Start installed 0.1.x
  (fixed in 0.2.1).
- **0.2.1**: yanked 2026-09-03, when 0.3.0 was published. Reason not recorded.
- **0.3.0**: yanked 2026-09-04, four minutes after 0.3.1 was published. Reason not recorded.
  0.3.1 changed only crates.io metadata (the `wasm` keyword and the `wasm` and `no-std`
  categories).
- **0.3.1**: yanked 2026-09-10, after 0.4.0 was published. Reason not recorded.
- **0.4.0**: yanked 2026-09-23, after 0.4.1 was published. Reason not recorded.
- **0.4.1**: yanked 2026-09-24, after 0.4.2 was published. Reason not recorded. Its `src/`
  is identical to 0.4.0's.

## 0.4.0 to 0.4.3: what changed

For a consumer on 0.4.0 or 0.4.1 (both yanked), `cargo update -p pqc-sig` inside `0.4`
brings in 0.4.3. Taken from `git diff v0.4.0 v0.4.3`:

- **No library code changed.** `src/` is identical in 0.4.0, 0.4.1, 0.4.2 and 0.4.3. The API,
  the wire formats and behaviour are the same, and keys and signatures move between them
  unchanged.
- **A `ctutils >= 0.4.4` floor** (0.4.3) for
  [RUSTSEC-2026-0385](https://rustsec.org/advisories/RUSTSEC-2026-0385.html). `ml-dsa` and
  `slh-dsa` already pulled `ctutils` in, so no crate is added to the graph. The floor stops a
  resolver choosing an affected version.
- **MSRV 1.85 to 1.87** (0.4.3), because the fixed `ctutils` needs Rust 1.87. On 1.87,
  resolve with `CARGO_RESOLVER_INCOMPATIBLE_RUST_VERSIONS=fallback` or `resolver = "3"` so
  Cargo picks `sha2` 0.11.0 rather than 0.11.1, which needs 1.88.
- **Metadata** (0.4.2): `homepage` and `documentation` are set, and the README gains the crate
  family header and footer.
- **Development only** (0.4.1): benchmarks (`benches/signatures.rs`, `BENCHMARKS.md`,
  `scripts/bench-report.mjs`) and a `criterion` dev-dependency. Consumers don't build them.
- **Policy text** (0.4.2, 0.4.3): `STABILITY.md` gained a yank rule in 0.4.2 and the MSRV
  security exception in 0.4.3.

0.4.3 was released from the `release/0.4` branch, so its full entry is in that branch's
`CHANGELOG.md`, not below.

## [0.6.2] - 2026-12-21

### Added

- `DualSigner::export_secrets` and `DualSigner::from_secrets`, with the `DualSignerSecrets` bundle:
  save and restore a dual signer from its raw key bytes. The bundle zeroizes on drop and its `Debug`
  output is redacted. Treat the exported bytes as secret key material.
- `SignerRole::AuditLogger` and `SignerRole::ComplianceEscrow`. `SignerRole` is not
  `#[non_exhaustive]`, so a downstream `match` on it with no wildcard arm must add the two
  variants. No such match was found in the 0x307 repositories.

### Changed

- `SignerRole` deserialization is now hand-written. It still accepts every previous variant name and also the
  kebab-case form (`audit-logger`). Serialized output is unchanged.

## [0.6.1] - 2026-12-17

- Documentation and metadata refresh: README banner and links (0x307.com/crates). No API or code change.

## [0.6.0] - 2026-12-10

- **Breaking:** `prehash` is now an opt-in feature.
- Added role-bound `SigningContext` and `DualSignature` policy and custody checks.
- Secret types are redacted in debug output.
- 0.5.x is now legacy and gets security patches until 2027-06-10.

## [Unreleased]

## [0.5.3] - 2026-12-02

The same code as 0.5.3-rc.1. Only the version changed. It's published as a final release so
crates that require `pqc-sig = "0.5"` (aethel-core among them) can resolve `jose-composite`:
Cargo never picks a prerelease for a plain `0.5` requirement. The JOSE composite still
follows `draft-ietf-jose-pq-composite-sigs-07`, which may change.

## [0.5.3-rc.1] - 2026-11-30

### Security

- **`hybrid`: ed25519-dalek 2.2 to 3.0**, which moves curve25519-dalek to 5.1 or later and
  clears RUSTSEC-2026-0620 (AVX-512 scalar multiplication bug). No public type changed.
  Ed25519 output is unchanged, pinned by an RFC 8032 known-answer test.

### Added

- **`jose-composite` feature** (implies `ml-dsa`): `pqc_sig::jose`.
  - AKP JWK (RFC 9964) for ML-DSA-65 and for the composite, strict decode, byte-for-byte
    round trip, RFC 7638 thumbprints and RFC 9278 thumbprint URIs.
  - `ML-DSA-65-ES256` as in `draft-ietf-jose-pq-composite-sigs-07` (23 November 2026) and
    RFC 10073, with the P-256 half from RustCrypto `p256` 0.14. Both halves must verify.
    Verified against the draft's Appendix A.1 example. No third-party verifier exists yet.
  - Compact JWS sign and verify for `ML-DSA-65` (empty context) and `ML-DSA-65-ES256`; the
    header `alg` must equal the key's `alg`.
  - An interop test against npm `jose` 6.1+ on Node 24.7+ (`tests/interop/`), required in CI.
- `CompositePublicKey::verify_strict` and `jws::verify_compact_strict`, which refuse a
  high-S ECDSA half. Signing always emits low-S; standard verification still accepts both,
  as the draft requires. ECDSA signatures are malleable, so do not hash a signature into an
  identifier unless you verified strictly.
- The `hybrid` feature is unchanged and still not the IETF composite.

## [0.5.2] - 2026-11-16

A patch release. No API break, no change to behaviour, and no change to any wire encoding:
the golden encoding vectors (`tests/encoding_vectors.rs`) and every published KAT pass
unchanged.

### Added

- **NIST ACVP vectors for ML-DSA-65** (SIG-01): keyGen, sigGen and sigVer, from
  usnistgov/ACVP-Server at commit `975de31e`, in `tests/vectors/acvp/` and run by
  `tests/acvp_ml_dsa_65.rs`. Trimmed to ML-DSA-65 and to what the public API can run:
  keyGen 25 of 25 cases, sigGen 43 of 120, sigVer 21 of 60. Left out: internal-interface
  and external-mu groups, and pre-hash cases with hashes pqc-sig doesn't accept for
  ML-DSA-65. sigGen is checked by verifying NIST's signatures: reproducing them needs the
  expanded signing key or `rnd`, which the public API doesn't take. Source, revision and
  trimming are in `tests/vectors/README.md`; `scripts/trim-acvp-ml-dsa-65.py` regenerates
  the files.
- **`supply-chain/audits.toml`**: cargo-vet audits of this crate's own live versions (0.4.2,
  0.4.3, 0.5.0, 0.5.1), importable by consumers (see the file's header).

### Removed

- **The unused `subtle` dependency** (SIG-02). Nothing in the crate used it. Default and
  encoding-only builds no longer have `subtle` in their graph; with `hybrid` it still comes
  in through `ed25519-dalek`. The `ctutils >= 0.4.4` floor stays: it is unused in code but is
  the RUSTSEC-2026-0385 floor from 0.5.1.

### CI

- `ci.yml` runs on pull requests into `main` only, the filter `cargo-deny.yml` already had.
  Stacked story PRs, based on feature branches, no longer run the matrix; the merge PR into
  `main` does. `push` is unchanged.

### Documentation

- **The yank text is now true** (FAM-01). `SECURITY.md` and `STABILITY.md` §6 said no
  version is ever yanked, while 7 of the 11 published versions are. They now describe what is
  done: fix forward, add a RustSec advisory for a security fix, and yank only when a version
  can't be installed or would mislead, with the reason recorded here. The README says the
  same. [Yanked versions](#yanked-versions), at the top of this file, gives one line per
  yanked version.
- **[0.4.0 to 0.4.3: what changed](#040-to-043-what-changed)**, for a consumer on 0.4.0 or
  0.4.1 deciding whether to run `cargo update`. The support table now lists 0.4.3 as the
  latest 0.4.x, and 0.5.2 as the latest 0.5.x.
- **A general security exception in `STABILITY.md` §2**, the same paragraph as pqc-kem's: a
  security fix can ship in a patch even when it falls under "Breaking", if the alternative is
  leaving the defect in the supported line, and the changelog names the rule it breaks. The
  0.5.1 MSRV exception stays as it was. Nothing in 0.5.2 uses either.
- **The hybrid is labelled as not interoperable with IETF LAMPS composite signatures**
  (`draft-ietf-lamps-pq-composite-sigs`). The README and the `hybrid` module and item docs
  say the construction and its context framing are crate-defined, and that signatures don't
  verify across the two in either direction.
- **The crate family section** lists all nine crates with a tier and the family line each one
  builds on, the same table as the other family READMEs. aethel-vault is now Lab, and the
  Lab definition reads "keep them off a production identity or payment path".
- **Runnable examples for Multikey.** `SigPublicKey::to_multibase` now has a doctest that
  encodes an ML-DSA-65 key, checks its code is a registered one and decodes it back, and
  `SigAlgorithm::is_private_use_multicodec` has one showing FN-DSA's private-use codes against
  ML-DSA's registered `0x1211`. Before this, the only example was in `docs/MULTICODEC.md`,
  which docs.rs does not show.
- **FIPS 206 link.** The README and `docs/MULTICODEC.md` linked FIPS 206 at
  `csrc.nist.gov/pubs/fips/206/ipd`, which NIST now answers with "Page Not Found", and NIST's
  publication search has no FIPS 206 record. The links now point at NIST's post-quantum
  cryptography project page, and the text no longer calls FIPS 206 a published draft.

## [0.5.1] - 2026-10-23

**Security, and an MSRV raise from Rust 1.85 to 1.87.** No change to the API, the wire
formats or behaviour.

### Security

- **`ctutils` floor for RUSTSEC-2026-0385.** `ml-dsa` and `slh-dsa` reach `ctutils`
  through `hybrid-array` and `digest`. Every `ctutils` before 0.4.4 has
  [RUSTSEC-2026-0385](https://rustsec.org/advisories/RUSTSEC-2026-0385.html): its
  constant-time mask generation and `u128` comparisons could compile to branches on secret
  values. pqc-sig now names `ctutils = "0.4.4"` as a direct, optional dependency, enabled by
  `ml-dsa` and `slh-dsa`. It is a version floor only. No resolver, including the MSRV-aware
  fallback, can now choose an affected version. The encoding-only build does not pull
  `ctutils` in, before or after.
- The committed lockfiles for `pqc-sig-wasm` and the downstream-consumer fixture move from
  `ctutils` 0.4.2 to 0.4.5.

### Changed

- **MSRV is now Rust 1.87** (`rust-version = "1.87"`, also in `pqc-sig-wasm`). `ctutils`
  0.4.4 and 0.4.5, the fixed releases, need Rust 1.87. The newest `ctutils` that builds on
  1.85 is 0.4.2, which is affected, so 1.85 and 1.86 are no longer supported. An MSRV raise
  is normally breaking. This one ships in a patch release under the new security exception
  in [`STABILITY.md`](./STABILITY.md#2-what-counts-as-a-breaking-change).
  **Migration:** build with Rust 1.87 or later. On 1.87 with default features, a plain
  resolve picks `sha2` 0.11.1, which needs 1.88. Resolve with
  `CARGO_RESOLVER_INCOMPATIBLE_RUST_VERSIONS=fallback` or set `resolver = "3"` and Cargo
  picks `sha2` 0.11.0, which has no advisory. An ML-DSA-only build does not use `sha2`. The
  README's Build Requirements section has the details.
- The `msrv` CI job builds with Rust 1.87.0. It resolves with the MSRV-aware fallback
  first, so it proves that a 1.87-compatible dependency set exists and builds.

### Documentation

- **Version policy.** [`STABILITY.md`](./STABILITY.md#6-versions-and-support-windows) now
  says that no version is ever yanked, including for security bugs. Fixes ship forward with
  a RustSec advisory. A legacy line gets security patches for 6 months after its successor
  ships, then is marked unsupported but stays downloadable. This replaces the old rule on
  when a version is yanked.
- **Support table.** 0.5.x is current. 0.4.x (0.4.2) gets security patches until
  2027-05-31. Versions yanked before 2026-10-22 are not covered.
- **0.4 to 0.5 migration note** in `STABILITY.md`, taken from the 0.5.0 entry below.
- `SECURITY.md` and the README point to the support table.

## [0.5.0] - 2026-09-24

**Breaking for `default-features = false` consumers only.** ML-DSA and SLH-DSA move behind
features, so the key and signature encodings can be used without any signature
implementation. Default-feature consumers see no change, and every wire encoding is
byte-identical to 0.4.2.

### Migration

If you depend on pqc-sig with `default-features = false`, add the algorithms you use:

```toml
# 0.4
pqc-sig = { version = "0.4", default-features = false }
# 0.5
pqc-sig = { version = "0.5", default-features = false, features = ["ml-dsa", "slh-dsa"] }
```

Without them, `fips204`, `fips205` and the `MlDsa*`/`SlhDsa*` keypair re-exports don't
exist, and the build fails with an unresolved import rather than behaving differently.

### Added

- **`ml-dsa` feature** (default): ML-DSA-44/65/87, FIPS 204.
- **`slh-dsa` feature** (default): the twelve SLH-DSA parameter sets, FIPS 205. Also gates
  the `pkcs8`, `der` and `spki` dependencies, which only SLH-DSA needs.
- **An encoding-only build.** `default-features = false, features = ["std"]` (or no
  features, for `no_std`) compiles `SigAlgorithm`, `SigPublicKey`, `SigSecretKey`,
  `Signature`, `SignedMessage`, the multicodec codes, W3C Multikey, base64url and JSON,
  and no signature implementation. For code that carries keys and signatures but doesn't
  sign or verify: DID tooling, resolvers, SDKs whose signing happens elsewhere.
- **`tests/encoding_vectors.rs`:** SHA-256 of all five wire encodings (Multikey, public
  key JSON, signature base64url, signature JSON, signed-message JSON) for all 17
  algorithms. Generated by 0.4.2 before the split, and run in every feature combination,
  including encoding-only. Includes a round-trip test for each encoding and a control
  showing a one-byte change is detected.
- **CI job `encoding-only`:** fails if `ml-dsa`, `slh-dsa`, `fn-dsa` or `ed25519-dalek`
  appears in the encoding-only dependency graph. It first runs the same check on the
  default build, where it must find `ml-dsa`, so the check can't pass by being unable to
  fail. Then it runs the encoding tests and clippy (`-D warnings`) in that configuration.

### Changed

- `hybrid` now implies `ml-dsa`, which it's built on.
- The ML-DSA and SLH-DSA test suites, the examples and the benchmarks declare
  `required-features`, so `cargo test --no-default-features` builds only what the
  encoding-only surface can run.
- `pqc-sig-wasm` and the downstream-consumer fixture enable `ml-dsa` and `slh-dsa`
  explicitly, and the wasm CI job builds the core crate for wasm32 encoding-only, with the
  default algorithms, and with every feature.

### Benchmarks

- **The signing benchmarks sign with a fixed key.** The key each signing group signs with
  is now derived from a fixed seed, so every run signs with the same key and criterion's
  run-to-run comparison is like for like. Previously each run generated a fresh key, and
  because signing cost depends on the key, ML-DSA-87 signing moved as much as 18% between
  consecutive runs on a steady machine purely from the change of key. That was why 0.4.1's
  `BENCHMARKS.md` had to describe signing figures as ±20%.
- The harness generates the fixed key twice and asserts both are identical before
  benchmarking. `sign` ignores its RNG argument; if `generate` ever did the same, the run
  stops rather than silently returning to comparing different keys.
- A fixed key does not remove key-dependence. Absolute signing figures describe one key,
  and across keys signing cost varies by about 17%. `BENCHMARKS.md` says so.

## [0.4.2] - 2026-09-23

Documentation and metadata only. No change to the API, the wire formats or behaviour.

- The README opens with the crate's tier, MSRV, license and audit status, and ends with the
  0x307 crate family: the six crates with their tiers, the runnable examples in
  [0x307/examples](https://github.com/0x307/examples), and one audit statement shared by all
  of them. The same section is in the crate docs, so it renders on docs.rs.
- `Cargo.toml` sets `documentation` (docs.rs) and `homepage` (0x307.com/crates).
- `STABILITY.md` states when a version is yanked.

## [0.4.1] - 2026-09-23

No library code changes. `src/` is identical to 0.4.0; this release exists to
ship measured performance figures alongside the crate.

### Added

- **`BENCHMARKS.md`** — the cost of every signing, verification and key
  generation operation the crate offers, across ML-DSA-44/65/87, FN-DSA-512/1024
  and SLH-DSA-SHA2-128f/s. Measured on a dedicated-core Intel Xeon Platinum
  8488C, not a laptop, and regenerated from criterion's own JSON by
  `scripts/bench-report.mjs` rather than written by hand, so the table and the
  harness that produced it cannot drift apart. Each figure is a median with a
  95% confidence interval, and the document states its own provenance: crate
  version, commit, toolchain, CPU, build profile and features.

- **A stability check the document runs on itself.** Every suite is run three
  times and only the third is reported: the first warms the machine and is
  discarded, the second is a baseline, and the third is compared against it.
  Anything that moved more than 5% between the last two runs of unchanged code
  is listed by name, because a benchmark that moves without the code moving has
  measured the machine rather than the crate.

- `benches/signatures.rs`, the harness. `criterion` is a new dev-dependency
  with its plotting stack disabled; nothing is added to what consumers build.

### Known limitations of the figures

- **Signing figures are ±20%.** Signing cost depends on the key, and each
  benchmark run generates a fresh one. Across six independent keys at
  ML-DSA-65, mean signing cost ranged 650–761 µs, a 17% spread, and on the
  dedicated-core machine that produced these figures ML-DSA-87 signing moved
  up to 18% between consecutive runs. Differences smaller than about 20%
  between two signing benchmarks are below what this harness can resolve and
  should not be read as findings. Key generation and verification are not
  affected. Deriving the benchmark key from a fixed seed would remove the
  effect and is planned.

- An earlier, unreleased revision of this document reported
  `sign_ctx_deterministic` as ~35% faster than `sign_deterministic` and
  attributed it to the two reaching different APIs. Both claims were wrong:
  with an empty context the two are the identical call into `ml-dsa`, as
  `ml_dsa_65_empty_ctx_interoperates_with_legacy_api` already asserted, and the
  gap did not reproduce across keys. It never shipped in a release. The
  correction is written up in `BENCHMARKS.md` because the reasoning that
  produced it is the most useful thing in that file. (`0X3-195`)

## [0.4.0] - 2026-09-09

Per `STABILITY.md` §2/§4, this is a **purely additive, non-breaking** release — every
gap-closing change below is a new opt-in method, type, or artifact; no existing signature,
wire format, or default behavior changes. Minor version bump (`0.3.1` → `0.4.0`), no
"Migration from 0.3.x" section required.

Five stakeholder-identified gaps (S-1..S-5, see `docs/GAP_VALIDATION.md`) are closed in this
release.

### Added

- **Domain-separated signing (S-1)** — new [`src/ctx.rs`](src/ctx.rs) with
  `pub const MAX_CONTEXT_LEN: usize = 255` (re-exported at the crate root) and
  `pub(crate) fn check_ctx`; new `SigError::ContextTooLong { len: usize }` variant. Every
  `MlDsa44/65/87Keypair` and all 12 `SlhDsa*Keypair` types gain
  `sign_ctx(rng, ctx, msg)`, `sign_ctx_deterministic(ctx, msg)`, and
  `verify_ctx(pk, ctx, msg, sig)`, implemented via `ml-dsa`'s native
  `sign_deterministic(msg, ctx)`/`verify_with_context` and `slh-dsa`'s
  `try_sign_with_context`/`try_verify_with_context`. `FnDsa512/1024Keypair` gain `sign_ctx`/
  `verify_ctx` via `fn_dsa::DomainContext`. Calling with an empty `ctx` is byte-identical to
  the existing `sign`/`verify`. New example: [`examples/domain_separation.rs`](examples/domain_separation.rs).
  New crate-doc "Domain separation" section in [`src/lib.rs`](src/lib.rs).
- **Pre-hash signing / HashML-DSA + HashSLH-DSA (S-4)** — new
  [`src/prehash.rs`](src/prehash.rs): `#[non_exhaustive] pub enum PreHash { Sha256, Sha384,
  Sha512, Sha3_256, Sha3_384, Sha3_512, Shake128, Shake256 }` with `oid_der()`,
  `digest_len()`, `collision_strength_bits()`, `name()`, re-exported as `pqc_sig::PreHash`;
  new `SigError::InvalidDigestLength { hash, expected, got }` and
  `SigError::PreHashTooWeak { hash, strength, algorithm, required }` variants. ML-DSA (×3) and
  SLH-DSA (×12) gain `pub const SECURITY_STRENGTH_BITS: u32`, `sign_prehash(rng, ctx, hash,
  digest)`, `sign_prehash_deterministic(ctx, hash, digest)`, `verify_prehash(pk, ctx, hash,
  digest, sig)`, implemented per FIPS 204 §5.4 Alg 4/5 and FIPS 205 §10.2.2 Alg 23/25
  (`M' = 0x01 ‖ len(ctx) ‖ ctx ‖ OID ‖ digest`) via upstream `sign_internal`/`verify_internal`
  (`ml-dsa` 0.1.1) and `slh_sign_internal`/`slh_verify_internal` (`slh-dsa` 0.2.0-rc.5).
  Collision strength is enforced to be ≥ the parameter set's security strength (e.g.
  SHA-256 is rejected for ML-DSA-65/87). FN-DSA (×2) gain `sign_prehash`, `verify_prehash`,
  `SECURITY_STRENGTH_BITS` via native `HASH_ID_*`. New example:
  [`examples/prehash_large_payload.rs`](examples/prehash_large_payload.rs). New dev-deps
  `sha2 = "0.10"`, `sha3 = "0.10"`. New crate-doc "Pre-hash signing (large payloads)" section.
- **Hybrid Ed25519+ML-DSA-65 bridge additions (S-2, `hybrid` feature, still off by default)** —
  `HybridSigner::from_ed25519_secret(rng, &[u8; 32])`,
  `from_secret_key_bytes(&[u8; 32], ml_dsa_65_seed: &[u8])`, `secret_key() ->
  HybridSecretKey { ed25519_seed: [u8; 32], ml_dsa_65: Vec<u8> }` (`Zeroize`/
  `ZeroizeOnDrop`, redacted `Debug`), `sign_ctx(rng, ctx, msg)`, `verify_ctx(pk, ctx, msg,
  sig)`, and `pub const HYBRID_CTX_FRAME_DOMAIN: u8 = 0x00`. The ML-DSA half uses native FIPS
  204 `ctx`; the Ed25519 half signs a crate-defined `0x00 ‖ u8(len ctx) ‖ ctx ‖ msg` frame (not
  a standard convention). New example:
  [`examples/hybrid_bridge.rs`](examples/hybrid_bridge.rs) (`required-features = ["hybrid"]`).
  New [`docs/SAGP_NOTES.md`](docs/SAGP_NOTES.md) (recommended `PRIMARY_ALGORITHM` = ML-DSA-65,
  ctx table, Wave-1 accept-hybrid guidance, pre-hash, FN-DSA non-default posture).
- **FN-DSA multicodec status documentation (S-3)** — new
  [`docs/MULTICODEC.md`](docs/MULTICODEC.md): table of all 17 codes (ML-DSA `0x1210–0x1212`,
  SLH-DSA `0x1220–0x122b` registered draft-status upstream; FN-DSA `0x307000`/`0x307001`
  provisional private-use, `FN_DSA_PRIVATE_USE_BASE`, `is_private_use_multicodec()`), plus a
  tracking checklist for upstream registration. README "FN-DSA status" note. **No multicodec
  code values changed.**
- **External proof / published KAT vectors (S-5)** — new
  [`tests/vectors/`](tests/vectors/): 10 JSON files, **132 known-answer test vectors**
  (ML-DSA-44/65/87: 30 each — 2 keygen, 8 pure, 6 ctx, 6 prehash, 3 negative, 5 real NIST ACVP
  `sigVer`; SLH-DSA sha2-128s/128f/192s/192f/256s/256f + shake-128s: 6 each). Provenance: NIST
  ACVP-Server `keyGen` (seed→pk cross-checked; SLH-DSA keys used verbatim) + ACVP `sigVer` for
  ML-DSA; deterministic self-generated signatures for pure/ctx/prehash; curated raw evidence
  in [`tests/vectors/acvp_source/`](tests/vectors/acvp_source/); full provenance writeup in
  [`tests/vectors/README.md`](tests/vectors/README.md); byte-reproducible generator
  [`examples/gen_kat_vectors.rs`](examples/gen_kat_vectors.rs); consumer
  [`tests/kat_tests.rs`](tests/kat_tests.rs) (11 tests, `include_str!`, ships in the packaged
  crate). New [`.github/workflows/wasm.yml`](.github/workflows/wasm.yml): `wasm32-core`,
  `wasm-pack` (+ `node test-wasm.mjs`), `quality` (clippy `-D warnings`, doc `-D warnings`)
  jobs. New README badges (WASM workflow, crates.io, docs.rs, MSRV 1.85) and a "Verification"
  sentence.

### Changed

- [`wit/pqc-sig.wit`](wit/pqc-sig.wit) package bumped to `x307:pqc-sig@0.4.0`; stale
  "FN-DSA NOT WASM-compatible" comments corrected; added the `pre-hash` enum, `sign-ctx`/
  `verify-ctx`, `sign-prehash`/`verify-prehash` functions, and `sig-error` variants
  `context-too-long`/`invalid-digest-length`/`pre-hash-too-weak`. Validated with
  `wasm-tools component wit`.
- [`pqc-sig-wasm/src/lib.rs`](pqc-sig-wasm/src/lib.rs): `sign_ctx`/`sign_prehash` added on all
  15 bound keypairs, plus `{alg}_verify_ctx`/`{alg}_verify_prehash` free functions (60 new
  bindings total) and `parse_prehash(&str)` (dispatches by `PreHash::name()`).
  `verify_ctx`/`verify_prehash` now return `Result<(), JsValue>` instead of `bool`, so
  verification errors are observable from JS rather than silently collapsed to `false`.
  [`test-wasm.mjs`](test-wasm.mjs) gains 4 new tests (22 total).
- [`build.ps1`](build.ps1) now reads the shipped package version from `Cargo.toml` instead of
  a hardcoded string, so `dist/package.json` can no longer drift stale after a version bump.
  Stale `0.1.0` strings in `README.md` fixed.

### Security notes

- Native FIPS domain-separation context (`ctx`) is capped at `MAX_CONTEXT_LEN = 255` bytes and
  enforced by `check_ctx` on every `sign_ctx`/`verify_ctx` call, per FIPS 204/205.
- Pre-hash signing enforces the chosen hash's collision strength is ≥ the target parameter
  set's security strength (`SigError::PreHashTooWeak`) — callers cannot silently downgrade
  security by pre-hashing with a weak digest.
- The hybrid bridge's Ed25519-half context framing (`HYBRID_CTX_FRAME_DOMAIN` = `0x00 ‖
  u8(len ctx) ‖ ctx ‖ msg`) is a **crate-defined convention, not a standardized one** — it is
  not compatible with other implementations' domain separation of classical Ed25519.
  `sign_ctx(&[], m)` is intentionally **not** byte-identical to the legacy `sign(m)` wire
  format for the hybrid signer (unlike the native ML-DSA/SLH-DSA `sign_ctx`, which is
  empty-context-compatible).
- ML-DSA `sign`/`sign_ctx`/`sign_prehash` remain **deterministic** in this release — the
  caller-provided `rng` is accepted but currently ignored (hedged/randomized ML-DSA signing
  needs a `rand_core` 0.6→0.10 adapter; pre-existing, tracked as `TODO(hedging)`). This is
  unchanged behavior, not a regression introduced by this release.

### Known limitations

- SLH-DSA cannot stream a message by construction (the whole message must be buffered before
  hashing) — pre-hash signing (S-4) is the recommended answer for large payloads.
- SLH-DSA KATs have ACVP-sourced *keys* but self-generated *signatures* — the upstream ACVP
  `sigGen` files (30–38 MB) were not curated in this pass; see
  [`tests/vectors/README.md`](tests/vectors/README.md#future-improvement-not-done-in-this-pass-recorded-for-the-next-one).
- Published KATs cover **7 of the 12 SLH-DSA parameter sets** (all six SHA2 sets plus
  `SHAKE-128s`). `SHAKE-128f`, `SHAKE-192s`, `SHAKE-192f`, `SHAKE-256s` and `SHAKE-256f` have
  no published vectors in this pass — SLH-DSA signing wall-time was the constraint; see
  [`tests/vectors/README.md`](tests/vectors/README.md).
- Test coverage is uneven across the SLH-DSA SHAKE sets: **`SHAKE-192s` and `SHAKE-192f` have
  no automated tests**, and `SHAKE-256f` is covered only by a Multikey encoding check that
  never signs or verifies. All three are exposed API and are thin wrappers over the same
  upstream `slh-dsa` generics as the covered sets, but that wiring is not asserted by a test.
- Of the 132 published vectors, **15 are verbatim NIST ACVP `ML-DSA-sigVer` cases** (5 each for
  ML-DSA-44/65/87, carrying NIST's own `pk`/`message`/`ctx`/`signature` and expected result).
  The other 117 use ACVP-derived *key material* with signatures this crate generated itself, so
  they are round-trip/self-consistency tests rather than independent cross-validation.
- `pqc-sig-wasm` does not bind FN-DSA or `hybrid` (unchanged from 0.3.x) — WASM exposes ML-DSA
  and SLH-DSA only.

## [0.3.0] - 2026-09-02

Per `STABILITY.md` §2/§4, this is a breaking release — two independent pieces of work land
together (see "Migration from 0.2.x" below).

### Added

- New sibling crate [`pqc-sig-wasm`](pqc-sig-wasm/) (`publish = false`) — the standalone
  `wasm32-unknown-unknown` cdylib artifact and JS bindings for ML-DSA and SLH-DSA, split out
  of the root crate. Unconditionally supplies `#[global_allocator]`/`#[panic_handler]`, since
  it is always the final linked artifact by construction.
- New CI jobs: `pqc-sig-wasm (wasm32 cdylib artifact)` builds the real WASM artifact with
  `--no-default-features`; `Downstream consumer (no_std + external std leak, wasm32)` builds
  `tests/downstream-consumer-fixture/`, a minimal crate that reproduces the class of defect
  this release fixes — no pre-existing CI job could have caught it, since every one of them
  built the crate by itself rather than from a consumer's build graph.
- **Provisional, `0x307`-reserved private-use multicodec codes for FN-DSA**: `0x307000`
  (`FN-DSA-512`) and `0x307001` (`FN-DSA-1024`). `SigAlgorithm::multicodec_code()` now
  returns `Ok(..)` for both (previously `Err(..)`, since no upstream multiformats/multicodec
  code is registered for FN-DSA/Falcon). `SigPublicKey::to_multibase()` / `from_multibase()`
  therefore now work for FN-DSA public keys, producing valid W3C Multikey output that
  independently-written decoders (`multibase` + `ssi-multicodec`) correctly parse
  structurally — see `tests/ssi_interop_test.rs`. This is a **provisional** reservation, not
  an upstream registration; see `src/types.rs`'s `FN_DSA_PRIVATE_USE_BASE` doc comment for the
  full rationale, interop scope (0x307-controlled systems only, not generic third-party
  multicodec tooling), and the revisit trigger for migrating to a real code if/when
  multiformats/multicodec registers one.
- `SigAlgorithm::is_private_use_multicodec()` — returns `true` for FN-DSA (currently the only
  private-use entries), `false` for the upstream-registered ML-DSA/SLH-DSA codes, so callers
  can flag/log non-standard Multikey output if they care.
- New multibase round-trip tests for FN-DSA-512/1024 in `tests/multibase_tests.rs`
  (round-trip, cross-variant rejection, no collision with registered codes) and new
  independent-decoder structural-validity tests in `tests/ssi_interop_test.rs`.

### Changed

- **BREAKING:** `[lib] crate-type` narrowed from `["cdylib", "rlib"]` to `["rlib"]`. The root
  crate is now a pure library and never the final linked artifact.
- **BREAKING:** the `wasm` feature and `src/wasm.rs` are removed from this crate — that
  surface moved to `pqc-sig-wasm`, it is not duplicated.
- Added "When to choose FN-DSA over ML-DSA" guidance to `README.md`, and corrected its WASM
  compatibility framing (FN-DSA has been pure-Rust and WASM-compatible since `0.2.0`'s
  `fn-dsa` migration).
- `tests/ssi_interop_test.rs`'s `fn_dsa_has_no_multikey_to_validate` test (which asserted
  `to_multibase()` *fails* for FN-DSA) is replaced by
  `fn_dsa_512_is_structurally_valid_multikey_per_independent_decoder` /
  `fn_dsa_1024_is_structurally_valid_multikey_per_independent_decoder`, which assert it
  *succeeds* and independently validates — the old test's premise (no multicodec code exists)
  is what this release changes.

### Migration from 0.2.x

- **Library consumers of `pqc-sig` (the common case): no change needed.** `cargo add
  pqc-sig` / `pqc-sig = "0.3"` is enough, unless you were previously enabling
  `features = ["wasm"]` on `pqc-sig` directly — see below.
- **If you consumed `pqc-sig`'s WASM/JS bindings, or built `pqc-sig` itself with
  `--features wasm`:** that surface moved to the new `pqc-sig-wasm` crate. The compiled JS/TS
  API is unchanged; only the Rust-side crate producing it changed. If you build the WASM
  artifact yourself, point your build at `pqc-sig-wasm/` (or `build-wasm.ps1`) instead of
  `pqc-sig/`.
- **If you called `SigAlgorithm::multicodec_code()`, `SigPublicKey::to_multibase()`, or
  `from_multibase()` on `FnDsa512`/`FnDsa1024` and depended on the `Err` result:** these now
  return `Ok(..)` with a provisional private-use code. Call
  `SigAlgorithm::is_private_use_multicodec()` if you need to distinguish provisional from
  upstream-registered codes in your own logic.

## [0.2.1] - 2026-09-01

### Fixed

- README.md and `src/lib.rs`'s doc-comment code examples still pinned `pqc-sig = "0.1"`.
  Caught reviewing the published `0.2.0` crates.io page — since crates.io READMEs are
  immutable per version, this could only be fixed by a new release. A caret range `"0.1"`
  matches only `0.1.x`, so anyone following Quick Start (or the WASM/`no_std`/hybrid
  examples) on `0.2.0` would have installed the old pre-0.2.0 crate, missing the `fndsa`
  migration and the `hybrid` feature entirely. Docs-only change, not breaking.

## [0.2.0] - 2026-09-01

### Added

- Hybrid Ed25519 + ML-DSA-65 combiner (`hybrid` feature) — `HybridSigner` produces both a
  classical and a post-quantum signature; verification requires both to pass, with the
  failing side identifiable in the error. Pure Rust, WASM-compatible.

### Changed

- `fndsa` feature migrated from `pqcrypto-falcon` (C FFI) to
  [`fn-dsa`](https://crates.io/crates/fn-dsa) (pure Rust). `cargo build --target
  wasm32-unknown-unknown --features fndsa` now succeeds; no C compiler is needed to build any
  feature of this crate. Resolves RUSTSEC-2026-0165/0163/0162.
- **BREAKING:** `FnDsa512Keypair::generate()` / `FnDsa1024Keypair::generate()` now require a
  caller-provided RNG: `generate() -> SigResult<Self>` is now `generate<R: CryptoRng +
  RngCore>(rng: &mut R) -> SigResult<Self>`. Migration: pass `&mut OsRng` (or any
  `CryptoRng + RngCore`) — matches this crate's RNG convention everywhere else;
  `pqcrypto-falcon` previously used its own internal RNG.
- **BREAKING:** `FnDsa512Keypair::sign()` / `FnDsa1024Keypair::sign()` now also take a
  caller-provided RNG: `sign(&self, message: &[u8]) -> SigResult<Signature>` is now
  `sign<R: CryptoRng + RngCore>(&self, rng: &mut R, message: &[u8]) -> SigResult<Signature>`.
  FN-DSA signing is randomized, unlike ML-DSA's deterministic signing.
- **BREAKING:** FN-DSA secret key wire size changed: `SigAlgorithm::secret_key_size()` now
  returns 1345 for `FnDsa512` (was 1281) and 2369 for `FnDsa1024` (was 2305) — `fn-dsa`'s own
  encoded signing-key format, implementation-defined like the existing ML-DSA seed encoding.
  A secret key serialized before this change cannot be loaded after it; regenerate keypairs.
  Public key and signature sizes are unchanged.

## [0.1.0] - 2026-08-27

### Added

- Initial release: ML-DSA-44/65/87 (FIPS 204), all 12 SLH-DSA parameter sets (FIPS 205), and
  FN-DSA-512/1024 (FIPS 206 draft, `fndsa` feature) — 17 algorithms, 79 tests passing (lib
  unit tests, per-algorithm integration tests, Multikey encoding tests, and independent
  multicodec interop tests, plus doctests).
- WASM-compatible builds (`wasm` feature) for ML-DSA and SLH-DSA, with a WIT Component Model
  interface at `wit/pqc-sig.wit`.
- `no_std` + `alloc` support, caller-provided RNG, secret keys zeroized on drop.
- `SigPublicKey::to_multibase()` / `from_multibase()` emit valid [W3C
  Multikeys](https://www.w3.org/TR/controller-document/#multikey) — output carries a
  [multicodec](https://github.com/multiformats/multicodec) varint prefix identifying the key
  type, for ML-DSA and SLH-DSA keys. `to_multibase()` returns `SigResult<String>`;
  `from_multibase()` verifies the embedded multicodec code matches the `algorithm` argument.
  FN-DSA (FIPS 206 / Falcon) is not supported by either function — no multicodec code is
  registered for it upstream yet.
- CI: clean-room build verification (`.github/workflows/ci.yml`) — fresh checkout, no cached
  toolchain/registry/build state, on every push to `main` and every pull request. Builds and
  tests default features and `--all-features`, and separately builds/tests the packaged
  `cargo package` artifact under both.
- Program artifacts: `CONTRIBUTING.md`, `SECURITY.md`, `CODE_OF_CONDUCT.md`, `STABILITY.md`,
  issue templates, `LICENSE-MIT` / `LICENSE-APACHE`.
- Dependency scanning: `deny.toml` and `.github/workflows/cargo-deny.yml` — `cargo-deny`
  advisories/bans/licenses/sources on every push to `main`, every pull request, and weekly,
  with a failing scheduled run opening a tracking issue. Deliberately a separate workflow
  from `ci.yml` and not a required check: the `advisories` check is expected to fail on the
  archived-upstream PQClean advisories behind the non-default `fndsa` feature, which are
  documented as accepted in `SECURITY.md` rather than suppressed.

See [release-notes.md](release-notes.md) for full detail, including how the Multikey output
was independently verified against `multibase` and `ssi-multicodec`.
