# PQ-HPKE client feasibility assessment

**Status:** Investigation only; no PQ implementation or production behavior changed.  
**Assessment date:** 2027-01-02  
**Base:** Client PR #14 head `43c74dd38278cea78138c0ec332e7c8cbdf8d0a4`.

## Executive conclusion

The client can move toward optional PQ-HPKE while remaining an ODoH-only client and preserving RFC 9230 X25519 interoperability. The current odoh-rs dependency/API path does not provide that capability. The required path is a narrowly scoped, profile-aware ODoH crypto-layer rewrite or maintained fork, while preserving RFC 9230 wire framing and classical interoperability.

Do not select a PQ profile solely from a draft codepoint. The current IANA registry identifies 0x647A as X-Wing, while draft-ietf-hpke-pq-05 requests a corresponding MLKEM768-X25519 registration update. The selected implementation must pin the exact X-Wing/concrete-hybrid specification and HPKE suite tuple, then pass official vectors.

## Findings from this repository

- `Cargo.toml` pins `odoh-rs = 1.0.5`.
- The resolved lockfile contains `hpke = 0.14.1`; the current locked HPKE dependency graph includes X25519 support but no ML-KEM dependency.
- Client ODoH operations in `src/odoh.rs` use the fixed `odoh_rs::encrypt_query`, `decrypt_response`, and `ObliviousDoHConfigContents` API.
- `src/odoh_profile.rs` now parses `ObliviousDoHConfigs` independently of `odoh-rs` and performs explicit supported-profile selection. Static and cached config state stores the selected profile plus raw contents, and query handling dispatches on that profile. Only classical RFC 9230 X25519 is currently implemented; PQ profiles remain unsupported and are skipped.
- TLS is a separate layer: `rustls`/ `tokio-rustls` with AWS-LC is used for HTTPS transport. TLS hybrid key exchange must not be conflated with the ODoH HPKE KEM.
- The default local DNS listener remains `127.0.0.1:5300`; this work must not change it.

## Upstream/library evidence

- The published `odoh-rs 1.0.5` documentation says it implements RFC 9230 using the default suite X25519/HKDF-SHA256/AES-128-GCM and explicitly says it does not provide full crypto agility: https://docs.rs/odoh-rs/1.0.5/odoh_rs/
- The Rust `hpke` crate 0.15.3 documents ML-KEM and X-Wing implementations behind features, but that does not make the current `odoh-rs` API generic or prove ODoH interoperability: https://docs.rs/hpke/0.15.3/hpke/
- The `hpke::Kem` trait is compile-time generic rather than a runtime-dispatched KEM interface. A multi-profile ODoH implementation must therefore design explicit safe dispatch around the parsed config, rather than assume a dependency bump alone adds agility: https://docs.rs/hpke/0.15.3/hpke/trait.Kem.html

## Standards and registry gate

As of this assessment:

- `draft-ietf-hpke-pq-05` is an Internet-Draft expiring 2027-01-07. It defines pure ML-KEM and PQ/traditional hybrid HPKE KEMs, but it is not an RFC: https://datatracker.ietf.org/doc/draft-ietf-hpke-pq/
- The live IANA HPKE registry currently lists KEM ID `0x647A` as X-Wing, referencing the X-Wing draft: https://www.iana.org/assignments/hpke
- The HPKE-PQ draft's requested IANA updates include reusing `0x647A` for its MLKEM768-X25519 hybrid entry. This conflicts with the registry's current X-Wing entry until the standards/registry process resolves it. Do not hard-code `0x647A` based on one draft or one library.
- The current `hpke` crate documentation describes X-Wing based on a separate X-Wing draft. Do not assume its X-Wing implementation is wire-compatible with every later PQ-HPKE hybrid construction.

**Decision:** no KEM ID, suite tuple, config serialization, or draft revision is selected by this assessment. Re-check the active draft and IANA registry immediately before implementation.

## Proposed implementation path

1. Preserve `odoh-rs` as the production classical ODoH implementation.
2. Determine whether upstream `odoh-rs` can accept a narrow generic/profile-aware extension. Prefer an upstream contribution or a small, auditable adapter over maintaining a fork or replacing ODoH.
3. Prototype the candidate HPKE implementation separately from production ODoH. Require exact agreement with the selected draft's KEM, KDF, AEAD, serialization, key encoding, and official vectors.
4. Define explicit config parsing/selection: known supported profiles may be selected; unknown or unsupported profiles must be skipped/rejected safely; never reinterpret an unknown profile as X25519.
5. Keep classical X25519 available for existing targets. PQ is optional and target-config-driven; do not make it mandatory for all targets.
6. Keep TLS hybrid key exchange as a separate test/feature. It protects HTTPS transport, not the ODoH payload's HPKE layer.
7. Test the client through unchanged public relays only after a matching target implementation exists. Measure relay request size/content-type/forwarding behavior; no relay modification is assumed.
8. Benchmark host and AR9344/OpenWrt builds for CPU, memory, binary size, latency, and startup cost before considering deployment.

## Explicit non-goals

- No in-house replacement for RFC 9230 ODoH.
- No change to default listener port `5300`.
- No removal or silent replacement of classical X25519.
- No plaintext DNS fallback.
- No change to production TLS provider solely to pursue PQ-HPKE.
- No public-relay modifications, production deployment, or production key changes.

## Evidence and verification status

- Repository source/dependency inspection: completed for the base commit above.
- Current IETF draft and IANA registry review: completed for 2027-01-02; must be refreshed because the draft is near expiry and registry assignments may change.
- PQ-HPKE implementation: not started.
- ODoH PQ interop: not tested.
- OpenWrt/AR9344 PQ performance: not tested.
- No production code, configuration, or release artifacts changed.


## Additional API-level finding

The public `odoh-rs 1.0.5` API confirms that this is more than a missing Cargo feature:

- `ObliviousDoHConfigContents` has private fields and exposes no public profile-generic HPKE context.
- `encrypt_query` accepts that opaque config type and returns the library's fixed ODoH message/secret types.
- `ObliviousDoHKeyPair::private()` is explicitly typed as the private key for `X25519HkdfSha256`, even though `from_parameters` accepts numeric suite parameters.
- Therefore, merely upgrading the transitive `hpke` crate or enabling an ML-KEM feature cannot make the current `odoh-rs` client API PQ-capable.

API references:
- https://docs.rs/odoh-rs/1.0.5/odoh_rs/struct.ObliviousDoHConfigContents.html
- https://docs.rs/odoh-rs/1.0.5/odoh_rs/fn.encrypt_query.html
- https://docs.rs/odoh-rs/1.0.5/odoh_rs/struct.ObliviousDoHKeyPair.html

**Updated integration assessment:** the preferred route is an upstream `odoh-rs` extension that makes the HPKE profile explicit/generic while retaining its RFC 9230 framing and message handling. If upstream work is not feasible, evaluate a narrowly scoped, auditable adapter around the existing library's protocol serialization—not a wholesale ODoH rewrite. Any such adapter must be reviewed against RFC 9230 and official vectors.


## Verified current-upstream assessment — 2027-01-02

The current cloudflare/odoh-rs upstream master was inspected in addition to the published 1.0.5 crate. This matters because upstream has updated its HPKE dependency since the published crate:

- Upstream master Cargo.toml depends on hpke 0.15 but enables only getrandom, alloc, x25519, and aes; it does not enable the ML-KEM feature.
- Upstream src/lib.rs still documents only the default RFC 9230 suite (X25519 / HKDF-SHA256 / AES-128-GCM) and explicitly says it does not provide full crypto agility.
- Upstream src/protocol.rs hardcodes type Kem = X25519HkdfSha256, type Kdf = HkdfSha256, type Aead = AesGcm128, plus fixed KEM/KDF/AEAD IDs.
- ObliviousDoHConfigContents::deserialize rejects any suite IDs other than those constants and requires a 32-byte public key.
- ObliviousDoHKeyPair stores the private key type associated with that single KEM. encrypt_query uses that fixed KEM/KDF/AEAD.
- ODoH response processing also hardcodes Sha256 and Aes128Gcm; it is not enough to change only HPKE encapsulation.
- The existing ODoH framing and message/plaintext serialization are useful, but the config model, profile selection, HPKE setup/export, and suite-dependent response derivation need to become profile-aware.

Upstream source inspected:
- https://github.com/cloudflare/odoh-rs/blob/master/Cargo.toml
- https://github.com/cloudflare/odoh-rs/blob/master/src/lib.rs
- https://github.com/cloudflare/odoh-rs/blob/master/src/protocol.rs

**Conclusion:** the existing odoh-rs library, including current upstream master, does not meet the PQ-HPKE requirement. A dependency bump or feature toggle is insufficient. The implementation should move to a small in-repository odoh-rs-derived/forked core (with upstream BSD-2-Clause attribution) or an equivalent dedicated ODoH module. Preserve its RFC 9230 message framing, plaintext encoding, AAD construction, and classical test vectors; replace the hardcoded crypto/config path with explicit, strict suite dispatch. Avoid rewriting the unrelated HTTP transport, DNS validation, local listener, or TLS layers.

## Profile selection gate

- The live IANA HPKE registry currently lists 0x647A as X-Wing, with a reference to the X-Wing specification.
- draft-ietf-hpke-pq-05 (expires 2027-01-07) requests updating that registry entry to MLKEM768-X25519 at the same codepoint.
- X-Wing is itself a concrete ML-KEM-768 + X25519 hybrid construction, but the implementation must pin the precise revision/definition and prove byte-for-byte agreement with the official vectors. Do not treat similar names or matching key/ciphertext lengths as proof of algorithm equivalence.
- The Rust hpke 0.15.3 crate documents X-Wing and ML-KEM support, but its compile-time-generic API requires explicit dispatch. The actual selected feature set and suite combination must be compiled and tested before adoption.
- For the first interoperable experiment, prefer a single, explicitly named hybrid profile and keep classical X25519 as a separate supported profile. Do not claim arbitrary HPKE agility until each supported KEM/KDF/AEAD combination has tests.
- The ODoH target/Worker must advertise the exact same config profile and use matching key generation, key encoding, HPKE setup/export, response derivation, and message framing. No relay changes are assumed or permitted.

## Implementation decision and guardrails

1. Do not wait for an upstream odoh-rs release: its current API and source are structurally fixed to X25519.
2. Build the smallest maintainable profile-aware ODoH core needed by this client, reusing reviewed upstream serialization/framing code where practical and preserving BSD-2-Clause attribution for copied code.
3. Initially support only the existing classical RFC 9230 suite and one precisely pinned PQ/T hybrid profile. Reject unknown profiles; never silently reinterpret or downgrade them.
4. Keep the PQ path experimental/opt-in. Preserve the current classical path and listener port 5300.
5. Do not change the Worker in this phase. The Worker work begins only after the client profile, vectors, and wire format are established.
6. Required evidence before marking implementation complete: official HPKE vectors, RFC 9230 classical regression vectors, negative/malformed config and message tests, client/target cross-implementation tests, and builds for supported host/OpenWrt targets. No production readiness claim before unchanged-relay end-to-end tests and AR9344 resource measurements.

**Current implementation status:** the initial client-side profile/configuration refactor is in progress on `pq-hpke-client-spike` and draft PR #15. Strict config parsing, classical-profile selection, profile-independent config caching, and explicit query dispatch are implemented in source, but CI validation is still pending. No PQ KEM/HPKE implementation has been added, and no PQ interoperability or production-readiness claim is made.


## Candidate HPKE implementation security gate

A candidate Rust implementation exists, but it is not yet approved for production use:

- RustCrypto hpke 0.15.3 exposes X-Wing and ML-KEM support. Its published audit history says there has been no paid audit of the crate; the cited Cloudflare security review covered version 0.8, not the current 0.15 PQ implementation or its new PQ dependencies.
- The transitive RustCrypto x-wing 0.1.1 crate explicitly says it implements X-Wing draft revision 06 and has never been independently audited. The hpke 0.15.3 X-Wing source also cites the older HPKE-PQ draft-03 mapping. The current X-Wing specification is draft-11. This revision gap must be resolved with byte-for-byte official-vector tests before adopting it.
- hpke exposes both XWing and XWingRejectNonContrib. The latter rejects all-zero X25519 shared-secret results during decapsulation. The Worker/target implementation must pin and test the required behavior; a valid sender-generated ciphertext should interoperate, but malformed low-order-point behavior must not be left implicit.
- The current X-Wing draft and registry assignment remain drafts/registry references, not a published RFC. This is acceptable for an opt-in experiment only, not a claim of finalized or independently audited PQ security.

**Implementation rule:** use the candidate only in an isolated experimental branch until it passes the current draft-11 KEM vectors, HPKE vectors for the exact KDF/AEAD suite, ODoH-specific test vectors, negative decapsulation tests, and security review. Do not enable it in a release build by default or label the service production-PQ-ready based solely on a successful round trip.


## Additional current-revision X-Wing implementation review — 2027-01-02

A Rust implementation matching X-Wing draft-11 was found after the initial assessment: `rxwing 0.1.0-draft11` (published 2026-10-31). This removes the earlier assumption that the only readily available Rust X-Wing implementation is the RustCrypto `x-wing 0.1.1` draft-06 implementation, but it does **not** yet make the candidate acceptable for this client.

Verified from the published crate source and documentation:

- `rxwing` explicitly claims draft-11 compatibility and includes an optional `rfctest` feature with draft-11 test vectors.
- It depends on `rkyber` and `x25519-dalek`; this is a separate implementation stack from RustCrypto's `ml-kem` and X-Wing draft-06 crate.
- The crate explicitly states that it has never been independently audited.
- Its public `generate_keypair` and `encaps` functions obtain randomness internally through `rkyber::randombytes`. They do not accept the caller-provided RNG required by RustCrypto's `hpke::Kem::encap_with_rng` contract.
- The deterministic `generate_keypair_derand` and `encaps_derand` helpers exist in its internal source but are not re-exported by the public module. A direct adapter therefore cannot currently pass an HPKE-supplied RNG through to those operations without a maintained fork or upstream API change.
- The public key is 1216 bytes, the ciphertext is 1120 bytes, and the decapsulation key is 32 bytes, matching the draft-11 X-Wing encodings.

References:
- Crate metadata and security notice: https://docs.rs/crate/rxwing/0.1.0-draft11
- Public API and optional draft-11 vector tests: https://docs.rs/crate/rxwing/0.1.0-draft11/source/src/xwing.rs
- Implementation details, including internal RNG use and deterministic helper visibility: https://docs.rs/crate/rxwing/0.1.0-draft11/source/src/xwing_internal.rs
- X-Wing draft-11: https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/11/

**Updated decision:** `rxwing` is a concrete draft-11 candidate worth further review, not an approved production dependency. Do not wire it into the client yet. First evaluate the `rkyber` implementation and its constant-time/security properties, verify the complete draft-11 vector suite, resolve secure RNG injection without weakening the API contract, inspect zeroization and malformed-key behavior, and assess MIPS/OpenWrt build support. The RustCrypto `hpke 0.15.3` X-Wing path remains unsuitable for a draft-11 claim because its transitive `x-wing 0.1.1` implementation targets draft-06. Do not conflate X-Wing draft-11 with the separate generic hybrid construction in `draft-ietf-hpke-pq`, even where registry codepoints overlap in draft text.


## Registry and draft re-check — 2027-01-02

The IANA HPKE registry and current IETF drafts were re-checked before any profile-aware production integration:

- IANA currently lists KEM ID `0x647A` as **X-Wing**, with the reference `draft-connolly-cfrg-xwing-kem-06`; its registry page was last updated 2026-11-10. The entry is not currently named MLKEM768-X25519.
- The current X-Wing specification is `draft-connolly-cfrg-xwing-kem-11`, published 2026-09-23 and expiring 2027-03-27. It remains an individual Internet-Draft, not a published RFC.
- Separately, `draft-ietf-hpke-pq-05` (published 2026-07-06, expires 2027-01-07) defines `MLKEM768-X25519` using the generic hybrid KEM construction and asks IANA to replace the existing `0x647A` registry entry. That requested change is not reflected in the live IANA registry as of this review.
- HPKE-PQ-05 Appendix A.5 is specifically **MLKEM768-X25519 + HKDF-SHA256 + ChaCha20Poly1305**. The experimental Rust test currently reproduces its published vector. This is useful evidence for that draft's test profile; it is not by itself evidence that the candidate library implements the latest standalone X-Wing draft-11 KEM semantics, nor that it is suitable for production profile negotiation.
- The two documents use the same 0x647A codepoint in their respective contexts, but the current registry reference, the pending HPKE-PQ-05 requested replacement, and the latest standalone X-Wing draft must be tracked separately. Do not infer equivalence from the shared codepoint or the matching 1216-byte public-key / 1120-byte encapsulation lengths.

Primary references checked:
- IANA HPKE registry: https://www.iana.org/assignments/hpke
- HPKE-PQ-05: https://datatracker.ietf.org/doc/html/draft-ietf-hpke-pq-05 (especially Sections 4 and 8, Appendix A.5)
- X-Wing draft-11: https://datatracker.ietf.org/doc/html/draft-connolly-cfrg-xwing-kem-11

**Decision:** keep PR #17 strictly experimental and test-only. Do not wire its candidate into the production ODoH profile selector yet. The next cryptographic gate is a direct, byte-for-byte comparison of the pinned candidate against both the exact HPKE-PQ-05 Appendix A.5 vectors and the current X-Wing draft-11 KEM vectors/semantics, followed by a documented decision on which named profile the project intends to support. If the target-side test peer does not implement the exact same named profile and revision, do not proceed to client integration or claim interoperability.


## Follow-up review of the draft-11 `rxwing` feature and portability model — 2027-01-02

The published `rxwing 0.1.0-draft11` manifest and the `rkyber 0.2.0` documentation were checked directly to refine the earlier candidate assessment:

- `rxwing` declares `default = []`. Its `portablerandom` feature forwards to `rkyber/portablerandom`; its `zeroize` feature explicitly forwards to both `rkyber/zeroize` and `x25519-dalek/zeroize`. Neither is enabled by default. A future integration must therefore opt into and test both features deliberately rather than assume portability or secret zeroization from the dependency name.
- `rkyber` documents that its built-in syscall-based randomness is implemented only for x86_64 and AArch64; it identifies `portablerandom` as necessary for other architectures. The project supports ath79/MIPS, so the default `rxwing` feature set is not an acceptable assumed configuration for this client. Confirm the exact resolved feature graph and compile/runtime entropy path for MIPS before considering the candidate.
- Both `rxwing` and `rkyber` explicitly state that they have never been independently audited. This is a material security limitation, not merely missing paperwork.
- The published `rxwing` performance figures are from one x86_64 Zen 3 machine. They are not useful estimates for the AR9344 MIPS router; no constrained-target performance claim can be made from them.
- `rxwing` remains a direct KEM API rather than an HPKE `Kem` implementation with caller-supplied RNG. The integration boundary must preserve the HPKE caller's cryptographic-randomness contract; do not work around the API mismatch by using predictable or ad-hoc entropy.

Primary evidence:
- `rxwing 0.1.0-draft11` manifest: https://docs.rs/crate/rxwing/0.1.0-draft11/source/Cargo.toml.orig (feature declarations and dependency flags)
- `rxwing` crate documentation/security warning: https://docs.rs/rxwing/0.1.0-draft11/
- `rkyber 0.2.0` architecture, feature, and security notes: https://docs.rs/rkyber/0.2.0/rkyber/

**Updated decision:** keep `rxwing` as a research candidate only. Before any adapter or dependency adoption, establish the RNG interface and MIPS entropy implementation, enable and verify zeroization across the complete secret lifecycle, run the complete draft-11 vectors and malformed-input tests, inspect constant-time behavior with specialist review, and measure actual AR9344 resource use. No production integration is approved by this assessment.



## Follow-up evaluation of the libcrux alternative — 2027-01-02

A further candidate review examined Cryspen's libcrux rather than assuming that its higher-assurance positioning makes it a drop-in X-Wing replacement.

Verified from the current project and crate documentation:

- The current `libcrux-kem` API lists `XWingKemDraft06`, not the current standalone X-Wing draft-11 construction. It therefore cannot be adopted as a draft-11-compatible X-Wing implementation without a revision-specific compatibility proof or a separately implemented construction.
- The `libcrux-ml-kem` crate implements FIPS 203 ML-KEM-512/768/1024 and documents a portable Rust implementation, with AVX2 and AArch64 NEON optimizations. Other architectures use the portable path, making it a more plausible primitive-level candidate for MIPS investigation than an implementation whose documented RNG backend is limited to x86_64/AArch64.
- Its core ML-KEM APIs accept externally supplied fixed-size randomness for key generation and encapsulation. That is useful for preserving an HPKE caller-controlled RNG boundary, but an adapter must still map the HPKE RNG to the exact standardized seed sizes and preserve the exact X-Wing draft-11 derivation and combiner semantics.
- The project describes portions of libcrux as formally verified for runtime safety and functional correctness, but explicitly says the crates are pre-release (<0.1) and recommends contacting maintainers before production use. The verification claims are per-component/API and must not be generalized to the complete hybrid construction.
- The libcrux documentation says generated executables are not verified to be side-channel resistant. Its zeroization is best-effort and can leave copies due to compiler optimizations or Rust moves. Formal functional verification is therefore not a substitute for constant-time and secret-lifecycle review.
- The current `libcrux-kem` X-Wing support is explicitly draft-06; do not infer draft-11 support from the generic X-Wing name or from its separate FIPS 203 ML-KEM implementation.

Primary evidence:
- libcrux project status and verification overview: https://github.com/celabshq/libcrux
- libcrux-kem supported KEM list: https://docs.rs/libcrux-kem/latest/libcrux_kem/
- libcrux-ml-kem portable implementation, external-randomness API, and verification notes: https://docs.rs/libcrux-ml-kem/latest/libcrux_ml_kem/
- libcrux overview of verification and zeroization limitations: https://docs.rs/crate/libcrux/latest/source/Readme.md

**Updated decision:** libcrux is a stronger primitive-level research candidate for a carefully scoped draft-11 implementation than adopting `rxwing` unchanged, because its ML-KEM API accepts external randomness and has a portable implementation. It is not a drop-in draft-11 X-Wing KEM, is pre-release, and is not verified side-channel resistant. Do not integrate it yet. The next safe experiment is a separate, test-only spike that first proves the libcrux ML-KEM-768 API against the full FIPS 203 known-answer vectors on supported build targets, then implements the exact draft-11 X-Wing combiner with X25519 and validates every official draft-11 vector. Only after that should HPKE trait integration, zeroization review, MIPS/ath79 builds, and resource measurements be considered. Keep the current PR test-only and do not modify the Worker or relays.



## API-level follow-up: libcrux ML-KEM deterministic interfaces — 2027-01-02

The current docs.rs API/source was inspected beyond the crate overview (libcrux-ml-kem 0.0.13 and libcrux-kem 0.0.12):

- `libcrux_ml_kem::mlkem768::generate_key_pair` accepts a fixed-size `KEY_GENERATION_SEED_SIZE` byte array and returns the typed key pair. `mlkem768::encapsulate` accepts the public key plus a fixed-size `SHARED_SECRET_SIZE` randomness array and returns ciphertext/shared secret. Decapsulation is deterministic. This is a deterministic/external-randomness interface; it does not require the library to silently obtain entropy.
- The optional PQCP API exposes `crypto_kem_keypair_derand`, `crypto_kem_enc_derand`, and `crypto_kem_dec` with the same deterministic intent. The crate's separate `rand` API accepts a caller-provided `TryCryptoRng` and wipes its locally sampled randomness.
- The X-Wing draft-11 key expansion calls ML-KEM-768.KeyGen_internal with two 32-byte inputs (d and z), and deterministic encapsulation takes a 32-byte message seed. The libcrux ML-KEM API shape therefore appears promising for implementing the exact primitive operations with externally controlled inputs. However, API shape and matching seed lengths are not proof that its internal seed mapping, key encodings, validation, or output bytes match the draft-11 X-Wing requirements.
- The libcrux KEM wrapper still advertises `XWingKemDraft06`; do not use that wrapper for a draft-11 claim. The plausible path is to use the standalone ML-KEM-768 primitive plus a separately implemented, reviewed draft-11 X-Wing expansion/combiner and X25519 component, then compare every result against official vectors.
- The ML-KEM docs say portable Rust is included alongside AVX2 and AArch64 NEON implementations, and build/runtime selection is architecture-dependent. This is encouraging for ath79/MIPS but is not evidence of a successful MIPS build or acceptable AR9344 performance.
- The ML-KEM docs describe verification of portable/AVX2 arithmetic and generic algorithms; the library also documents secret-independence checking as best-effort, and its broader project warns that compiled executables are not formally verified side-channel resistant. The ML-KEM crate documents zeroization of key objects/intermediates, but caller-owned seed copies and returned shared-secret arrays remain caller responsibilities. The broader best-effort/copy limitations still apply.

Primary evidence:
- Current ML-KEM API and feature documentation: https://docs.rs/libcrux-ml-kem/latest/libcrux_ml_kem/
- Current ML-KEM 768 source, including fixed-size deterministic APIs: https://docs.rs/libcrux-ml-kem/latest/src/libcrux_ml_kem/mlkem768.rs.html
- Current libcrux KEM wrapper's explicit draft-06 X-Wing identifier: https://docs.rs/libcrux-kem/latest/libcrux_kem/
- X-Wing draft-11 key-generation and deterministic encapsulation requirements: https://datatracker.ietf.org/doc/html/draft-connolly-cfrg-xwing-kem-11

**Refined next experiment:** create a separate, test-only libcrux-backed ML-KEM-768 compatibility test (not a production dependency or HPKE adapter). First verify the ML-KEM primitive against FIPS 203 known-answer vectors and confirm exact 64-byte key-generation and 32-byte encapsulation seed handling. Then implement only the draft-11 X-Wing deterministic key expansion and encapsulation/decapsulation in the test harness, with X25519 and SHAKE256/SHA3-256 supplied by independently reviewed components, and compare the complete draft-11 vectors byte-for-byte. Keep this separate from the existing HPKE-PQ-05 test because that is a distinct hybrid construction/profile. Do not touch the production client path, Worker, public relays, or PR #18. No integration decision is made until vector, security, MIPS build, and target-resource evidence exists.
