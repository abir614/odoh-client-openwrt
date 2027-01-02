# Roadmap TODO

## Maintenance rules

- Keep this file limited to work that is still outstanding and is not already being implemented in an open PR.
- After **every verified success**, immediately tick the corresponding item(s) here. Do not tick work merely because code was written; require the relevant tests, review, CI, or real-device evidence for that task.
- If a task moves into an active PR, remove it from the outstanding list while that PR is in progress; restore it if the work is abandoned or fails.
- When **all items in a scope** are verified complete, remove that entire scope from this file. Do not leave a completed scope or its checked sub-items in TODO.md. Keep only genuinely unfinished scopes and gates.
- Before each new task, check this file and open PRs so work is neither forgotten nor duplicated. Keep the v1.0.0 gate until every acceptance criterion is independently satisfied.

This file tracks work that is **not already being implemented in an open pull request**.
Do not duplicate active PR work here. Before starting a task, check open PRs and update
this list when work begins or is completed.

## Next: finish reliability work after PR #14

- [ ] Define and align DNS message-size limits across the client, relay, and target; test boundary and oversized-message behavior.
- [ ] Add fault-injection tests for connection refusal, reset, interrupted reads/writes, malformed HTTP responses, and recovery.
- [ ] Test concurrency limits under load and prove they bound memory use on constrained devices.
- [ ] Add repeated configuration-refresh and key-rotation tests, including concurrent refreshes and failure/recovery cases.
- [ ] Run leak/regression tests for file descriptors, memory, sockets, and pooled connections under sustained query traffic.
- [ ] Verify explicitly that all failure paths avoid ordinary-DNS or other plaintext fallback.

## Post-quantum ODoH — experimental, compatibility-preserving

**Goal:** Keep this application an ODoH-only client that preserves RFC 9230 X25519 interoperability and adds an opt-in PQ/T HPKE profile. This phase changes the client only. The currently deployed Worker and all public relays remain untouched.

- [x] Re-check the current IETF HPKE-PQ specification, IANA HPKE registry, status of relevant drafts/RFCs, and exact serialization/codepoints before selecting a profile; experimental profile pinned to `draft-ietf-hpke-pq-05` Appendix A.5 (`0x647A` MLKEM768-X25519/X-Wing, `0x0001` HKDF-SHA256, `0x0003` ChaCha20Poly1305; public-key/encapsulation sizes 1216/1120 bytes). Rechecked 2027-01-02: IANA currently labels `0x647A` X-Wing and references `draft-connolly-cfrg-xwing-kem-06`; HPKE-PQ-05 is still an Internet-Draft and expires 2027-01-07, so this remains an experimental pin, not a finalized standard.
- [x] Assess published `odoh-rs 1.0.5` and current upstream `master`: both remain fixed to X25519, reject other KEM profiles, and hardcode SHA-256/AES-128-GCM response processing. A dependency bump or feature toggle is insufficient. Evidence: `PQ-HPKE-CLIENT-ASSESSMENT.md`.
- [x] Verify the PQ/T KEM and HPKE implementation against the exact pinned specification's official vectors, including key serialization, encapsulation/decapsulation, exporter output, and negative cases. Verified 2027-01-02 in CI run 53323264909: HPKE-PQ-05 Appendix A.5 ciphertext/exporter vector, Rust round-trip and strict non-contributory X25519 rejection, bidirectional Rust/Go 1.26 HPKE interoperability, and independent CIRCL X-Wing KEM vector all passed.
- [ ] Verify ODoH-specific PQ/T construction with deterministic client-side tests and an independently implemented compatible test target. These tests establish client crypto correctness only; they do not establish compatibility with the currently deployed Worker.
- [ ] Run classical RFC 9230 regression vectors and verify classical end-to-end operation against the existing, unchanged Worker through the unchanged relay path.
- [ ] Keep HPKE profile selection independent from TLS cipher/key-exchange configuration; test hybrid TLS separately and do not treat it as PQ-HPKE.
- [ ] Define downgrade policy explicitly: never fall back to plaintext; classical ODoH remains available only through explicit supported-config selection; profile failures must be observable.
- [ ] Measure CPU, memory, latency, binary-size, and startup impact on the AR9344/OpenWrt target before considering PQ support production-ready.
- [ ] Keep PQ support experimental and disabled/opt-in until vectors, cross-implementation tests, security review, and constrained-device acceptance criteria pass.

**Phase boundary:** Do not modify or deploy the Worker in this phase. PQ interoperability with the deployed classical-only Worker is not a client-phase pass criterion and must not be reported as passing. Worker-side PQ support is a subsequent phase, starting only after the client implementation and its independent PQ verification are complete and the user authorizes that phase.

## Linux portability and service architecture

- [ ] Separate the shared Rust client/core from platform-specific service management without replacing the production `odoh-rs` implementation.
- [ ] Add Linux systemd service support.
- [ ] Support a documented manual foreground mode for debugging and non-systemd init systems.
- [ ] Separate updater logic from OpenWrt-specific installation/service operations.
- [ ] Preserve OpenWrt/procd support and the default listener `127.0.0.1:5300`.
- [ ] Design and test backward-compatible configuration migration.

## Real-device validation — release blocker

- [ ] Test startup, service restart, and router reboot on the MikroTik RouterBOARD 951Ui-2HnD (AR9344, 600 MHz, 128 MB RAM).
- [ ] Run sustained DNS traffic and soak tests on the MikroTik; record memory, CPU, latency, file descriptors, and connection counts.
- [ ] Test recovery from WAN/network interruption and key rotation without unnecessary downtime.
- [ ] Verify repeated queries do not cause resource accumulation, crashes, or unstable memory growth.
- [ ] Validate on the CachyOS/Arch laptop.
- [ ] Validate on representative ARM64 hardware.
- [ ] Record reproducible test procedures, workloads, and results; CI/cross-compilation alone does not satisfy hardware validation.

## Security, interoperability, and release engineering

- [ ] Add fuzzing for untrusted DNS messages, HTTP framing/headers/bodies, and configuration parsing.
- [ ] Expand negative interoperability tests for malformed, truncated, oversized, and unexpected protocol messages.
- [ ] Verify the complete **classical RFC 9230** client–relay–target ODoH flow against the actual deployed Worker; do not use this as PQ interoperability evidence. PQ Worker interoperability belongs to the later Worker phase.
- [ ] Add the license text files required by the declared `MIT OR Apache-2.0` licensing. Confirm the copyright holder/attribution before writing the MIT notice; do not invent it.
- [ ] Generate an SBOM for each release.
- [ ] Add build provenance and a verifiable link between source revision and release artifacts.
- [ ] Independently verify release signatures and checksums; document the verification procedure.
- [ ] Document vulnerability reporting and response procedures and keep them aligned with the project's actual support policy.

## v1.0.0 acceptance gate — do not release until all pass

- [ ] Demonstrate RFC 9230 interoperability with reproducible test evidence.
- [ ] Verify no unintended query retention and no plaintext/ordinary-DNS bypass.
- [ ] Verify Worker security and deployment configuration against the authoritative Worker source.
- [ ] Validate timeout, retry, failover, interruption, and recovery behavior.
- [ ] Complete and publish actual-device resource measurements.
- [ ] Validate supported OpenWrt and Linux service modes.
- [ ] Publish a signed manifest and independently verified binaries/checksums.
- [ ] Document and test configuration migration.
- [ ] Require all CI checks and relevant cross-builds to pass on the exact release commit.
- [ ] Document privacy properties and limitations accurately, including the distinction between ODoH query relay traffic and any direct target configuration-discovery request.

## Explicitly out of scope unless separately approved

- [ ] Do not access or modify repositories other than the explicitly authorized client and Worker repositories.
- [ ] Do not deploy Workers, rotate production keys, or modify external infrastructure without explicit authorization.
- [ ] Do not rewrite unrelated ODoH framing, HTTP transport, DNS validation, listener, or TLS components. A narrow profile-aware ODoH crypto-layer rewrite is authorized and required by the verified `odoh-rs` limitation; keep it experimental until vectors, review, interop, and device gates pass.
