<!--
SPDX-License-Identifier: Apache-2.0
Copyright 2026 Wolfgang Preier & Antigravity (AI Co-Author)
License: Apache License, Version 2.0 (see LICENSE)
Co-Authors: Wolfgang Preier & Antigravity (Google DeepMind AI Assistant)
-->

# CRADiPa Security & Verification Protocol `v0.14.0`

> 🌐 **Language / Sprache:** [Deutsch](../../security/sicherheitsprotokoll-v0.14.0.md) · **English**  
> **Release:** `WPreier/CRADiPa v0.14.0` · **Plan Reference:** `WPreier/CRADiPa-Plan v0.14.0` (`ADR-0018`)  
> **Date:** 21 December 2026 · **Verification Scope:** 16 Rust crates, **76 local tests (78 incl. Linux SQLite CI)**, `wasm32-unknown-unknown`, CycloneDX 1.6 SBOM (140 components), complete DE/EN localization & DE↔EN semantic parity check

---

## 1. Summary of Security, Functional & Language Verification (`v0.13.0` -> `v0.14.0`)

With `v0.14.0`, all packages defined in the audit (`ADR-0018`) — **P0, P1, and P2** — remain fully active, complemented by **complete bilingual support (German & English)** across software, API, CLI, Web UI, and documentation as well as a **comprehensive consistency and parity audit**:

| Domain | Measure (`ADR-0018` / `CR-01`..`CR-09` / `v0.14.0`) | Status | Evidence |
| :--- | :--- | :---: | :--- |
| **Bilingual API, Policy & CLI (DE/EN)** | `?lang=de\|en` + `Accept-Language` in `cradipa-edge`, `localize_policy_decision` for all 26 EU rules, `ppwr_art45_ar_warning_localized`, MCP `params.lang`, `body_en` fix in `/supplier-request`, `--lang de\|en` / `CRADIPA_LANG` | ✅ Implemented | `cradipa-policy`: `localizes_policy_findings_to_english_while_preserving_german`; `cradipa-edge`: `edge_supports_bilingual_de_and_en_responses` |
| **Bilingual Web UIs under Strict CSP** | Interactive `DE \| EN` switcher in `<cradipa-passport>` & `web/edge-dashboard/` with 0 inline `<style>` / 0 inline `<script>` (`style-src 'self'; script-src 'self'`, WCAG 2.1 AA) | ✅ Implemented | `web/passport-widget/` & `web/edge-dashboard/` |
| **Cryptography & Rotation** | `Ed25519KeyRingVerifier` (`kid` routing for active + grace-period keys via `CRADIPA_ISSUER_PREVIOUS_PUBLIC_KEYS_HEX`) | ✅ Implemented | `cradipa-crypto`: `keyring_supports_grace_period_rotation_and_enforces_revocation_across_presentations` |
| **Revocation** | `RevocationStatusList` (`POST /api/v1/attestations/revoke`, `GET /api/v1/status-list`), automatically blocks derived SD-JWT presentations | ✅ Implemented | `cradipa-edge`: `revokes_attestation_blocks_reverification_and_exposes_openmetrics` |
| **Data Integrity & 10-Year Archive** | `cradipa-edge backup` / `restore` with fail-closed verification via `SHA256SUMS.txt` (CRA Art. 13(13), PLD 2024/2853) | ✅ Implemented | `cradipa-edge`: `backup_and_restore_roundtrip_verifies_sha256_and_detects_tampering` |
| **Auditability** | `AuditLogEntry` in `InMemoryVault`, `JsonFileVault` & `SqliteVault` (migration `v3`) + `GET /api/v1/audit-log` | ✅ Implemented | `cradipa-vault` & `cradipa-edge`: `human_approval_clears_trust_001_writes_audit_log_and_generates_supplier_request` |
| **Proxy SSRF & DoS Limits** | `CRADIPA_PROXY_ALLOWLIST` (default `127.0.0.1,::1`), nonce cache cap `8192`, concurrency semaphores (HTTP 429) | ✅ Implemented | `cradipa-edge`: `limits_destinations`, `rejects_overload_and_releases_capacity` |
| **Policy Accuracy (2027)** | `eu-core-2026.12.2` incl. `evaluation_date`, `human_approval` override (`R-07`), `MACH-2027-01`, `BAT-2027-DD-01`, `AI-ACT-01`, `DATA-ACT-01`, `EMPCO-01/02`, `RED-DA-01` | ✅ Implemented | `cradipa-policy`: 8/8 tests green |
| **3D Geometry & HTTP Headers** | Exact 3D orthogonal packing check (`ERR-0008`), RFC 9110 ASCII sanitization for `X-PPWR-Art45-Warning` | ✅ Implemented | `cradipa-ppwr`: `rejects_3d_impossible_multi_item_packing_even_when_volume_fits` |
| **Operations & Observability** | `GET /metrics` (OpenMetrics/Prometheus, SD-01 protected), graceful shutdown (`CTRL+C`/`SIGTERM`), vault file-permission startup warning | ✅ Implemented | `cradipa-edge/src/main.rs` & `lib.rs` |
| **Adversarial Fuzzing** | 3 deterministic fuzz suites covering GTIN, CSV, CCE, HMAC, proxy URLs, SD-JWT, ZK, SBOM, OpenVEX, 3D PPWR, EPR exporters, KeyRing & revocation | ✅ Implemented | `tests/adversarial_fuzz_test.rs`: 3/3 tests green |
| **Version & License Parity (DE/EN)** | `cargo xtask version-check` (`CR-04`) checks `Cargo.toml`, `README.md`, `README.en.md`, `CHANGELOG.md` & `CHANGELOG.en.md`; `license-check` checks all DE & EN files | ✅ Implemented | `xtask/src/main.rs` |

---

## 2. Automated Verification Evidence (`2026-12-21`)

- `cargo xtask sbom`: Deterministically generated `sbom/cradipa-cyclonedx-1.6.json` with **140 components**, confirmed by the built-in BSI TR-03183-2 dogfooding test.
- `cargo xtask check` & `cargo xtask --lang en check`:
  - `license-check`: ✅ passed (Apache-2.0 & co-authors across all `.rs`, `.md`, `.rego`, `.js`, `.css`, `.html` files incl. all English mirror files under `docs/en/` and `*.en.md`)
  - `version-check` (`CR-04`): ✅ passed (consistent `v0.14.0` in `Cargo.toml`, `README.md`, `README.en.md`, `CHANGELOG.md` & `CHANGELOG.en.md`)
  - `cargo fmt --all -- --check`: ✅ passed
  - `cargo clippy --workspace --all-targets -- -D warnings` (`all` + `pedantic`, `unsafe_code = "forbid"`): ✅ 0 warnings
  - `cargo test --workspace`: ✅ **76/76 local tests passed** (0 failures; 78 tests incl. Linux SQLite CI)
- `cargo check -p cradipa-wasm --target wasm32-unknown-unknown`: ✅ passed
- DE ↔ EN documentation & parity verification: documented in the audit report `CRADiPa-Plan/docs/en/logs/audit-report-v0.14.0-de-en.md` (`pruefbericht-v0.14.0-de-en.md`).

---

## 3. Honest Delimitation: External Remaining Hurdles Before Production `v1.0.0`

The following items cannot be solved locally in code and remain explicitly open for the next phase (external integration & audit):
1. **Live pilot acceptance** against real `PPCShop` and `ppc-sealservice` instances (incl. TLS/mTLS sidecar).
2. **Stage-2b zkVM (`SP1` / `Noir`):** Real cryptographic Groth16/UltraHonk prover toolchain & prover hardware behind the already completed `ZkProverPort`/`ZkVerifierPort`.
3. **Official EU Live APIs (2026/2027):** Production credentials/sandboxes for the EU DPP Registry (EN 18222), EUBW/eIDAS 2.0 LOTL, and ENISA SRP live interface.
4. **External reviews:** Independent third-party security audit, continuous Linux `cargo-fuzz`/libFuzzer setup, and legal review of the final 2027 harmonized standards (EU Official Journal).
5. **Local Windows C++ toolchain (`ERR-0005`):** Local SQLite compilation (`--features sqlite`) requires Visual Studio C++ headers; Linux CI already runs `--all-features` on every push.
