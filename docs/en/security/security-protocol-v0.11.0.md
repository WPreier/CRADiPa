<!--
SPDX-License-Identifier: Apache-2.0
Copyright 2026 Wolfgang Preier & Antigravity (AI Co-Author)
License: Apache License, Version 2.0 (see LICENSE)
Co-Authors: Wolfgang Preier & Antigravity (Google DeepMind AI Assistant)
-->

# Security & Verification Protocol – CRADiPa `v0.11.0`

> 🌐 **Language / Sprache:** [Deutsch](../../security/sicherheitsprotokoll-v0.11.0.md) · **English**  
> **Audit Date:** 2026-12-10 · **Software Version:** `CRADiPa v0.11.0` · **Status:** ✅ Approved for Tag & GitHub Release  
> **Auditors / Co-Authors:** Wolfgang Preier & Antigravity (Google DeepMind AI Assistant)  
> **Legal & Standards Reference:** EU CRA (EU 2024/2847), BSI TR-03183-2, RFC 9901 (SD-JWT), RFC 4231 (HMAC-SHA256), OWASP ASVS L2, EN 18219–18222

---

## 1. Scope & System Boundaries

The audit covered the entire Rust workspace **`WPreier/CRADiPa` (`v0.11.0`, 16 crates + Web Component + CI/Release pipelines)** including the live integrations with **PPCShop (`PPC-CRADIPA-v1`)** and **ppc-sealservice (`PPC-SIGNER-v1`, `ppc-nachweis/1` Ed25519+ML-DSA-65)**:

| Trust Boundary | Direction | Protection Mechanism | Evidence |
| :--- | :--- | :--- | :--- |
| **Edge API (`/api/v1/*`, `/01/{gtin14}`, `/mcp`)** | Inbound (Shop/Proxy/Admin) | `SD-01` HMAC-SHA256 (`PPC-CRADIPA-v1`), ±120 s time window, 32-hex nonce replay cache, body cap, `CR-01` fail-closed startup | `crates/cradipa-crypto/src/sd01_hmac.rs`, `crates/cradipa-edge/src/lib.rs` |
| **Open Ops / Webhook Endpoints (`GET /health`, `POST /api/v1/webhooks/shopify`)** | Inbound | `/health` returns status/adapter IDs only (no secrets); Shopify webhook enforces `X-Shopify-Hmac-Sha256` when secret is configured | `crates/cradipa-edge/src/lib.rs`, `crates/cradipa-connectors/src/lib.rs` |
| **Public Data Projection (`PublicPassportDto`)** | Outbound (via same-origin proxy to widget) | Zero-plaintext projection excluding internal SBOM, supplier, or purchase-price data | `crates/cradipa-edge/src/lib.rs`, `web/passport-widget/` |
| **Outbound HTTP Calls (`HttpExternalProxy`)** | Outbound (PPCShop, `ppc-sealservice`, CSAF, EN 18222) | Pure Rust `TcpStream`, `unsafe_code = "forbid"`, 5 s timeout, 4 MiB body cap, CRLF header guard, no redirect following, rejects direct `https://` without local TLS/mTLS sidecar | `crates/cradipa-edge/src/http_proxy.rs` |
| **Storefront Widget (`<cradipa-passport>`)** | Browser (Untrusted DOM) | Shadow DOM, strict CSP (`style-src 'self'`, no inline styles, no `eval`, no external tracking), same-origin JSON option, offline WASM verifier | `web/passport-widget/cradipa-passport.js`, `crates/cradipa-wasm/` |
| **Supply Chain & Build** | Build / CI / Release | `deny.toml` (`cargo-deny`), deterministic CycloneDX 1.6 SBOM (133 components), `cargo --locked`, `SHA256SUMS.txt` | `deny.toml`, `sbom/cradipa-cyclonedx-1.6.json`, `.github/workflows/release.yml` |

---

## 2. Complete Security & Hardening Matrix (`CR-01`..`CR-09`, `SD-01`..`SD-08`, `WP 4.2`)

| Control | Requirement | Implementation in `v0.11.0` | Verified By | Status |
| :--- | :--- | :--- | :--- | :---: |
| **Memory Safety** | No unsafe memory operations | Workspace-wide `#![forbid(unsafe_code)]`, pure Rust parsers & `HttpExternalProxy` | `cargo clippy --workspace --all-targets -- -D warnings` | ✅ |
| **`CR-01` Fail-Closed Auth** | No unprotected production or network startup | Startup abort (`validate_startup_security`) without `CRADIPA_HMAC_CLIENTS` when `CRADIPA_ENV=production` or non-loopback `CRADIPA_BIND` | `enforces_cr01_and_cr02_fail_closed_startup_guards` | ✅ |
| **`CR-02` Issuer Key Protection** | No hardcoded dev key in production | Startup abort without `CRADIPA_ISSUER_SEED_HEX` (64 hex) when `CRADIPA_ENV=production` | `enforces_cr01_and_cr02_fail_closed_startup_guards` | ✅ |
| **`CR-03` PQC Hybrid Seals** | Post-quantum-capable proof recognition | `TransparencySealPort` + `PpcSealServiceProxy` (`POST /v1/hashes`, `GET /v1/nachweis/{hash}`, `ppc-nachweis/1` Ed25519+ML-DSA-65, ≥ 10 years retention) | `ppc_seal_service_proxy_signs_with_sd01_and_verifies_pqc_hybrid_proof`, `live_tcp_roundtrip_for_ppcshop_katalog_and_ppc_sealservice` | ✅ |
| **`CR-04` Version Consistency** | Unified version across build, docs & SBOM | Automated `xtask check` across `Cargo.toml`, `README.md`, `CHANGELOG.md` + `xtask sbom` | `cargo xtask check` (`v0.11.0`) | ✅ |
| **`SD-01` HMAC Protocol v1** | Canonical signature + replay protection + multi-client | `PPC-CRADIPA-v1` (exact PPCShop test vector `1b687fe...`) & `PPC-SIGNER-v1` (RFC 4231), `CRADIPA_HMAC_CLIENTS=id=<64+hex>,...`, constant-time, ±120 s, `abs_diff` | `matches_ppcshop_cradipa_contract_v1_test_vector`, `parses_multiple_clients_from_env_string`, `enforces_clock_skew_replay_protection_and_secret_length` | ✅ |
| **`CR-06` Widget CSP Hardening** | Compatibility with `style-src 'self'` | Styles moved to `cradipa-passport.css` / `demo.css`, zero inline `<style>` injections | Manual & automated check + `.css` license check | ✅ |
| **`CR-07` Extra Rego Policies** | Extensible country/shop rules | `CRADIPA_EXTRA_POLICY_DIR` loads extra `.rego` files alongside `eu-core.rego` | `loads_extra_policy_directory_like_ppc_rego_alongside_eu_core` | ✅ |
| **`SD-05` EPR Idempotency** | No double-booking on retries | `Idempotency-Key` deduplication in `EprLedger` & household/commercial/P-04 deduction | `supports_customer_type_takeback_deduction_and_shipment_idempotency` | ✅ |
| **Live Sync `PPCShop` (`SD-04`)** | Catalog pull with ETag & `304 Not Modified` | `PpcShopCatalogSource` + `HttpExternalProxy` + `POST /api/v1/sync/ppcshop` via `spawn_blocking` | `live_tcp_roundtrip_for_ppcshop_katalog_and_ppc_sealservice` | ✅ |
| **Adversarial Fuzzing (`WP 4.2`)** | Panic-free parsers under malicious inputs | Deterministic Xorshift64 fuzz suite against 10 untrusted parser entry points | `adversarial_fuzz_test.rs` (2 suites, thousands of cases) | ✅ |
| **Supply Chain (`WP 4.2`)** | No known CVEs / copyleft leaks | `deny.toml` + CI job `supply-chain` (`EmbarkStudios/cargo-deny-action@v2`) | `.github/workflows/ci.yml` | ✅ |
| **SBOM Dogfooding (`WP 4.2`)** | Own BSI TR-03183-2 CycloneDX 1.6 SBOM | `cargo xtask sbom` (133 components, PURL + SHA-256) + self-validation in `cradipa-cra` | `dogfoods_cradipa_own_cyclonedx_16_sbom_and_rejects_malformed_inputs` | ✅ |
| **Reproducible Releases (`WP 4.2`)** | Verifiable release artifacts | `.github/workflows/release.yml` (`--locked`, Linux binaries, WASM, SBOM, `SHA256SUMS.txt`) | Tag trigger `v*` on GitHub Actions | ✅ |

---

## 3. Security Findings During the `v0.11.0` Audit (and Remediation)

### Finding `SEC-01` / `ERR-0006` – Potential `i64` Overflow on Extreme HMAC Timestamps (`Fixed`)
- **Location:** `crates/cradipa-crypto/src/sd01_hmac.rs` (`Sd01HmacVerifier::verify_at`)
- **Finding:** While authoring the adversarial fuzz suite (`adversarial_fuzz_test.rs`), it was observed that `(ts - now_unix_secs).abs()` would trigger a signed integer overflow — and thus a panic in debug builds (DoS vector under `overflow-checks = true`) — for extreme or crafted timestamps (`ts = i64::MIN`, `now = i64::MAX`).
- **Remediation:** Both timestamp delta calculations (clock-skew check and replay-cache expiration) were switched to overflow-safe `ts.abs_diff(now_unix_secs)` and `now_unix_secs.abs_diff(*seen_at)` (returning `u64`).
- **Verification:** Covered by `adversarial_fuzz_hmac_sdjwt_zk_and_cra_parsers_never_panic` incl. `i64::MIN`/`i64::MAX` boundary values.

### Finding `SEC-02` – Supply-Chain Check (`cargo-deny`): `RUSTSEC-2026-0620` (OpenVEX `not_affected`) & `serde` Yank Update
- **Trigger:** First live CI run of the new `supply-chain` (`cargo-deny`) job in `.github/workflows/ci.yml`.
- **Finding 1 (`serde 1.0.229` yanked):** `serde`, `serde_core`, and `serde_derive` were pinned in `Cargo.lock` to the yanked version `1.0.229`.
  - **Remediation:** Updated via `cargo update -p serde` to **`1.0.230`** and regenerated `sbom/cradipa-cyclonedx-1.6.json`.
- **Finding 2 (`RUSTSEC-2026-0620` in `curve25519-dalek 4.1.3` via `ed25519-dalek 2.2.0`):** Arithmetic flaw solely in the experimental **AVX-512 backend** when compiled with **Nightly Rust** (`4.0.0–4.1.3`).
  - **OpenVEX Assessment:** **`not_affected`** (`justification: vulnerable_code_not_in_execute_path`) — CRADiPa builds exclusively with **Stable Rust** without the AVX-512 backend in CI, release pipelines, and locally (official RustSec workaround: *"compile on stable"*). Documented in `deny.toml` until `ed25519-dalek` upgrades to `curve25519-dalek >= 5.0.1`.
- **Finding 3 (`wildcards = "deny"` on local workspace paths):** Set `allow-wildcard-paths = true` in `deny.toml` so external `*` wildcards remain strictly prohibited while internal workspace `path` dependencies are cleanly permitted.

---

## 4. Verification Results (`v0.11.0`, as of 2026-12-10)

| Check Command / Gate | Result | Details |
| :--- | :---: | :--- |
| `cargo xtask license-check` | ✅ Exit 0 | Apache-2.0 + co-author headers across all `.rs`, `.md`, `.rego`, `.js`, `.css`, `.html` |
| `cargo xtask check` (CR-04 Version Check) | ✅ Exit 0 | Consistent **`v0.11.0`** in `Cargo.toml`, `README.md`, `CHANGELOG.md` |
| `cargo fmt --all -- --check` | ✅ Exit 0 | Zero formatting deviations |
| `cargo clippy --workspace --all-targets -- -D warnings` | ✅ Exit 0 | 0 warnings under `clippy::pedantic` |
| `cargo test --workspace` | ✅ Exit 0 | **61 passed, 0 failed** (incl. live TCP proxy & adversarial fuzzing) |
| `cargo check -p cradipa-wasm --target wasm32-unknown-unknown` | ✅ Exit 0 | Pure `wasm32` browser verifier builds without warnings |
| `cargo xtask sbom` | ✅ Exit 0 | `sbom/cradipa-cyclonedx-1.6.json` with **133 components**, self-validated against BSI TR-03183-2 |
| GitHub Actions CI (`ci.yml`, Linux `--all-features` SQLite + `cargo-deny`) | 🔄 On Push | Automatically executed in full on push to `main` and tag `v0.11.0` |
| GitHub Actions Release (`release.yml`, `SHA256SUMS.txt`) | 🔄 On Tag | Automatically generated upon pushing tag `v0.11.0` |

---

## 5. Production Operations Checklist (Residual Risks & Operator Duties)

Before running `cradipa-edge` in production, operators must adhere to the following organizational and operational measures:

1. **Enable production mode:** Always set `CRADIPA_ENV=production` in production environments — this automatically enforces `CR-01` (mandatory `CRADIPA_HMAC_CLIENTS`) and `CR-02` (mandatory `CRADIPA_ISSUER_SEED_HEX`).
2. **Key & secret management:** Provision `CRADIPA_ISSUER_SEED_HEX`, `CRADIPA_HMAC_CLIENTS`, `CRADIPA_SEAL_SECRET_HEX`, `CRADIPA_PPCSHOP_SECRET_HEX`, and `CRADIPA_SHOPIFY_WEBHOOK_SECRET` via a secret manager/KMS (≥ 256-bit entropy) and rotate them regularly.
3. **TLS/mTLS termination:** `HttpExternalProxy` intentionally does not terminate TLS directly (`ADR-0008`). External endpoints beyond loopback/container networks must be connected through a local TLS/mTLS sidecar (e.g., Caddy, Envoy, Nginx, or WireGuard).
4. **Reverse proxy & rate limiting:** Public routes (`/api/v1/public/*`, `/01/{gtin14}`, `/api/v1/verify/*`, `/api/v1/zk/verify`) should be operated behind a reverse proxy with rate limiting and strict security headers (`Content-Security-Policy: default-src 'self'; style-src 'self'`).
5. **Release integrity verification:** Verify downloaded release binaries against `SHA256SUMS.txt` before deployment and archive `sbom/cradipa-cyclonedx-1.6.json` in your CRA compliance evidence repository.
