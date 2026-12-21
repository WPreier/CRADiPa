<!--
SPDX-License-Identifier: Apache-2.0
Copyright 2026 Wolfgang Preier & Antigravity (AI Co-Author)
License: Apache License, Version 2.0 (see LICENSE)
Co-Authors: Wolfgang Preier & Antigravity (Google DeepMind AI Assistant)
-->

# Changelog

> 🌐 **Language / Sprache:** [Deutsch](CHANGELOG.md) · **English**

All notable changes to the **CRADiPa** implementation are documented in this file.

## [0.14.0] - 2026-12-21

### Added & Verified (Full Bilingual Support DE / EN & Complete Documentation Audit)
- **Bilingual Software (German Default + Complete English):**
  - **`cradipa-policy`:** New `localize_policy_decision(&mut PolicyDecision, lang)` cleanly translates all 26 EU & country policy findings (`GPSR-001`, `CRA-001..004`, `MACH-2027-01`, `BAT-2027-01/02/DD-01`, `AI-ACT-01`, `DATA-ACT-01`, `EMPCO-01/02`, `RED-DA-01`, `PPWR-001`, `PPWR-FR..GR-01`, `WEEE-<COUNTRY>-01`, `TRUST-001`) into English while preserving German default texts (including new unit test).
  - **`cradipa-ppwr`:** New `ppwr_art45_ar_warning_localized(dest, home, kg, lang)` provides the PPWR Art. 45 cross-border distance-selling warning in German or English.
  - **`cradipa-mcp`:** `tools/list` accepts optional `params.lang` (`"de"` default / `"en"`) with updated descriptions covering `CCE v0.1/v0.2`, 3D PPWR & 2027 rules.
  - **`cradipa-edge` HTTP API & CLI:** Automatic language resolution (`?lang=en|de` and `Accept-Language` header) for `/api/v1/products/{gtin}`, `/api/v1/public/passport/{gtin}`, `/api/v1/products/{gtin}/approve`, `/api/v1/epr/export/{country}` (`X-PPWR-Art45-Warning`), and GS1 Digital Link `GET /01/{gtin14}` HTML; bug fix in `POST /api/v1/products/{gtin}/supplier-request` so `body_en` now emits genuine English policy bullet points; CLI tools (`cradipa-edge`, `cradipa-verify`, `cradipa-federation`, `xtask`) support `--lang en|de` and `CRADIPA_LANG=en|de`.
  - **Web UI (100% strict CSP `style-src 'self'; script-src 'self'`):** `<cradipa-passport>` Web Component (`web/passport-widget/`) and SME Admin Dashboard (`web/edge-dashboard/`) with interactive `DE | EN` switcher, complete UI localization, and updated `demo.html` (`CCE v0.2`).
  - **Shopware 6 App Manifest:** Synchronized `integrations/shopware6-app/manifest.xml` to version `0.14.0` (already bilingual EN + `de-DE`).
- **Complete English Documentation Mirror & Quality Audit (Both Languages Preserved):**
  - Cleaned up all German handbook & security docs (`SECURITY.md`, `docs/handbook/00`–`04`, `docs/security/sicherheitsprotokoll-v0.14.0.md`) to a consistent `v0.14.0` baseline (16 crates, 76 local / 78 CI tests, 26 rules, 140 SBOM components).
  - Created full English mirror: `README.en.md`, `CHANGELOG.en.md`, `SECURITY.en.md`, `docs/en/handbook/00`–`04`, and `docs/en/security/security-protocol-v0.11.0.md`, `v0.13.0`, `v0.14.0`.
  - Extended `cargo xtask version-check` (`CR-04`) to consistently verify `Cargo.toml`, `README.md`, `README.en.md`, `CHANGELOG.md`, and `CHANGELOG.en.md`.

## [0.13.0] - 2026-12-21

### Added & Implemented (`ADR-0018` Packages P1 & P2 Complete)
- **`CCE v0.2` (backwards compatible with `v0.1`) & JSON Schema (`schemas/cce-v0.2.schema.json`):**
  - Extended `ComplianceEnvelope` in `crates/cradipa-schema` with optional 2027 blocks: `human_approval` (`HumanApprovalRecord`), `empco_consumer_info` (`EmpcoConsumerInfo`), `data_act_iot` (`DataActIotInfo`), `machinery_reg_2023_1230` (`MachineryRegulationInfo`), `ai_act_scope` (`AiActScope`), `battery_due_diligence_2027_08`, and `red_da_en18031_compliant`. All `CCE v0.1` reference vectors remain valid unchanged.
- **2027 Policy Pack `eu-core-2026.12.2` (`policies/eu-core.rego` & `crates/cradipa-policy`):**
  - New date-aware & mandatory rules: `BAT-2027-DD-01` (Battery Reg Art. 48 from `2027-08-18`), `AI-ACT-01` (Art. 50 / Annex III `2027-12-02` / Annex I `2028-08-02`), `DATA-ACT-01` (IoT Art. 3), `EMPCO-01`/`EMPCO-02` (environmental claims & update period), and `RED-DA-01` (EN 18031 transition until `2027-12-11`).
  - `TRUST-001` now recognizes a valid, documented human approval (`human_approval`) and clears the finding after verification (`R-07`).
- **Exact 3D PPWR Packing Check (`ERR-0008`) & National EPR Exporters (`crates/cradipa-ppwr`):**
  - `items_fit_in_carton_3d` checks genuine 3D orthogonal packability including all 6 rotations (exact extreme-point search up to 8 items + deterministic greedy fallback) prior to the empty-space ratio.
  - Five national `EprExporter` adapters: `LucidDeExporter` (DE CSV & XML `<LucidMengenmeldung>`), `AraAtExporter` (AT), `CiteoFrExporter` (FR), `ConaiItExporter` (IT), `BdoPlExporter` (PL), plus `ppwr_art45_ar_warning` for cross-border distance selling.
- **Compliance Audit Log, Human Approval, Supplier Request & EPR Export API (`cradipa-ports`, `cradipa-vault`, `cradipa-edge`):**
  - `AuditLogEntry` and persistence across `InMemoryVault`, `JsonFileVault`, and `SqliteVault` (including migration `v3`).
  - New protected Edge endpoints: `POST /api/v1/products/{gtin}/approve`, `GET /api/v1/audit-log`, `POST /api/v1/products/{gtin}/supplier-request` (DE/EN), `GET /api/v1/epr/export/{country}` (including ASCII-safe `X-PPWR-Art45-Warning` header).
- **Widget Update & Strict-CSP SME Dashboard (`web/passport-widget/`, `web/edge-dashboard/`):**
  - `<cradipa-passport>` displays optional EmpCo, R2R, EU Data Act, AI Act, and Machinery Regulation blocks (100% `style-src 'self'`).
  - New local SME admin dashboard `web/edge-dashboard/` (`index.html`, `dashboard.css`, `dashboard.js`, WCAG 2.1 AA, zero inline scripts/styles) for SKU traffic lights, 1-click approval, supplier request, ENISA SRP wizard, EPR exports, and audit log.
- **Key Rotation, Revocation StatusList, 10-Year Backup/Restore, OpenMetrics `/metrics` & Operational Hardening (P2):**
  - `Ed25519KeyRingVerifier` (active key + grace-period keys via `CRADIPA_ISSUER_PREVIOUS_PUBLIC_KEYS_HEX`) and `RevocationStatusList` (revocation via `POST /api/v1/attestations/revoke`, lookup via `GET /api/v1/status-list`; automatically blocks derived selective SD-JWT presentations).
  - 10-year archive CLI `cradipa-edge backup <dir>` and `cradipa-edge restore <dir>` with strict fail-closed `SHA256SUMS.txt` verification (CRA Art. 13(13) & PLD 2024/2853).
  - OpenMetrics/Prometheus endpoint `GET /metrics`, graceful shutdown (`CTRL+C`/`SIGTERM`), vault file-permission startup check, and extended deterministic adversarial fuzz tests for 3D PPWR, EPR exporters, KeyRing, and revocation lists.

## [0.12.0] - 2026-12-18

- Policy pack `eu-core-2026.12.1` checks Tier 0 and 3, CRA Classes I, II, and Critical, as well as support expiration for own brands. The final support day remains valid. Missing SBOM or missing/expired support stay red.
- Edge and MCP default to the current UTC date. Invalid calendar dates are rejected. Battery notices escalate to red starting `2027-02-18`, `CRA-002` starting `2027-12-11`. Red indicates review required and is not an automatic legal determination.
- `MACH-2027-01` escalates to red starting `2027-01-20`, previously yellow. Tested only with simulated Rego input. `CCE v0.1` does not carry machinery data or human approvals.
- Allowlist HTTP destinations via `CRADIPA_PROXY_ALLOWLIST` (see README). Per process maximum two parallel proofs and one PPCShop sync, otherwise HTTP 429. Per `SD-01` verifier maximum 8192 active nonces; at capacity new requests are rejected.
- Regenerated CycloneDX inventory with 140 components.

## [0.11.0] - 2026-12-10

### Added & Hardened (Live HTTP Proxy Wiring & WP 4.2 Supply-Chain / Fuzzing Hardening)
- **Hardened pure Rust HTTP/1.1 proxy (`HttpExternalProxy` in `crates/cradipa-edge/src/http_proxy.rs`):**
  - Zero additional crates, zero C dependencies, `unsafe_code = "forbid"`, hard 5 s timeouts, 4 MiB response cap, no redirects (SSRF protection), complete `PPC-CRADIPA-v1`/`SD-01` header, `If-None-Match`, `304 Not Modified`, and `404` handling.
  - Live TCP integration test against a real Axum mock server verifies both `PpcShopCatalogSource` (`PPC-CRADIPA-v1` + `ETag`/`304`) and `PpcSealServiceProxy` (`PPC-SIGNER-v1` + `POST /v1/hashes` + `GET /v1/nachweis/{hash}` incl. Ed25519+ML-DSA-65 proof).
- **Live environment-variable wiring & sync endpoint in `cradipa-edge`:**
  - `CRADIPA_SEAL_SERVICE_URL` (+ `CRADIPA_SEAL_CLIENT_ID` / `CRADIPA_SEAL_SECRET_HEX`) enables live `PpcSealServiceProxy` behind `TransparencySealPort` (replacing `NoOpSealAnchor`).
  - `CRADIPA_PPCSHOP_URL` (+ `CRADIPA_PPCSHOP_CLIENT_ID` / `CRADIPA_PPCSHOP_SECRET_HEX`) enables live `PpcShopCatalogSource` and the new protected endpoint **`POST /api/v1/sync/ppcshop`** (non-blocking via `spawn_blocking`, ETag-cached upsert into `ComplianceVault`).
- **WP 4.2 Supply-Chain Policy, Deterministic Adversarial Fuzz Suite & Release Automation:**
  - `deny.toml` (`cargo-deny`: SPDX allowlist without GPL/AGPL contamination, RustSec advisories, `crates.io` source pinning) + dedicated CI job `supply-chain` in `.github/workflows/ci.yml`.
  - Deterministic adversarial/fuzz test suite (`crates/cradipa-edge/tests/adversarial_fuzz_test.rs`) against all untrusted parsers (GTIN, CSV, CCE JSON, HMAC headers, HTTP proxy URLs, SD-JWT, ZK envelopes, CycloneDX 1.6, OpenVEX) — immediately discovered and closed a potential `i64` difference overflow in `Sd01HmacVerifier` (`abs_diff` instead of `(ts - now).abs()`).
  - New release workflow `.github/workflows/release.yml` for Git tags `v*`: builds locked Linux release binaries (`cradipa-edge`, `cradipa-federation`, `cradipa-verify`) + `cradipa-wasm.wasm` + `cradipa-cyclonedx-1.6.json` + `SHA256SUMS.txt` and automatically publishes a GitHub Release.
- **Security Policy, Security Protocol & Handbook `v0.11.0`:**
  - CRA-compliant security policy [`SECURITY.en.md`](SECURITY.en.md) ([Deutsch](SECURITY.md)) (Responsible Disclosure, ENISA SRP 24h/72h/14d, fail-closed & supply-chain guarantees).
  - Formal security & verification protocol [`docs/en/security/security-protocol-v0.11.0.md`](docs/en/security/security-protocol-v0.11.0.md) ([Deutsch](docs/security/sicherheitsprotokoll-v0.11.0.md)) incl. threat model, hardening matrix, fuzzing finding `SEC-01`/`ERR-0006`, and operations checklist.
  - Updated handbook (`docs/en/handbook/00-index.md`, `03-software-modules-and-api-reference.md`) and `README.en.md` / `README.md` to `v0.11.0`.

## [0.10.0] - 2026-12-10

### Added & Hardened (PPCShop Integration Ch. 50 & Security Hardening `CR-01`..`CR-09`)
- **HMAC-SHA256 Protocol v1 (`PPC-CRADIPA-v1` & `PPC-SIGNER-v1`) & Fail-Closed Hardening (`CR-01`, `CR-02`):**
  - Byte-exact pure Rust implementation with domain separation (`PPC-CRADIPA-v1` for PPCShop ↔ CRADiPa per Contract Version 1 §2, `PPC-SIGNER-v1` for `ppc-signer`/`ppc-sealservice`; headers `PPC-Client`, `PPC-Zeit` ±120 s, `PPC-Nonce` 32 hex once per client, `PPC-Signatur` constant-time) in `crates/cradipa-crypto/src/sd01_hmac.rs` (verified against RFC 4231 & contract test vector §2).
  - When `CRADIPA_HMAC_CLIENTS` is set, the `cradipa-edge` middleware protects all endpoints except `GET /health` (and the independently Shopify-HMAC-protected webhook) and returns the exact agreed 401 error messages (`Anmeldung fehlt`, `Anmeldung ungültig`, `Zeit außerhalb des Fensters`, `Nonce ungültig`, `Nonce schon verwendet`).
  - **Fail-Closed startup checks (`validate_startup_security`):** Refuses startup without `CRADIPA_HMAC_CLIENTS` when `CRADIPA_BIND` is non-loopback or `CRADIPA_ENV=production` is active (`CR-01`), and without `CRADIPA_ISSUER_SEED_HEX` in production (`CR-02`, no dev-key fallback).
- **Transparency Log & Seal Port (`SD-08`, `TransparencySealPort`):**
  - Vendor-neutral `TransparencySealPort` (`submit_hashes`, `fetch_proof`, `verify_proof`, default retention ≥ 10 years per CRA H-09, incl. PQC hybrid recognition Ed25519 + ML-DSA-65 per `CR-03`) in `crates/cradipa-ports`.
  - Two interchangeable adapters in `crates/cradipa-crypto/src/seal.rs`: `NoOpSealAnchor` (local) and `PpcSealServiceProxy` (API v1 `/v1/hashes` & `/v1/nachweis/{hash}`, SD-01 HMAC, Apache-2.0 §6 trademark notice) plus Edge endpoints `POST /api/v1/seals/anchor` and `GET /api/v1/seals/proof/{hash}`.
- **PPCShop Catalog Adapter & Dynamic Policy Loader (`SD-04`):**
  - `PpcShopCatalogSource` (`CatalogSource` via `ExternalProxyPort`) in `crates/cradipa-connectors` for `GET /api/v1/compliance/katalog` with `ETag`/`If-None-Match`, `PPC-CRADIPA-v1` HMAC (`cradipa`), and `products`/`envelopes` response format.
  - `RegorusPolicyEngine::load_extra_policy_dir` (`CRADIPA_EXTRA_POLICY_DIR`) in `crates/cradipa-policy` for dynamically loading shop-specific `.rego` packs (e.g., `ppc.rego`) with automatic package discovery alongside `eu-core.rego`.
  - `POST /api/v1/products` supports `Idempotency-Key` and returns the evaluated compliance traffic light (`policy_decision`) directly.
- **Packing-Station Volumes & EPR Idempotency (`SD-05`, `CR-08`, `CR-09`):**
  - `POST /api/v1/ppwr/assess` (`PackagingEvaluationDto`) additionally returns `carton_volume_cm3` and `products_volume_cm3` as audit figures (`CR-09`).
  - Extended `EprShipmentRecord`, `EprLedger` (`cradipa-ppwr`), and all three `ComplianceVault` adapters (`InMemoryVault`, `JsonFileVault`, `SqliteVault` incl. online schema migration) with customer type (`household` | `commercial`), P-04 takeback deduction (`takeback_deduction_grams`), and shipment idempotency (`shipment_id` / `Idempotency-Key`, `CR-08`); `GET /api/v1/epr/summary` returns both `totals_grams` (net) and `breakdown`.
- **Strict CSP & Static Offline WASM Operation for `<cradipa-passport>` (`CR-06`, `CR-07`, `SD-07`):**
  - Extracted all Shadow DOM styles into external `web/passport-widget/cradipa-passport.css` (zero inline `<style>`, 100% `style-src 'self'`).
  - Static same-origin JSON (`passport-url="/pass/{gtin}.json"`), Light DOM `<slot>` fallback for zero-JS SSR mandatory blocks, and 100% offline verification via `cradipa-wasm` (`wasm-url` + `issuer-public-key-hex`, no runtime POSTs against `cradipa-edge`).
- **Unified Versioning (`CR-04`):**
  - Aligned workspace, `GET /health` (incl. `envelope_version` & `auth_mode`), `README.md`, and `CHANGELOG.md` to `0.10.0`; added automatic `version-check` in `cargo xtask check` (incl. `.css` in `license-check`).

## [0.9.0] - 2026-12-09

### Added
- **Container & Single-Binary Deployment (`Dockerfile`, `compose.yml`, `crates/cradipa-federation/src/main.rs`):**
  - Standalone server binary `cradipa-federation` (environment variables for `memory` / `json` / `sqlite` WAL).
  - Multi-stage `Dockerfile` (pure Rust release build incl. `cradipa-edge`, `cradipa-federation` & `cradipa-verify`, non-root user) and `compose.yml` for one-command launch of Edge + Federation + Storefront Widget demo.
- **Native WebAssembly Browser Verifier Module (`crates/cradipa-wasm`, WP 3.2 / `#16`):**
  - New `cdylib`+`rlib` crate for `wasm32-unknown-unknown` (compiled & verified in GitHub Actions CI!), exposing `verify_sd_jwt_for_browser`, `verify_zk_proof_for_browser`, and `verify_gtin_for_browser` with zero OS or C dependencies.
- **PHP-Free E-Commerce Connectors (`crates/cradipa-connectors`, `integrations/shopware6-app/manifest.xml`, WP 2.3 / `#12`):**
  - **`Shopware6CatalogProxy`** (`/api/product` via `ExternalProxyPort`) + 100% PHP-free Shopware 6 App manifest (`integrations/shopware6-app/manifest.xml`).
  - **`WooCommerceCatalogProxy`** (`/wp-json/wc/v3/products` via `ExternalProxyPort` incl. cm→mm conversion).
  - **`parse_shopify_product_webhook`** & constant-time **`verify_shopify_hmac_sha256`** signature check + new Edge endpoint **`POST /api/v1/webhooks/shopify`**.

## [0.8.0] - 2026-12-09

### Added
- **WP 3.3 – EU DPP Registry API (EN 18222) & EUBW/eIDAS 2.0 Trust Anchor Bridge (ADR-0014 / `#17`):**
  - New **`TrustAnchorResolverPort`** (`EidasAssuranceLevel`, `TrustAnchorRecord`) in `crates/cradipa-ports`.
  - **`En18222RegistryProxy`** in `crates/cradipa-dpp` via `ExternalProxyPort` for GTIN-14 lookups against the EU DPP Registry (`/v1/passports/{gtin14}`).
  - **`StaticTrustAnchorRegistry`** (EU Trusted List / LOTL + `did:key` self-resolution), **`DidWebTrustAnchorProxy`** (`/.well-known/did.json` via `ExternalProxyPort`), and **`verify_sd_jwt_with_trust_anchor`** (incl. revocation check `revoked == false`) in `crates/cradipa-crypto`.
  - New `cradipa-edge` endpoints `GET /api/v1/trust/resolve/{did}` and `POST /api/v1/verify/attestation/trusted`.
- **WP 4.2 – Security Hardening & Own CRADiPa SBOM (ADR-0014 / `#20`):**
  - New pure Rust task **`cargo xtask sbom`**: deterministically generates `sbom/cradipa-cyclonedx-1.6.json` (132 components, PURLs + SHA-256 hashes) directly from `Cargo.lock` — integrated into GitHub Actions CI.
  - **Dogfooding test** in `crates/cradipa-cra`: CRADiPa automatically validates its own CycloneDX 1.6 SBOM against BSI TR-03183-2.
  - **Adversarial parser & crypto tests** in `cradipa-crypto` (`alg=none` attack, truncated signature, revoked EUBW anchor), `cradipa-connectors` (tampered GTIN/CSV/JSON), and `cradipa-cra`.
- **Storefront Widget `<cradipa-passport>` & `demo.html`:**
  - Interactive country selector for all **11 EU markets** (`DE`, `AT`, `FR`, `IT`, `ES`, `NL`, `BE`, `PL`, `SE`, `DK`, `GR`) and new accessible (WCAG 2.1 AA) **"Crypto & ZK" verification tab** (live API verification & offline browser inspector).

## [0.7.0] - 2026-12-09

### Added
- **Extended EU Country Policy Packs (`policies/eu-core.rego` & `crates/cradipa-policy`):**
  - Expanded to **19 active rules**: full coverage of all 11 analyzed EU markets (`DE`, `AT`, `FR`, `IT`, **`ES` RD 1055**, **`NL` Verpact**, **`BE` Fost Plus**, **`PL` BDO**, **`SE` NPA**, **`DK` DPA**, **`GR` HERRCO**) plus dynamic cross-border WEEE/ElektroG check (`WEEE-<COUNTRY>-01`).
- **Persistent Federation (`crates/cradipa-federation`):**
  - New persistent adapters behind `FederationSyncPort`: **`JsonFileCommonsNode`** (pure Rust, atomic) and **`SqliteCommonsNode`** (feature `sqlite`, WAL mode) incl. shared contract test suite (`run_federation_contract_suite`).
- **Interchangeable HTTP Feed Proxy (`crates/cradipa-monitor`):**
  - New **`ProxyAdvisoryFeedAdapter`** via the generic `ExternalProxyPort` plus pure Rust **`HttpJsonGetProxy`** for internal sidecar/reverse proxies (CSAF 2.0/2.1 & EU Safety Gate), tested end-to-end against a local TCP mock server.
- **Phase-3 Entry: `crates/cradipa-zk` & CLI `cradipa-verify` (ADR-0013 / WP 3.1 & WP 3.2):**
  - New **`ZkProverPort`** & **`ZkVerifierPort`** ports in `crates/cradipa-ports`.
  - Two deterministic, zero-plaintext-leakage guest circuits (`execute_sbom_vex_guest` for CRA SBOM/VEX & `execute_ppwr_batch_guest` for PPWR Art. 24 shipment batches), portable 1:1 to `SP1` Rust zkVM.
  - Ready-to-run Stage-2a reference backend **`CommitAndAttestZkBackend`** & public **`CommitAndAttestZkVerifier`** (< 1 ms verification latency, target < 50 ms).
  - WASM-ready JSON verification functions (`verify_zk_envelope_json`, `verify_sd_jwt_json`), standalone CLI binary **`cradipa-verify`**, and new `cradipa-edge` endpoints (`POST /api/v1/zk/prove/sbom-vex`, `POST /api/v1/zk/prove/ppwr-batch`, `POST /api/v1/zk/verify`).

## [0.6.0] - 2026-12-08

### Added
- **`crates/cradipa-ports` (ADR-0012):** New interchangeable monitoring & reporting ports (`AdvisoryFeedSource`, `IncidentReportExporter`) and standardized DTOs (`AlertKind`, `SecurityOrSafetyAlert`, `MonitoringMatch`, `EnisaReportStage`, `EnisaSrpReportDraft`).
- **`crates/cradipa-monitor` (WP 2.4 / Issue #13):** Local, privacy-minimized CRA & EU Safety Gate monitoring with zero catalog leakage to third parties:
  - `CsafFeedAdapter` (OASIS CSAF 2.0/2.1 parser incl. KEV/active-exploitation detection), `SafetyGateFeedAdapter` (EU Safety Gate recalls by GTIN/MPN/manufacturer), and `StaticFeedAdapter`.
  - `scan_vault_against_feeds`: Local matching against all products in `ComplianceVault`, automated false-positive suppression via OpenVEX (`not_affected`/`fixed`), and role-dependent action guidance (distributor vs. importer/quasi-manufacturer).
  - `EnisaSrpExporter`: Exact computation of statutory CRA Art. 14 deadlines (**24 hours** early warning, **72 hours** vulnerability notification, **14 days** final report in UTC incl. year-boundary/leap-year arithmetic) for the ENISA Single Reporting Platform (SRP).
- **`crates/cradipa-edge`:** New endpoints `GET /api/v1/monitoring/scan` (local scan against all injected `AdvisoryFeedSource` feeds) and `POST /api/v1/monitoring/enisa-draft` (structured ENISA SRP draft generation via `IncidentReportExporter`) with end-to-end integration test.
- **Handbook update (`docs/handbook/`):** Extended all 5 handbook chapters to `v0.6.0` (14 crates, 32 local / 33 CI tests) incl. classroom explanation of CSAF/VEX/EU Safety Gate monitoring & ENISA SRP deadlines.

## [0.5.0] - 2026-12-08

### Added
- **`crates/cradipa-federation` (WP 2.2 / ADR-0011):** Federated GTIN Compliance Commons behind the independent `FederationSyncPort`:
  - Content-addressed `SignedGtinCard` (SHA-256 integrity check), trust-tier precedence (`Tier 1 > 2 > 3 > 0`), configurable community quorum, dispute flagging, optional SD-JWT import verification, and Axum HTTP sync router (`/federation/v1/...`).
- **Complete Software & Technology Handbook (`docs/handbook/`):**
  - `00-index.md`, `01-einfuehrung-und-gesetze-einfach-erklaert.md` (with worked examples), `02-technologien-einfach-erklaert.md` (classroom analogies & end-to-end sequence diagram), `03-software-module-und-api-referenz.md` (all 13 crates, APIs, env vars, interchangeability proof), and `04-glossar-a-bis-z.md`.

## [0.4.0] - 2026-12-08

### Added
- **`crates/cradipa-crypto` (WP 2.1 / ADR-0010):** Pure Rust Stage-1 cryptography (`no_std`/WASM-ready) behind decoupled `AttestationPort` & `AttestationVerifier` ports:
  - `Ed25519` (`EdDSA`) signing & verification (`ed25519-dalek` with `zeroize`) + `did:key` / `did:web`.
  - **SD-JWT VC (RFC 9901, `dc+sd-jwt`)** incl. keyless selective presentation (`present_sd_jwt`) and `_sd` tamper detection.
  - Canonical **SHA-256 Merkle commitments & inclusion proofs** (`merkle.rs`) for SBOMs and packaging BOMs.
- **`crates/cradipa-edge`:** New endpoints `GET /api/v1/public/attestation/{gtin}` (incl. `?disclose=...` parameter) and `POST /api/v1/verify/attestation` strictly via `Arc<dyn AttestationPort>` / `Arc<dyn AttestationVerifier>`.

## [0.3.0] - 2026-12-08

### Added
- **`crates/cradipa-vault` (ADR-0009):** Independent storage interface (`ComplianceVault`) with three interchangeable adapters (`SqliteVault` with WAL & schema migration behind feature `sqlite`, `JsonFileVault`, `InMemoryVault`) and shared contract test suite.
- **`crates/cradipa-connectors` (WP 1.3):** Interchangeable catalog adapters (`CsvCatalogAdapter` with automatic semicolon/comma detection for Excel/JTL-Ameise and `JsonCatalogAdapter`).
- **`crates/cradipa-edge` (WP 1.3):** Local Axum HTTP/JSON API daemon with strict port injection, zero-plaintext-leakage `PublicPassportDto` (`/api/v1/public/passport/{gtin}`), PPWR/EPR endpoints, GS1 Digital Link content-negotiation resolver (`/01/{gtin14}`), and internal HTTP MCP proxy (`/mcp`).
- **`web/passport-widget` (WP 1.4):** Accessible (WCAG 2.1 AA / BFSG), zero-tracking Vanilla-JS Web Component `<cradipa-passport>` (Shadow DOM, country switch DE/AT/FR/IT) incl. interactive `demo.html`.
- **CI & License Check:** `xtask license-check` now also checks `.js` and `.html` files; GitHub Actions CI additionally tests `cargo test --workspace --all-features` incl. `SqliteVault`.

## [0.2.0] - 2026-12-08

### Added
- **Hexagonal Interchangeability (`crates/cradipa-ports`, ADR-0008):** Pure port traits for policy engine, SBOM/VEX, DPP/QR, PPWR/EPR, vault, shop connectors, attestations, and internal proxy services.
- **`crates/cradipa-cra` (WP 1.1):** CycloneDX 1.6+ parser & BSI TR-03183-2 validator, OpenVEX 0.2 evaluator, SHA-256 SBOM commitment (Privacy by Design) & CRA risk classifier.
- **`crates/cradipa-dpp` (WP 1.1):** EN 18219 identifier validation, pure Rust QR-code SVG encoder (EN 18220 / GS1 Digital Link), Battery Regulation Art. 11 & 2 kWh DPP threshold validation.
- **`crates/cradipa-policy` (WP 1.2):** Interchangeable `PolicyEvaluator` implementation built on `regorus` (pure Rust OPA/Rego) incl. versioned policy packs (`policies/eu-core.rego` for CRA, Battery Reg Feb 2027, PPWR, GPSR, and country rules `DE`, `AT`, `FR`, `IT`) — verified against all 20 Geizhals benchmark SKUs.
- **`crates/cradipa-mcp`:** Pure Rust Model Context Protocol (MCP, JSON-RPC 2.0 via stdio/API) server built on `cradipa-ports` (`validate_gtin`, `evaluate_product`, `assess_ppwr_carton`, `generate_dpp_qr`).
- **`xtask license-check`:** Automated verification of `SPDX-License-Identifier: Apache-2.0` and co-author attribution (`Wolfgang Preier & Antigravity`) across all `.rs`, `.md`, and `.rego` files.

## [0.1.0] - 2026-12-08

### Added
- Initial Rust workspace foundation (Phase 0 / WP 0.1, Apache 2.0, zero scripting languages).
- `xtask`: Compiled Rust task runner (`cargo xtask check`) for formatting, Clippy, and tests.
- `crates/cradipa-schema`: Strongly typed Rust data model for the *CRADiPa Compliance Envelope (CCE v0.1)*, GS1 GTIN-8/12/13/14 checksum validation, and GS1 Digital Link URI generation.
- `crates/cradipa-ppwr`: PPWR Art. 24 empty-space calculation (void-fill material counts as empty space), automatic carton/mailer recommendation, and per-country EPR material aggregation.
- `schemas/cce-v0.1.schema.json`: Normative JSON Schema (Draft 2020-12).
- `fixtures/cce-v0.1-vectors.json`: 5 canonical reference test vectors.
- `fixtures/benchmark-20-skus.json`: 20 real Geizhals/Haym/Amazon benchmark products incl. automated GTIN and PPWR integration tests.
- `.github/workflows/ci.yml` and `deny.toml` for automated quality and license verification.
