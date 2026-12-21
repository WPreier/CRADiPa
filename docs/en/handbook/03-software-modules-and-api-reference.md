<!--
SPDX-License-Identifier: Apache-2.0
Copyright 2026 Wolfgang Preier & Antigravity (AI Co-Author)
License: Apache License, Version 2.0 (see LICENSE)
Co-Authors: Wolfgang Preier & Antigravity (Google DeepMind AI Assistant)
-->

# 03 – Complete Software, Module & API Reference (`CRADiPa v0.14.0`)

> 🌐 **Language / Sprache:** [Deutsch](../../handbook/03-software-module-und-api-referenz.md) · **English**  
> **Co-Authors:** Wolfgang Preier & Antigravity (Google DeepMind AI Assistant) · **License:** Apache License 2.0

This document describes **every single software module** in the repository `WPreier/CRADiPa` (16 Rust crates including `cradipa-wasm`, `cradipa-verify` CLI, `cradipa-federation` server & `cargo xtask sbom`, Docker/Compose deployment, Shopware 6 manifest, self-verified BSI TR-03183-2 CycloneDX 1.6 SBOM with 140 components, **26 EU & country Rego rules**, full **DE/EN bilingualism** across API, CLI & UI, as well as the storefront Web Component and SME dashboard) — including purpose, interfaces, replaceability, concrete API calls, and startup guide.

---

## 1. Complete Overview of All 16 Rust Crates & Web Modules

| # | Module / Path | Responsibility (Single Responsibility) | Implemented Port / Contract | Replaceable By |
| :-: | :--- | :--- | :--- | :--- |
| **1** | `xtask/` | Compiled Rust build, license (`Apache-2.0` + co-authors), version (`CR-04` DE & EN), formatting, Clippy, test & **CycloneDX 1.6 SBOM generator** (`cargo xtask check`, `cargo xtask --lang en check`, `cargo xtask sbom`). Replaces fragile shell/Python scripts. | CLI (`check`, `license-check`, `version-check`, `sbom`, `fmt`, `test`; `--lang de\|en`) | Any CI/build pipeline |
| **2** | `crates/cradipa-schema/` | Normative Rust data model for `CRADiPa Compliance Envelope (CCE v0.2, backwards-compatible v0.1)`, GS1 GTIN-8/12/13/14 check-digit validation (`gtin::validate_gtin`), GS1 Digital Link URI generator (`build_gs1_digital_link`), `DimensionsMm` & 2027 blocks (`human_approval`, `empco_consumer_info`, `data_act_iot`, `machinery_reg_2023_1230`, `ai_act_scope`). | Normative schemas `schemas/cce-v0.1.schema.json` & `cce-v0.2.schema.json` | Versioned schema migration (`v0.1` -> `v0.2` -> `v1.0`) |
| **3** | `crates/cradipa-ports/` | **Heart of decoupling (ADR-0008..0018):** Pure trait contracts & DTOs without any third-party library (`ComplianceVault` incl. `AuditLogEntry`, `PolicyEvaluator`, `SbomParser`, `VexEvaluator`, `DataCarrierEncoder`, `DppRegistryPort`, `PackagingCompliancePort`, `EprExporter`, `CatalogSource`, `AttestationPort`, `AttestationVerifier`, `TrustAnchorResolverPort`, `TransparencySealPort`, `FederationSyncPort`, `AdvisoryFeedSource`, `IncidentReportExporter`, `ZkProverPort`, `ZkVerifierPort`, `ExternalProxyPort`). | All system boundaries | Stable contract layer |
| **4** | `crates/cradipa-vault/` | Decoupled database/storage adapters behind `ComplianceVault` (ADR-0009): **`SqliteVault`** (feature `sqlite`, WAL mode, migrations `v1`–`v3` incl. `AuditLogEntry`), **`JsonFileVault`** (pure Rust, atomic), **`InMemoryVault`**. | `ComplianceVault` (contract test suite `run_vault_contract_suite`) | PostgreSQL, SQLCipher, S3, remote DB proxy |
| **5** | `crates/cradipa-connectors/` | Data import from webshops & ERPs (100% PHP/script-free): **`CsvCatalogAdapter`** (Excel / JTL-Ameise), **`JsonCatalogAdapter`**, **`PpcShopCatalogSource`** (`SD-04` incl. `PPC-CRADIPA-v1` & `ETag`/`304`), **`Shopware6CatalogProxy`** (+ `integrations/shopware6-app/manifest.xml`), **`WooCommerceCatalogProxy`** & **`parse_shopify_product_webhook`** + HMAC-SHA256. | `CatalogSource`, `ExternalProxyPort` | JTL-Wawi REST/SQL, Magento, PrestaShop, ERP proxies |
| **6** | `crates/cradipa-cra/` | **CRA (EU 2024/2847):** `CycloneDxParser` (CycloneDX ≥ 1.6 & BSI TR-03183-2 check + local deterministic SHA-256 SBOM commitment) & `OpenVexEvaluator` (OpenVEX 0.2). | `SbomParser`, `VexEvaluator` | SPDX 3.0.1 parser, CSAF 2.0/2.1 proxy, Trivy/Syft wrapper |
| **7** | `crates/cradipa-dpp/` | **ESPR/DPP & Battery Reg:** `QrDataCarrierAdapter` (EN 18220 QR SVG/UTF-8), `assess_battery_compliance` (Feb 2027), `StaticDppRegistryProxy` & **`En18222RegistryProxy`** (EU DPP Registry API via `ExternalProxyPort`). | `DataCarrierEncoder`, `DppRegistryPort` | ZPL label printer, RFID/NFC, EU DPP Registry live gateway |
| **8** | `crates/cradipa-ppwr/` | **PPWR (EU 2025/40):** Exact 3D orthogonal packing check (`items_fit_in_carton_3d`, 6 rotations, `ERR-0008`), Art. 24 empty-space calculator (≤ 50%), carton optimiser (`recommend_carton`), `EprLedger`, 5 national `EprExporter`s (`DE` LUCID XML/CSV, `AT` ARA, `FR` CITEO, `IT` CONAI, `PL` BDO) & localised Art. 45 warning (DE/EN). | `PackagingCompliancePort`, `EprExporter` | External 3D bin-packing engine or WMS proxy |
| **9** | `crates/cradipa-policy/` | Declarative EU regulatory evaluation via **`regorus 0.15`** (pure Rust OPA/Rego with minimal `no_std`/WASM features). Loads `policies/eu-core.rego` (`eu-core-2026.12.2`, 26 rules) + `CRADIPA_EXTRA_POLICY_DIR` and localises all findings in DE & EN (`localize_policy_decision`). | `PolicyEvaluator` | External OPA server, alternative rule engine |
| **10** | `crates/cradipa-crypto/` | **Cryptography, Key Rotation, Revocation, SD-01 HMAC, PQC Seals & EUBW Trust (ADR-0010/0014/0016/0018):** `Ed25519IssuerKey`, `Ed25519KeyRingVerifier`, `RevocationStatusList`, `SdJwtAttestationEngine` & `SdJwtVerifier` (RFC 9901), `Sd01HmacSigner`/`Sd01HmacVerifier` (`PPC-CRADIPA-v1` & `PPC-SIGNER-v1`, ±120 s, replay cap 8192, `abs_diff`), `PpcSealServiceProxy` (`ppc-nachweis/1` Ed25519+ML-DSA-65), SHA-256 Merkle proofs, plus `StaticTrustAnchorRegistry` & `DidWebTrustAnchorProxy`. | `AttestationPort`, `AttestationVerifier`, `TrustAnchorResolverPort`, `TransparencySealPort` | `BBS+`, production EU LOTL/EUBW API, HSM/KMS proxy |
| **11** | `crates/cradipa-federation/` | **Federated GTIN Compliance Commons (ADR-0004/0011):** `InMemoryCommonsNode`, persistent `JsonFileCommonsNode` & `SqliteCommonsNode` (feature `sqlite`, WAL) + shared contract test suite (`run_federation_contract_suite`), content addressing (`card_sha256`), trust-tier precedence (`1 > 2 > 3 > 0`), quorum, dispute & Axum HTTP sync (`CRADIPA_LANG=de\|en`). | `FederationSyncPort` | PostgreSQL commons node, EDC/Tractus-X bridge |
| **12** | `crates/cradipa-monitor/` | **Active CRA & EU Safety Gate Monitoring (ADR-0012 / WP 2.4):** `CsafFeedAdapter` (OASIS CSAF 2.0/2.1), `SafetyGateFeedAdapter`, `StaticFeedAdapter`, `ProxyAdvisoryFeedAdapter` + `HttpJsonGetProxy` (`ExternalProxyPort`), `scan_vault_against_feeds` (OpenVEX false-positive filter) & `EnisaSrpExporter` (24h/72h/14d UTC). | `AdvisoryFeedSource`, `IncidentReportExporter`, `ExternalProxyPort` | Live HTTP CSAF aggregator, BSI/CERT.at proxy, ENISA SRP live API |
| **13** | `crates/cradipa-zk/` | **Phase-3 ZK Guest Circuits & Verifier (ADR-0013 / WP 3.1 & 3.2):** Deterministic guest programs (`execute_sbom_vex_guest`, `execute_ppwr_batch_guest`), `CommitAndAttestZkBackend` / `CommitAndAttestZkVerifier` (< 1 ms) & bilingual CLI **`cradipa-verify`** (`--lang de\|en`). | `ZkProverPort`, `ZkVerifierPort` | `SP1` Rust zkVM (`Groth16`/`PLONK`), `Noir` UltraHonk |
| **14** | `crates/cradipa-wasm/` | **Native WebAssembly Verifier Module (`wasm32-unknown-unknown`, ADR-0015 / WP 3.2):** `cdylib`+`rlib` for offline Ed25519/SD-JWT, ZK & GTIN verification directly in the browser (CI-verified!). | JSON WASM API (`verify_sd_jwt_for_browser`, `verify_zk_proof_for_browser`, `verify_gtin_for_browser`) | Any Web/WASM runtime |
| **15** | `crates/cradipa-mcp/` | Pure Rust **Model Context Protocol (MCP, JSON-RPC 2.0)** router + Stdio binary (`cradipa-mcp`, bilingual `params.lang: "de"\|"en"`). Exposes `cradipa_validate_gtin`, `cradipa_evaluate_product`, `cradipa_assess_ppwr_carton`, `cradipa_generate_dpp_qr`. | JSON-RPC 2.0 via `cradipa-ports` | Any AI client, IDE agent, automation tool |
| **16** | `crates/cradipa-edge/` | Local **Axum HTTP/JSON Edge Agent** (`cradipa-edge`, `--lang de\|en`, `?lang=de\|en` + `Accept-Language`) incl. pure-Rust **`HttpExternalProxy`** (`CRADIPA_PROXY_ALLOWLIST`). Injects all ports, enforces `CR-01`/`CR-02` fail-closed startup & `PPC-CRADIPA-v1` HMAC, and provides private API, approval & audit log, DE/EN supplier request, EPR exports, revocation, `/metrics`, 10-year `backup`/`restore` CLI, live PPCShop sync, `ppc-sealservice`, Zero-Plaintext public passport, SD-JWT, EUBW trust, ZK prove/verify, Shopify webhooks, monitoring & ENISA SRP, GS1 Digital Link & HTTP MCP proxy. | REST/JSON + GS1 + Webhooks + HTTP MCP + `ExternalProxyPort` | Reverse proxy (Nginx/Caddy/Traefik), Docker (`compose.yml`), Windows service |
| **Web** | `web/passport-widget/` & `web/edge-dashboard/` | `<cradipa-passport>` Web Component (strict CSP `style-src 'self'`, DE/EN switcher, 2027 blocks EmpCo/Data Act/AI Act/Machinery Reg, offline WASM, WCAG 2.1 AA) + local SME admin dashboard `web/edge-dashboard/` (DE/EN switcher, SKU traffic light, approval, supplier request, ENISA SRP, EPR exports, audit log). | `GET /api/v1/public/passport/{gtin}`, `/approve`, `/supplier-request`, `/epr/export/{country}`, `/audit-log` | Any shop theme & local browser |

---

## 2. The Active EU Policy Pack (`policies/eu-core.rego`, Release `eu-core-2026.12.2`)

Every product is evaluated date-dependently (`evaluation_date`) against currently **26 declarative, individually tested EU & country rules** (including 2027 laws `MACH-2027-01`, `BAT-2027-DD-01`, `AI-ACT-01`, `DATA-ACT-01`, `EMPCO-01/02`, `RED-DA-01` as well as documented human approval `human_approval` for `TRUST-001`):

| Rule ID | Legal Framework | Traffic Light | Evaluation Criterion |
| :--- | :--- | :---: | :--- |
| `GPSR-001` | GPSR Art. 19 / CRA Art. 19 | 🔴 Red | Non-EU/EEA manufacturer without a designated EU Responsible Person. |
| `CRA-001` | CRA Art. 14 / ENISA SRP | 🔴 Red | Actively exploited vulnerability (`active_exploited_cves > 0`) — immediate review / 24h reporting duty! |
| `CRA-002` | CRA Annex III/IV (Class I, II, Critical) | 🟡/🔴 | Important/critical products -> verify heightened conformity (Red from `2027-12-11`). |
| `CRA-003` | CRA Art. 21 (Private Label) | 🔴 Red | Private-label / quasi-manufacturer without SBOM commitment or with missing/expired `support_period_end`. |
| `CRA-004` | CRA Annex I / CE | 🔴 Red | CRA-regulated product lacks confirmed CE marking (`ce_marked != true`). |
| `MACH-2027-01` | Machinery Reg (EU 2023/1230, 20.01.2027) | 🟡/🔴 | Connected machinery without CE proof or digital operating instructions (Red from `2027-01-20`). |
| `BAT-2027-01` | Battery Reg Art. 11 (18.02.2027) | 🟡/🔴 | Portable battery flagged as not readily removable -> verify manufacturer evidence / exemption (Red from `2027-02-18`). |
| `BAT-2027-02` | Battery Reg DPP (18.02.2027) | 🟡/🔴 | Mandatory battery DPP scope detected, but `battery_passport_uri` is still missing (Red from `2027-02-18`). |
| `BAT-2027-DD-01` | Battery Reg Art. 48 (18.08.2027) | 🟡/🔴 | Supply-chain due diligence missing for applicable battery scope (Red from `2027-08-18`). |
| `AI-ACT-01` | EU AI Act (EU 2024/1689) | 🟡/🔴 | AI transparency duty (Art. 50) or high-risk AI (Annex III Red from `2027-12-02` / Annex I from `2028-08-02`). |
| `DATA-ACT-01` | EU Data Act Art. 3 (since 12.09.2026) | 🟡 Yellow | Connected IoT product missing pre-contractual data-access URI (`user_data_access_uri`). |
| `EMPCO-01` | EmpCo (EU 2024/825, since 27.09.2026) | 🟡 Yellow | Unverified sustainability/environmental claim (`sustainability_claim_verified == false`). |
| `EMPCO-02` | EmpCo / R2R (EU 2024/825 & 2024/1799) | 🟡 Yellow | CRA-regulated product missing stated software update period (`software_update_period_months`). |
| `RED-DA-01` | RED Delegated Act (EN 18031) | 🟡 Yellow | Radio/digital product without EN 18031 transitional compliance proof prior to `2027-12-11`. |
| `PPWR-001` | PPWR Art. 10 / EPR | 🟡 Yellow | No sales-packaging materials/weights maintained -> EPR report incomplete. |
| `PPWR-FR-01` | France AGEC / PPWR | 🟡 Yellow | Destination country `FR` active, but French sorting notice (`Triman` / `Info-tri`) is missing. |
| `PPWR-IT-01` | Italy CONAI / PPWR | 🟡 Yellow | Destination country `IT` active, but Italian digital environmental labelling is missing. |
| `PPWR-ES-01` | Spain RD 1055 / Ecoembes | 🟡 Yellow | Destination country `ES` active, but Spanish packaging sorting notice is missing. |
| `PPWR-NL-01` | Netherlands Verpact | 🟡 Yellow | Destination country `NL` active, but Dutch disposal/Weggooiwijzer notice is missing. |
| `PPWR-BE-01` | Belgium Fost Plus / Valipac | 🟡 Yellow | Destination country `BE` active, but multilingual Belgian sorting notice (NL/FR) is missing. |
| `PPWR-PL-01` | Poland BDO Registry | 🟡 Yellow | Destination country `PL` active, but Polish BDO & packaging notice is missing (marketplace suspension risk). |
| `PPWR-SE-01` | Sweden NPA / Nordic | 🟡 Yellow | Destination country `SE` active, but Swedish sorting notice is missing. |
| `PPWR-DK-01` | Denmark DPA / Nordic | 🟡 Yellow | Destination country `DK` active, but Danish packaging EPR/sorting notice is missing. |
| `PPWR-GR-01` | Greece HERRCO | 🟡 Yellow | Destination country `GR` active, but Greek recycling/HERRCO notice is missing. |
| `WEEE-<COUNTRY>-01` | EU WEEE / ElektroG / EAG | 🟡 Yellow | Electrical/electronic product (`weee_applicable == true`), but active EU destination country missing from `weee_registered_countries`. |
| `TRUST-001` | Data Quality (Risk R-07) | 🟡 Yellow | Unverified draft (`tier_0_unverified_draft`) or community entry (`tier_3_community_verified`) without documented human approval (`human_approval`) may never automatically switch to `Green`. |

---

## 3. Complete HTTP API & MCP Reference

### 3.1 Local Edge Agent (`cradipa-edge`, default port `127.0.0.1:8787`)

| Method & Path | Purpose | Privacy Level |
| :--- | :--- | :--- |
| `GET /health` | Reports status, version, and all actively injected adapters (`vault`, `policy`, `attestation`, `zk_prover`, `zk_verifier`, `incident_exporter`, `monitoring_feeds_count`, `seal_anchor`, `ppcshop_catalog_configured`). | Public / Monitoring |
| `GET /api/v1/products` | Lists all GTINs stored locally in the vault. | Internal (`SD-01` HMAC) |
| `POST /api/v1/products` | Validates & stores a complete `ComplianceEnvelope` (JSON). | Internal (`SD-01` HMAC) |
| `POST /api/v1/import/csv` | Imports a CSV file (comma or semicolon, e.g., JTL-Ameise/Excel). | Internal (`SD-01` HMAC) |
| `POST /api/v1/sync/ppcshop` | Pulls product catalogue data live via `PpcShopCatalogSource` + `HttpExternalProxy` (`PPC-CRADIPA-v1` + `ETag`/`304 Not Modified`) and updates the local vault. | Internal (`SD-01` HMAC) |
| `POST /api/v1/seals/anchor` & `GET /api/v1/seals/proof/{hash}` | Anchors compliance/SBOM hashes via `TransparencySealPort` (`ppc-sealservice`, `PPC-SIGNER-v1`) and retrieves the PQC hybrid proof (`ppc-nachweis/1`, Ed25519+ML-DSA-65). | Internal (`SD-01` HMAC) |
| `POST /api/v1/webhooks/shopify` | Receives Shopify `products/create`/`update` webhooks with optional HMAC-SHA256 signature verification (`CRADIPA_SHOPIFY_WEBHOOK_SECRET`) and stores product drafts locally. | Internal / Shop Webhook |
| `GET /api/v1/products/{gtin}?country=DE&lang=de\|en` | Returns complete internal envelope + localised policy decision (DE/EN, also via `Accept-Language`) + registry status. | Internal (Local) |
| `GET /api/v1/public/passport/{gtin}?country=DE&lang=de\|en` | Returns the **Zero-Plaintext-Leakage projection (`PublicPassportDto`)** for `<cradipa-passport>` including QR SVG and localised policy notices. | Public (Data-Minimised) |
| `GET /api/v1/public/attestation/{gtin}?country=DE&disclose=ce_marked,manufacturer_name` | Generates an **Ed25519-signed SD-JWT (RFC 9901)** containing strictly the requested selective disclosures. | Public / B2B (Privacy-Preserving) |
| `POST /api/v1/verify/attestation` | Cryptographically verifies an SD-JWT attestation (`{ "token": "..." }`) and reports disclosed vs. hidden claims. | Public / Verifier |
| `POST /api/v1/verify/attestation/trusted` | Dynamically resolves the issuer DID via `TrustAnchorResolverPort` (EUBW/eIDAS 2.0/`did:web`), checks revocation status, and verifies the SD-JWT. | Public / Verifier |
| `GET /api/v1/trust/resolve/{did}` | Resolves an EUBW/`did:web`/`did:key` trust anchor via `TrustAnchorResolverPort`. | Public / Verifier |
| `POST /api/v1/zk/prove/sbom-vex` | Generates a zero-plaintext CRA SBOM/VEX proof via `ZkProverPort` (without disclosing internal components). | Internal (Local – Zero SBOM Leakage) |
| `POST /api/v1/zk/prove/ppwr-batch` | Generates a PPWR Art. 24 batch proof over a shipping period via `ZkProverPort` (without exposing individual parcels or sales volumes). | Internal (Local – Zero Shipment Leakage) |
| `POST /api/v1/zk/verify` | Verifies a `ZkProofEnvelope` via `ZkVerifierPort` in < 1 ms (without access to private witnesses). | Public / Verifier |
| `POST /api/v1/ppwr/assess` | Computes PPWR Art. 24 empty-space ratio for shipping carton + sales boxes. | Internal / Packing Bench |
| `POST /api/v1/epr/record` & `GET /api/v1/epr/summary?period=2027` | Records packaging masses per destination country × material code and aggregates them for LUCID/ARA/CITEO/CONAI/BDO. | Internal (Local) |
| `GET /api/v1/epr/export/{country}?period=2027&format=csv\|xml` | Generates ready-to-file national EPR reports (`DE` LUCID CSV/XML, `AT` ARA, `FR` CITEO, `IT` CONAI, `PL` BDO) including `X-PPWR-Art45-Warning` for cross-border dispatch. | Internal (`SD-01` HMAC) |
| `POST /api/v1/products/{gtin}/approve` | Records a human compliance sign-off (`HumanApprovalRecord`), clears `TRUST-001`, and writes to the audit log. | Internal (`SD-01` HMAC) |
| `POST /api/v1/products/{gtin}/supplier-request` | Generates structured DE/EN supplier evidence requests from all open policy findings for the product. | Internal (`SD-01` HMAC) |
| `GET /api/v1/audit-log` | Returns the local compliance audit log (filterable by `gtin` and `action`). | Internal (`SD-01` HMAC) |
| `POST /api/v1/attestations/revoke` & `GET /api/v1/status-list` | Revokes SD-JWT attestations (including derived selective presentations) and serves the compact revocation status list. | Internal (`SD-01` HMAC) |
| `GET /metrics` | Exposes OpenMetrics/Prometheus metrics (requests, auth failures, approvals, revocations, EPR exports, vault counters). | Internal (`SD-01` HMAC) |
| `GET /api/v1/monitoring/scan` | Matches all products stored locally in `ComplianceVault` against all injected `AdvisoryFeedSource` feeds (CSAF, KEV, EU Safety Gate) including OpenVEX false-positive suppression. | Internal (Local – Zero Catalog Leakage) |
| `POST /api/v1/monitoring/enisa-draft` | Generates a structured ENISA SRP reporting draft (CRA Art. 14) via `IncidentReportExporter` with exact 24h, 72h, and 14d UTC deadlines. | Internal (Local / Reporting Assistant) |
| `GET /01/{gtin14}` | **GS1 Digital Link Resolver** — returns HTML for browsers or JSON for scanners (`Accept: application/json`). | Public |
| `POST /mcp` | Internal **HTTP MCP Proxy** (JSON-RPC 2.0) directly onto `cradipa-mcp`. | Internal / AI Agents |

### 3.2 Federation Node (`cradipa-federation`)

| Method & Path | Purpose |
| :--- | :--- |
| `GET /health` | Status & `node_id` of the federation node. |
| `POST /federation/v1/cards` | Publishes a content-addressed, signed `SignedGtinCard` (SHA-256 check + optional SD-JWT verification). |
| `GET /federation/v1/cards/{gtin}?quorum=2` | Returns `CommonsResolution` (best card by trust tier `1 > 2 > 3 > 0`, quorum status, all cards). |
| `POST /federation/v1/cards/{card_sha256}/dispute` | Submits a dispute (`{ "reason": "..." }`) against an erroneous card. |
| `GET / POST /federation/v1/sync/bundle` | Exports or imports deduplicated `FederationSyncBundle`s between independent EU nodes. |

---

## 4. Concrete Hands-On Examples (Try Immediately)

### Example 1: Start `cradipa-edge` Locally (with the 5 CCE Reference Vectors)
```powershell
$env:CARGO_TARGET_DIR = "$env:LOCALAPPDATA\cradipa-target"
$env:CRADIPA_VAULT_BACKEND = "json"
$env:CRADIPA_VAULT_PATH = "$env:LOCALAPPDATA\cradipa-demo-vault.json"
$env:CRADIPA_SEED_JSON = "fixtures\cce-v0.1-vectors.json"
cargo run --package cradipa-edge
```
*(On Linux or Windows with Visual Studio C++ headers installed, you can directly use `--features sqlite` and `CRADIPA_VAULT_BACKEND=sqlite`.)*

### Example 2: Fetch a Selective SD-JWT Attestation (Disclose Only 2 Claims!)
```powershell
curl.exe "http://127.0.0.1:8787/api/v1/public/attestation/4023125030574?country=DE&disclose=ce_marked,manufacturer_name"
```

### Example 3: MCP Request to the Internal `/mcp` Proxy
```json
{
  "jsonrpc": "2.0",
  "id": 1,
  "method": "tools/call",
  "params": {
    "name": "cradipa_assess_ppwr_carton",
    "arguments": {
      "carton_id": "BOX-S",
      "carton_inner_mm": { "l": 250, "w": 175, "h": 100 },
      "sales_boxes": [{ "l": 145, "w": 98, "h": 22 }]
    }
  }
}
```
Response: `empty_space_pct: 92.85`, `compliant_art24: false` — immediate warning for the packing bench!

### Example 4: Local Monitoring Scan & ENISA SRP Reporting Draft (CRA Art. 14)
```powershell
# 1. Check all products in the local vault against CSAF / Safety Gate feeds
curl.exe "http://127.0.0.1:8787/api/v1/monitoring/scan"

# 2. Generate a structured ENISA SRP draft (24h / 72h / 14d deadlines) for an affected product
curl.exe -X POST "http://127.0.0.1:8787/api/v1/monitoring/enisa-draft" `
  -H "Content-Type: application/json" `
  -d '{"gtin":"4023125030574","alert":{"alert_id":"CVE-2026-99999","source":"csaf-vendor","kind":"actively_exploited_vulnerability","published_at_utc":"2026-12-08T08:00:00Z","affected_gtins":["4023125030574"],"affected_mpns":[],"affected_manufacturer":null,"summary":"Actively exploited vulnerability in web interface","remediation_url":"https://vendor.example/advisory"},"detected_at_utc":"2026-12-08T10:00:00Z","stage":"early_warning_24h","affected_member_states":["DE","AT"]}'
```

### Example 5: Independent Offline Verification via the `cradipa-verify` CLI
```powershell
# Verify a ZK proof envelope (SBOM/VEX or PPWR batch) against the 64-hex-char public key
cargo run --package cradipa-zk --bin cradipa-verify -- --lang en zk proof.json <PUBLIC_KEY_HEX>

# Verify an SD-JWT attestation offline
cargo run --package cradipa-zk --bin cradipa-verify -- --lang en sd-jwt attestation.jwt <PUBLIC_KEY_HEX>
```

---

## 5. All Configuration Parameters of `cradipa-edge` (Environment Variables)

| Variable | Default | Meaning |
| :--- | :--- | :--- |
| `CRADIPA_BIND` | `127.0.0.1:8787` | Network interface & port of the local HTTP/JSON server |
| `CRADIPA_LANG` | `de` | Default language for CLI output (`cradipa-edge`, `cradipa-verify`, `cradipa-federation`, `xtask`): `de` or `en` (alternatively CLI flag `--lang de\|en`) |
| `CRADIPA_VAULT_BACKEND` | `memory` | Selection of the replaceable storage adapter (`memory`, `json`, `sqlite`) |
| `CRADIPA_VAULT_PATH` | `cradipa-vault.db` | File path for `JsonFileVault` or `SqliteVault` |
| `CRADIPA_SEED_JSON` | *(optional)* | Path to a CCE JSON array for automatic initial seeding |
| `CRADIPA_RESOLVER_BASE_URL` | `http://<CRADIPA_BIND>` | Public base URL for GS1 Digital Links & QR codes |
| `CRADIPA_ISSUER_DID` | `did:key:ed25519:<pubkey>` | Issuer DID for SD-JWT attestations (e.g. `did:web:my-shop.at`) |
| `CRADIPA_ENV` | `development` | Runtime environment (`development` \| `production`); `production` enforces `CR-01` (`CRADIPA_HMAC_CLIENTS`) & `CR-02` (`CRADIPA_ISSUER_SEED_HEX`) |
| `CRADIPA_ISSUER_SEED_HEX` | *(mandatory in `production`, `CR-02`)* | 64-hex-character seed for the Ed25519 issuer key (provision from KMS/HSM in production!) |
| `CRADIPA_ISSUER_PREVIOUS_PUBLIC_KEYS_HEX` | *(optional, key rotation)* | Comma-separated 64-hex-character public keys (grace period) for `Ed25519KeyRingVerifier` |
| `CRADIPA_PROXY_ALLOWLIST` | `127.0.0.1,::1` | Comma-separated permitted hosts/IPs/CIDRs for `HttpExternalProxy` (SSRF protection) |
| `CRADIPA_HMAC_CLIENTS` | *(mandatory in `production` / non-loopback, `CR-01`)* | Comma-separated client list `client_id=<64+hex>,...` (≥ 32 bytes per secret) for `PPC-CRADIPA-v1` HMAC |
| `CRADIPA_EXTRA_POLICY_DIR` | *(optional, `CR-07`)* | Additional directory with custom `.rego` policy packs (e.g. `ppc.rego`) loaded alongside `eu-core.rego` |
| `CRADIPA_SEAL_SERVICE_URL` | *(optional, `SD-08`/`CR-03`)* | Base URL for `ppc-sealservice` via `HttpExternalProxy` (e.g. `http://127.0.0.1:8090` or local TLS/mTLS sidecar) |
| `CRADIPA_SEAL_CLIENT_ID` & `CRADIPA_SEAL_SECRET_HEX` | *(optional)* | Client ID (default: `cradipa`) and ≥ 32-byte hex secret for `PPC-SIGNER-v1` towards `ppc-sealservice` |
| `CRADIPA_PPCSHOP_URL` | *(optional, `SD-04`)* | Base URL for `PPCShop` catalogue pull via `HttpExternalProxy` (`POST /api/v1/sync/ppcshop`) |
| `CRADIPA_PPCSHOP_CLIENT_ID` & `CRADIPA_PPCSHOP_SECRET_HEX` | *(optional)* | Client ID (default: `cradipa`) and ≥ 32-byte hex secret for `PPC-CRADIPA-v1` towards `PPCShop` |
| `CRADIPA_SHOPIFY_WEBHOOK_SECRET` | *(optional)* | Shopify webhook secret for mandatory `X-Shopify-Hmac-Sha256` signature validation |

---

## 6. Proof of Replaceability: "How Do I Swap Out a Subsystem?"

Pursuant to **ADR-0008**, not a single subsystem is hard-wired. Three concrete examples:

1. **Swap the database (`SQLite` -> `PostgreSQL` or internal DB proxy):**
   - Step 1: Create a new crate `cradipa-vault-postgres` and write `impl ComplianceVault for PostgresVault`.
   - Step 2: Run the existing contract test suite `run_vault_contract_suite(&postgres_vault)`.
   - Step 3: Inject `CRADIPA_VAULT_BACKEND=postgres` in the startup switch in `cradipa-edge/src/main.rs`. **Zero changes** to API handlers, policy engine, MCP, or widget!
2. **Swap the policy engine (`regorus` local -> external OPA server / legal proxy):**
   - Step 1: Write `impl PolicyEvaluator for RemoteOpaProxy` (HTTP call to external OPA service).
   - Step 2: Pass it into `EdgeServices` as `Arc<dyn PolicyEvaluator>`. **Zero changes** to endpoints or data model!
3. **Upgrade cryptography (Stage 1 `Ed25519 SD-JWT` -> Stage 2 `SP1` Zero-Knowledge / `EUBW QESeal`):**
   - Step 1: Implement `impl AttestationPort` & `impl AttestationVerifier` in `cradipa-zk`.
   - Step 2: Inject into `EdgeServices` — the exact same API routes `/api/v1/public/attestation/{gtin}` and `/api/v1/verify/attestation` seamlessly issue and verify ZK proofs!
