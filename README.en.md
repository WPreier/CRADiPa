<!--
SPDX-License-Identifier: Apache-2.0
Copyright 2026 Wolfgang Preier & Antigravity (AI Co-Author)
License: Apache License, Version 2.0 (see LICENSE)
Co-Authors: Wolfgang Preier & Antigravity (Google DeepMind AI Assistant)
-->

# CRADiPa – Federated EU Compliance Infrastructure (CRA + DPP + PPWR)

> 🌐 **Language / Sprache:** [Deutsch](README.md) · **English**

> **v0.14.0 · Fully Bilingual (DE / EN) & Complete Audit:** The entire software (`cradipa-edge` API `?lang=de|en` / `Accept-Language`, policy findings, PPWR Art. 45 warnings, MCP server, CLI tools & `xtask --lang en|de`, `<cradipa-passport>` & `web/edge-dashboard/` with live `DE | EN` switcher) and the complete documentation are available side-by-side in **German** and **English** (semantically cross-verified). Includes all `ADR-0018` packages (P0 + P1 + P2): `CCE v0.2` (backwards compatible with `v0.1`), 26 EU & 2027 policy rules (`eu-core-2026.12.2`), exact 3D PPWR packing validation, national EPR exporters (`DE`/`AT`/`FR`/`IT`/`PL`), Human Approval & Audit Log, 1-Click Supplier Request, Ed25519 KeyRing rotation, `RevocationStatusList`, 10-year Backup/Restore CLI (`SHA256SUMS.txt`), OpenMetrics `/metrics` & Graceful Shutdown.
> **Proxy Allowlist Notice (since `v0.12.0`):** For PPCShop and Seal Service, the HTTP proxy allows only `127.0.0.1` and `::1` by default. `CRADIPA_PROXY_ALLOWLIST` replaces this list (e.g., `127.0.0.1,::1,shop.internal,10.42.0.0/24`).

> **License:** Apache 2.0 · **Co-Authors:** Wolfgang Preier & Antigravity (Google DeepMind AI Assistant)  
> **Language:** Rust (Core, Ports, Policy, MCP, Edge, Federation, WASM) + Browser JS/TS (Storefront Widget & Web UI only)  
> **Planning & Architecture Repository:** `WPreier/CRADiPa-Plan` (Private – contains phased roadmap, regulatory dossiers, ADRs, gate reviews & error log)

**CRADiPa** (**C**yber **R**esilience **A**ct + **Di**gital Product **Pa**ssport + **PPWR**) is an open-source compliance infrastructure for small European webshops (IT, peripherals, smart home, consumer goods with electronics & packaging).

The system unifies **software security (SBOM/VEX/CRA)** and **physical product & packaging compliance (DPP/ESPR/Battery Regulation/PPWR/GPSR)** in a single **Local-First** approach — without uploading sensitive ERP/inventory, supplier, or SBOM data in plaintext to third-party clouds.

---

## Architecture Rules (Summary)

1. **No scripting languages except JavaScript/TypeScript in the browser:** The entire core, policy engine (`regorus`), cryptography/ZK, connectors, and build tasks (`xtask`) are written in **Rust**.
2. **Strict separation of Plan vs. Code:** Planning, regulatory analyses, and gate decisions reside in `WPreier/CRADiPa-Plan`; this repository contains exclusively the technical implementation, formal schemas, test fixtures, and developer/user documentation.
3. **Standards-based:** GS1 GTIN / Digital Link (ISO/IEC 15459), CEN-CENELEC JTC 24 (EN 18219–18222), CycloneDX ≥ 1.6, SPDX ≥ 3.0.1, OpenVEX, CSAF 2.0/2.1, W3C VC 2.0 / SD-JWT, PPWR material codes.

---

## Workspace Structure

```text
CRADiPa/
├── Cargo.toml                        # Rust Workspace Root (v0.14.0)
├── README.md & README.en.md          # Bilingual project overview (DE / EN)
├── CHANGELOG.md & CHANGELOG.en.md    # Bilingual changelog (DE / EN)
├── SECURITY.md & SECURITY.en.md      # CRA Security Policy & Responsible Disclosure (DE / EN, ENISA SRP 24h/72h/14d)
├── deny.toml                         # WP 4.2 supply-chain policy (cargo-deny: licenses, advisories, sources)
├── Dockerfile & compose.yml          # Reproducible container deployment (Edge + Federation + Demo Widget)
├── xtask/                            # Compiled Rust build, license, SBOM (`cargo xtask sbom`) & check automation
├── crates/
│   ├── cradipa-schema/               # CRADiPa Compliance Envelope (CCE v0.2, backwards compatible v0.1), GS1 GTIN & Digital Link
│   ├── cradipa-ports/                # Pure hexagonal port traits & DTOs (100% interchangeable subsystems, ADR-0008..0018)
│   ├── cradipa-vault/                # Decoupled storage adapters (SQLite WAL, JSON-File, In-Memory) behind ComplianceVault
│   ├── cradipa-connectors/           # Catalog adapters (CSV/JTL-Ameise, JSON, PPCShop SD-04, Shopware 6, WooCommerce, Shopify Webhooks)
│   ├── cradipa-crypto/               # Ed25519 + KeyRing rotation, RevocationStatusList, SD-JWT (RFC 9901), SD-01 HMAC-v1, Seals & EUBW/did:web
│   ├── cradipa-federation/           # Federated GTIN Commons (Server Binary + Library: In-Memory, JSON-File & SQLite WAL + HTTP Sync)
│   ├── cradipa-monitor/              # Active CRA (CSAF 2.0/2.1, OpenVEX, KEV) & EU Safety Gate + HTTP Proxy + ENISA SRP (24h/72h/14d)
│   ├── cradipa-zk/                   # Phase-3 privacy/ZK guest circuits (SBOM/VEX & PPWR Art. 24) & CLI cradipa-verify
│   ├── cradipa-wasm/                 # Native WebAssembly (wasm32-unknown-unknown) browser verifier module (Ed25519/SD-JWT/ZK/GTIN)
│   ├── cradipa-ppwr/                 # PPWR Art. 10/24 3D packing & empty-space calculator, carton optimizer, EPR totals & country exporters (DE/AT/FR/IT/PL)
│   ├── cradipa-cra/                  # CycloneDX 1.6+ parser (BSI TR-03183-2 + dogfooding own SBOM), OpenVEX 0.2 & SHA-256 commitments
│   ├── cradipa-dpp/                  # EN 18219/18220 QR-Code SVG encoder, Battery Reg (Feb 2027) & EN 18222 EU DPP Registry proxy
│   ├── cradipa-policy/               # Interchangeable PolicyEvaluator engine built on regorus (eu-core + CRADIPA_EXTRA_POLICY_DIR)
│   ├── cradipa-mcp/                  # Pure Rust Model Context Protocol (MCP, JSON-RPC 2.0) server via cradipa-ports
│   └── cradipa-edge/                 # Local Axum HTTP/JSON Edge Agent (Approval, Audit Log, Supplier Request, EPR Export, Revocation, /metrics, Backup/Restore CLI & MCP)
├── integrations/
│   └── shopware6-app/manifest.xml    # 100% PHP-free Shopware 6 App System manifest (v0.14.0, EN + de-DE)
├── sbom/
│   └── cradipa-cyclonedx-1.6.json    # Reproducible, self-verified CycloneDX 1.6 SBOM (BSI TR-03183-2, 140 components)
├── docs/
│   ├── handbook/                     # Complete, accessible software & technology handbook + A–Z glossary (DE)
│   ├── security/                     # Versioned security & verification protocols (DE, sicherheitsprotokoll-v0.14.0.md)
│   └── en/                           # Complete English mirror of handbook & security protocols (EN)
├── web/
│   ├── passport-widget/              # <cradipa-passport> Web Component (strict CSP style-src 'self', DE/EN, 2027 blocks, offline WASM, WCAG 2.1 AA)
│   └── edge-dashboard/               # Strict-CSP SME Admin Dashboard (DE/EN, traffic light, approval, supplier request, ENISA SRP, EPR, audit log)
├── policies/
│   └── eu-core.rego                  # Versioned EU baseline policy pack eu-core-2026.12.2 (CRA, Battery Reg 2027, PPWR, GPSR, Machinery Reg, AI Act, Data Act, EmpCo, RED DA)
├── schemas/
│   ├── cce-v0.1.schema.json          # Normative JSON Schema (Draft 2020-12) for CCE v0.1
│   └── cce-v0.2.schema.json          # Extended JSON Schema (Draft 2020-12) for CCE v0.2 (incl. 2027 blocks & human_approval)
├── fixtures/
│   ├── cce-v0.1-vectors.json         # 5 canonical CCE v0.1 reference test vectors
│   └── benchmark-20-skus.json        # 20 real Geizhals/Haym/Amazon market products (IT/electronics)
└── .github/workflows/                # Pure Rust CI (xtask check, SQLite, WASM, cargo-deny) & reproducible tag releases (SBOM + SHA256SUMS)
```

### Complete Handbook & Beginner-Friendly Guide (No Prior Knowledge Needed)
- **[00 – Table of Contents & Reading Paths](docs/en/handbook/00-index.md)**
- **[01 – Introduction & EU Laws Explained Simply](docs/en/handbook/01-introduction-and-eu-laws-explained.md)** (with worked examples on real products)
- **[02 – All Technologies Explained Simply](docs/en/handbook/02-technologies-explained.md)** (classroom analogies for Rust, Ports/MCP, Rego, SQLite, Ed25519, SD-JWT, Merkle, ZKP, Federation & WCAG)
- **[03 – Complete Software, Module & API Reference](docs/en/handbook/03-software-modules-and-api-reference.md)** (all 16 crates, endpoints, interchangeability proof)
- **[04 – Searchable Glossary (A–Z)](docs/en/handbook/04-glossary-a-to-z.md)**
- **[Security Policy (`SECURITY.en.md`)](SECURITY.en.md)** & **[Security & Verification Protocol `v0.14.0`](docs/en/security/security-protocol-v0.14.0.md)**
- **German Documentation:** **[README (DE)](README.md)** · **[Handbuch (DE)](docs/handbook/00-index.md)** · **[Sicherheitsrichtlinie (DE)](SECURITY.md)** · **[Sicherheitsprotokoll `v0.14.0` (DE)](docs/security/sicherheitsprotokoll-v0.14.0.md)**

### Planned Extensions per Phased Roadmap
- **Phase 1 Completion (Pilot Shop):** Live acceptance with **PPCShop (`PPC-CRADIPA-v1`)** & **`ppc-sealservice` (`PPC-SIGNER-v1`)** via `HttpExternalProxy`, plus optional additional shop/ERP adapters.
- **Phase 3 Expansion:** Stage-2b `Sp1ZkVmBackend` / `NoirUltraHonkBackend` behind `ZkProverPort`/`ZkVerifierPort`, `wasm-pack` browser bundle, EU DPP Registry live API (EN 18222) & EUBW/eIDAS 2.0 integration.
- **Phase 4 (`v1.0.0`):** `cargo-deny`, deterministic adversarial fuzzing, `SECURITY.md` & reproducible tag releases have been active since `v0.11.0`; open before `v1.0.0` are external audits and final harmonized CRA/PPWR policy packs.

---

## Development & Verification (Local)

Prerequisite: Current Rust toolchain (`rustc` / `cargo`).

```powershell
# Note when using Google Drive sync on Windows: place target directory outside Google Drive
$env:CARGO_TARGET_DIR = "$env:LOCALAPPDATA\cradipa-target"

# Full quality check (license-check + version-check DE/EN + fmt + clippy -D warnings + 76 tests incl. 20-SKU & own SBOM)
cargo xtask check
cargo xtask --lang en check

# Deterministically regenerate own BSI TR-03183-2 CycloneDX 1.6 SBOM
cargo xtask sbom

# Quick-start full demo environment (Edge + Federation + Widget) via Docker Compose
docker compose up --build

# Or run directly with Cargo
cargo test --workspace
```
