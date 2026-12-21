<!--
SPDX-License-Identifier: Apache-2.0
Copyright 2026 Wolfgang Preier & Antigravity (AI Co-Author)
License: Apache License, Version 2.0 (see LICENSE)
Co-Authors: Wolfgang Preier & Antigravity (Google DeepMind AI Assistant)
-->

# CRADiPa Complete Handbook & Technical Compendium

> 🌐 **Language / Sprache:** [Deutsch](../../handbook/00-index.md) · **English**  
> **Version:** `v0.14.0` · **Date:** 21 December 2026 · **License:** Apache License 2.0  
> **Co-Authors:** Wolfgang Preier & Antigravity (Google DeepMind AI Assistant)

Welcome to the complete, human-readable handbook for the open-source software **CRADiPa** (**C**yber **R**esilience **A**ct + **Di**gital **P**roduct **Pa**ssport + **PPWR**).

This handbook pursues a deliberate goal: **any interested reader** — whether an online shop operator, funding evaluator (e.g., FFG, ZIM, Horizon Europe), legal specialist, student, or software architect — should be able to understand **without prior background**:
1. **What real-world problem** small European online shops face starting in 2026/2027,
2. **How each individual technology works** (explained using vivid everyday analogies as if for a school classroom — followed by exact technical detail),
3. **How each of CRADiPa's 16 software modules is structured** and how everything works together without any single component being irreplaceable.

---

## Table of Contents & Recommended Reading Paths

| Chapter | Contents | Especially relevant for |
| :--- | :--- | :--- |
| **[01 – Introduction & EU Laws Explained Simply](01-introduction-and-eu-laws-explained.md)** | Why a small online shop in 2026/2027 can stumble over up to 14 EU legal acts simultaneously — vividly illustrated using real products (AVM FRITZ!Box, Logitech Mouse, DeLOCK Cable). | All readers, shop operators, funding evaluators |
| **[02 – All Technologies Explained Simply](02-technologies-explained.md)** | Rust, Hexagonal Architecture (Ports & Adapters), internal proxies, REST API, MCP, OPA/Rego (`regorus`), SQLite, GS1 Digital Link, QR codes, SBOM/VEX, CSAF/Safety Gate monitoring & ENISA SRP, Ed25519, SD-JWT, Merkle trees, Zero-Knowledge Proofs, federation & WCAG Web Components — **every topic with a classroom analogy + deep technical explanation**. | Non-technical readers, funding evaluators, architects |
| **[03 – Complete Software, Module & API Reference](03-software-modules-and-api-reference.md)** | Full reference of all **16 Rust crates** (incl. `CCE v0.2`, 3D PPWR, 5 EPR exporters, KeyRing rotation, revocation, Backup/Restore CLI, bilingual DE/EN APIs & `web/edge-dashboard/`), 26 EU rules & all HTTP/MCP APIs. | Developers, integrators, technical auditors |
| **[04 – Searchable Glossary (A–Z)](04-glossary-a-to-z.md)** | Alphabetical reference of all technical terms, EU regulations (including 2026/2027 legal acts), standards (EN 18219–18222, ISO/IEC 15459, RFC 9901, BSI TR-03183-2), and acronyms. | All readers (Ctrl+F for quick lookup) |
| **[Security & Verification Protocol `v0.14.0`](../security/security-protocol-v0.14.0.md)** | Threat model, complete hardening matrix (`ADR-0018` P0+P1+P2, DE/EN verification, key rotation, revocation, 10-year backup, `/metrics`, adversarial fuzzing) & remaining external hurdles before `v1.0.0`. | Security auditors, operators, funding evaluators |

---

## Connection to the Planning Repository (`CRADiPa-Plan`)

Planning and implementation are cleanly separated pursuant to **ADR-0007**:
- **This repository (`WPreier/CRADiPa`, Public, Apache 2.0):** Contains the complete source code, automated tests including adversarial fuzzing, GitHub Actions CI & release pipelines, `deny.toml`, `SECURITY.md` / `SECURITY.en.md`, the security protocols (`docs/security/` & `docs/en/security/`), JSON schemas, 20-SKU test fixtures, and this software handbook.
- **Planning repository (`WPreier/CRADiPa-Plan`, Private):** Contains the comprehensive regulatory dossiers (`docs/01`–`docs/08`, fully in German and English under `docs/en/`), the **Funding & Innovation Dossier (`docs/en/09-funding-and-innovation-dossier.md`)**, all 18 Architecture Decision Records (**`ADR-0001`–`ADR-0018`**), the **PPCShop integration alignment (`docs/en/integration/`)**, the **20-SKU Geizhals study**, the **Error & Pivot Log (`ERR-0001`–`ERR-0009`)**, the **Action & Decision Log (`ACT-0001`–`ACT-0015`)**, the **DE/EN Parity Audit Report (`docs/en/logs/audit-report-v0.14.0-de-en.md`)**, and the **complete timestamped project & Q&A chronicle (`docs/en/logs/project-chronicle-and-qa.md`)**.
