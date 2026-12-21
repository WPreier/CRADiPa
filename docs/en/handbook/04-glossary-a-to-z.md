<!--
SPDX-License-Identifier: Apache-2.0
Copyright 2026 Wolfgang Preier & Antigravity (AI Co-Author)
License: Apache License, Version 2.0 (see LICENSE)
Co-Authors: Wolfgang Preier & Antigravity (Google DeepMind AI Assistant)
-->

# 04 – Searchable Glossary (A–Z): EU Law, Standards & Technologies

> 🌐 **Language / Sprache:** [Deutsch](../../handbook/04-glossar-a-bis-z.md) · **English**  
> **Co-Authors:** Wolfgang Preier & Antigravity (Google DeepMind AI Assistant) · **License:** Apache License 2.0  
> **Tip:** Press `Ctrl + F` (or `Cmd + F`) at any time to quickly search this glossary for any term.

---

## A
- **AAS (Asset Administration Shell):** Industrial standard for Digital Twins (e.g., *Eclipse BaSyx*). CRADiPa remains export-compatible with AAS via its JSON-LD/CCE model without imposing heavy Java enterprise infrastructure on small webshops.
- **ADR (Architecture Decision Record):** Concise, immutably versioned document capturing *which* architectural decision was taken, *why*, and with what consequences. All CRADiPa ADRs live under `CRADiPa-Plan/docs/adr/` (DE) and `CRADiPa-Plan/docs/en/adr/` (EN).
- **AGEC (*Loi Anti-Gaspillage pour une Économie Circulaire*):** French circular-economy law. Requires, among other things, the **Triman logo + Info-tri** sorting mark on packaging as well as the French repairability index for electronics.
- **AI Act (Regulation (EU) 2024/1689):** EU Artificial Intelligence Regulation. Relevant to electronics and smart-home products via transparency obligations (Art. 50 since 02.08.2026) and high-risk AI requirements (Annex III from 02.12.2027, Annex I from 02.08.2028) — modelled in CRADiPa via `ai_act_scope` and rule `AI-ACT-01`.
- **Apache License 2.0:** Permissive, business-friendly open-source license with an explicit patent license clause. Used consistently across the entire CRADiPa project and automatically verified via `cargo xtask license-check`.
- **ARA (*Altstoff Recycling Austria*):** Leading Austrian packaging collection and recovery organisation (PRO) under Extended Producer Responsibility (EPR).

## B
- **Battery Regulation (Regulation (EU) 2023/1542):** Governs the entire lifecycle of batteries in the EU. Major deadlines from **18.02.2027**: (1) mandatory **Battery DPP** for EV, LMT, and industrial batteries > 2 kWh; (2) **Art. 11**: portable batteries in consumer products/electronics must be readily removable and replaceable by end-users.
- **BBS+ Signatures:** Cryptographic signature scheme enabling unlinkable selective disclosure — planned extension behind `AttestationPort` alongside SD-JWT.
- **BDO (*Baza Danych o Produktach i Opakowaniach*):** Polish national product and packaging registry (EPR). Marketplaces suspend Polish listings lacking a BDO registration number.
- **BFSG / EAA (German Accessibility Strengthening Act / European Accessibility Act):** Accessibility obligation effective across EU e-commerce websites since June 2025 (**WCAG 2.1 AA** standard). The `<cradipa-passport>` widget complies from day one.
- **BSI TR-03183:** Technical Guideline issued by the German Federal Office for Information Security (BSI) for practical CRA implementation. Particularly critical: **TR-03183-2 v2.1.0** (minimum SBOM requirements: CycloneDX ≥ 1.6 or SPDX ≥ 3.0.1, SHA-256/SHA-512 hashes).

## C
- **CCE (CRADiPa Compliance Envelope):** CRADiPa's unified, standards-compliant meta data model (`schemas/cce-v0.1.schema.json` & backwards-compatible `schemas/cce-v0.2.schema.json`) uniting CRA, DPP/Battery Reg, PPWR, GPSR, and the 2026/2027 blocks (EmpCo/R2R, Data Act, Machinery Reg, AI Act, RED-DA & `human_approval`) for one product under one GTIN.
- **CEN / CENELEC JTC 24:** European standardisation committee for the Digital Product Passport (Mandate M/604, DIN secretariat), developing the **EN 18216–EN 18246** standard series.
- **CIRPASS / CIRPASS-2:** EU flagship project (Digital Europe, through April 2027) piloting interoperable Digital Product Passports and the *EU DPP Core Ontology*.
- **CITEO:** Leading French Producer Responsibility Organisation (PRO) for household packaging.
- **CONAI:** Italian packaging consortium; governs, among others, Italian environmental labelling (*Etichettatura ambientale*), which may also be provided digitally via QR code.
- **Content Addressing:** Principle of uniquely identifying a document by its cryptographic hash (e.g., `card_sha256`) rather than a mutable database ID. Any tampering immediately alters the hash.
- **CRA (Cyber Resilience Act, Regulation (EU) 2024/2847):** EU cybersecurity regulation for products with digital elements. Reporting duty (ENISA SRP) active since **11.09.2026**, full application from **11.12.2027**.
- **CSAF (Common Security Advisory Framework 2.0 / 2.1):** Machine-readable OASIS JSON standard for security advisories and VEX statements from hardware/software manufacturers (`/.well-known/csaf/`).
- **CycloneDX (v1.6 / v1.7):** Open OWASP standard for machine-readable Software Bills of Materials (SBOM), Hardware BOMs, and VEX.

## D
- **Data Act (Regulation (EU) 2023/2854):** EU Data Regulation. Since **12.09.2026**, Art. 3(1) requires pre-contractual information about generated usage data and data access for connected IoT products (`data_act_iot`, rule `DATA-ACT-01`).
- **DID (Decentralized Identifier, e.g., `did:web`, `did:key`):** Standardised, decentralised digital identifier of an issuer (manufacturer, importer, shop), linked to its public cryptographic key.
- **DPP (Digital Product Passport):** Machine-readable digital lifecycle record of a product under ESPR or the Battery Regulation, linked via a physical data carrier (QR code / GS1 Digital Link) and the central **EU DPP Registry**.

## E
- **Ed25519 (`EdDSA`):** Modern, fast, high-security digital signature scheme over elliptic curves (64-byte signatures). Implemented in CRADiPa in pure Rust (`ed25519-dalek` with `zeroize`).
- **eIDAS 2.0 & EUBW (European Business Wallet):** EU legal framework (EU 2024/1183) for verifiable digital identities of citizens (*EUDI Wallet*) and businesses (*EUBW*). Enables legally binding qualified electronic seals (*QESeal*) directly inside DPPs and CRA attestations.
- **EmpCo (Directive (EU) 2024/825) & R2R (Directive (EU) 2024/1799):** EU directives on Empowering Consumers for the Green Transition (since 27.09.2026: ban on unsubstantiated environmental claims, software update period display) and Right to Repair (since 31.07.2026: European Repair Information Form) — modelled via `empco_consumer_info` and `EMPCO-01`/`EMPCO-02`.
- **EN 18216–EN 18246:** Harmonised European DPP standard series by CEN-CENELEC JTC 24 (including EN 18219 identifiers, EN 18220 data carriers/QR, EN 18221/18222 data exchange/APIs, EN 18223 archiving).
- **ENISA SRP (Single Reporting Platform):** Central EU reporting portal operated by the cybersecurity agency ENISA, active since **11.09.2026**, for actively exploited vulnerabilities and severe security incidents under CRA Art. 14 (24h / 72h / 14d).
- **EPR (Extended Producer Responsibility):** Legal and financial obligation to register and report the collection and recovery of packaging, electronics (WEEE), and batteries in every EU destination country.
- **EPREL (European Product Registry for Energy Labelling):** Official EU database for energy labels (e.g., monitors, displays, household appliances) with a public API.
- **ESPR (Ecodesign for Sustainable Products Regulation, Regulation (EU) 2024/1781):** EU ecodesign regulation establishing the legal framework for the Digital Product Passport (DPP) and the EU DPP Registry operational since 20.07.2026.

## G
- **GPSR (General Product Safety Regulation, Regulation (EU) 2023/988):** EU product safety regulation applicable since 13.12.2024. Requires every online product page to state manufacturer details, the EU Responsible Person (for non-EU manufacturers), and warning notices (Art. 19).
- **GS1 Digital Link (ISO/IEC 15459):** Standard transforming classic GTIN/EAN barcodes into web-enabled URIs (e.g. `https://id.cradipa.eu/01/04023125030574`) that serve both humans (HTML) and machines/customs (JSON) via QR code.
- **GTIN / EAN (Global Trade Item Number):** Globally unique 8-, 12-, 13-, or 14-digit item number with a mathematical Modulo-10 check digit.

## H – M
- **Hexagonal Architecture (Ports & Adapters):** Software architecture pattern in which core domain logic is programmed strictly against abstract interfaces (*Ports*), keeping databases, APIs, rule engines, and cryptographic modules (*Adapters*) replaceable at all times (`ADR-0008`).
- **KEV (Known Exploited Vulnerabilities):** Catalogue of demonstrably actively exploited security vulnerabilities (e.g., CISA/ENISA KEV). Triggers immediate action obligations under the CRA.
- **Key-Ring & Revocation (`Ed25519KeyRingVerifier` & `RevocationStatusList`):** Mechanism in `cradipa-crypto` enabling seamless key rotation (grace period via `CRADIPA_ISSUER_PREVIOUS_PUBLIC_KEYS_HEX`) and cryptographic revocation of compromised or superseded SD-JWT attestations (`/api/v1/attestations/revoke`, `/api/v1/status-list`).
- **LUCID:** Central German packaging registry operated by Stiftung Zentrale Stelle Verpackungsregister (ZSVR) under VerpackG / PPWR.
- **Machinery Regulation (Regulation (EU) 2023/1230):** Applies from **20.01.2027** and covers, among others, connected machinery, robotic mowers, and 3D printers including digital operating instructions and CE proof (`machinery_reg_2023_1230`, rule `MACH-2027-01`).
- **MCP (Model Context Protocol):** Open JSON-RPC 2.0-based protocol allowing AI assistants and automation tools to invoke software capabilities (tools) in a standardised way (`crates/cradipa-mcp`).
- **Merkle Tree:** Cryptographic hash tree condensing an entire list (e.g., SBOM or packaging BOM) into a single 64-character code (*Merkle Root*) while keeping individual entries selectively provable (*Inclusion Proof*).

## O – R
- **OPA / Rego (`regorus`):** Declarative policy language (*Open Policy Agent*) for expressing regulatory and compliance rules decoupled from application code. `regorus` is a pure-Rust implementation of Rego.
- **OpenVEX:** Minimal open OpenSSF standard for VEX statements (*Vulnerability Exploitability Exchange*: `affected`, `not_affected`, `fixed`, `under_investigation`).
- **PLD (Product Liability Directive, Directive (EU) 2024/2853):** New EU product liability regime (transposition by **09.12.2026**) explicitly covering software, firmware updates, and AI, with burden-of-proof reversal when evidence is lacking — addressed via `AuditLogEntry`, `human_approval`, and 10-year `backup`/`restore` with `SHA256SUMS.txt`.
- **PPWR (Packaging and Packaging Waste Regulation, Regulation (EU) 2025/40):** Directly applicable EU packaging regulation (general application since **12.08.2026**). Governs packaging minimisation (Art. 10), Declaration of Conformity, sorting labels (Art. 12), EPR, and the **50% e-commerce empty-space limit (Art. 24)** (void fill counts as empty space!).
- **Quasi-Manufacturer (CRA Art. 21):** Distributor or importer who places a third-party product on the market under their own name/trademark or substantially modifies it — legally assuming full manufacturer obligations.
- **RED-DA (Delegated Regulation (EU) 2022/30 / EN 18031):** Cybersecurity requirements for radio equipment serving as the statutory transitional bridge until full CRA application on 11.12.2027 (`red_da_en18031_compliant`, rule `RED-DA-01`).
- **Rust:** Modern compiled systems programming language guaranteeing memory safety without a garbage collector. Prevents entire classes of security vulnerabilities and compiles to single binaries as well as WebAssembly (WASM).

## S – Z
- **Safety Gate (EU Safety Gate / formerly RAPEX):** Official European rapid alert system for dangerous non-food products (e.g., overheating power supplies, faulty batteries, GPSR safety defects). Matched locally against the merchant's assortment in CRADiPa via `SafetyGateFeedAdapter`.
- **SBOM (Software Bill of Materials):** Machine-readable inventory of all software components and dependencies in a digital product (CycloneDX ≥ 1.6 or SPDX ≥ 3.0.1).
- **SD-JWT (Selective Disclosure JSON Web Token, RFC 9901):** Standard for digitally signed credentials from which the holder can selectively disclose individual fields while keeping others hidden without invalidating the signature.
- **Shadow DOM:** Browser standard providing full HTML and CSS encapsulation for a Web Component (`<cradipa-passport>`), preventing style collisions with the host webshop.
- **SIOC (Ships In Own Container):** Shipping a product directly in its original manufacturer box without an additional outer shipping carton (0% outer-packaging empty space under PPWR Art. 24).
- **SP1 / Noir:** Modern open-source frameworks for **Zero-Knowledge Proofs** (Stage 2 in CRADiPa). `SP1` is a Rust-based **zkVM** (Zero-Knowledge Virtual Machine) executing standard Rust code with cryptographic provability.
- **SQLite (WAL Mode):** Embedded relational database in a single file requiring no separate database server. *WAL (Write-Ahead Logging)* enables fast concurrent reads and writes.
- **TRL (Technology Readiness Level):** European scale from TRL 1 (basic principles) to TRL 9 (production deployment), central to R&D grant applications (FFG, ZIM, Horizon Europe). With `v0.14.0`, CRADiPa stands at **TRL 5/6 (Validated end-to-end system in a relevant environment)** with 16 crates (**76 local / 78 CI tests**), complete DE/EN bilingualism in software & documentation, real `wasm32` browser verifier, Docker/Compose deployment, `CCE v0.2`, **26 EU & 2027 rules**, 3D PPWR check, 5 national EPR exporters, key rotation & revocation list, 10-year backup/restore CLI, CSP-compliant SME dashboard, PPCShop/Shopware 6/WooCommerce/Shopify adapters, persistent federation, local monitoring, EN 18222/EUBW bridge, ZK guest circuits, and self-verified BSI TR-03183-2 CycloneDX 1.6 SBOM (140 components).
- **VEX (Vulnerability Exploitability Exchange):** Machine-readable companion to an SBOM preventing false alarms by stating whether a known CVE actually affects a given product.
- **WASM (WebAssembly):** Compact, secure binary format compiled from Rust that runs directly inside the web browser.
- **WCAG 2.1 AA:** International standard for digital accessibility (basis of the BFSG / European Accessibility Act).
- **WEEE (Waste Electrical and Electronic Equipment):** EU directive on waste electrical and electronic equipment (in DE: *ElektroG / stiftung ear*, in AT: *EAG-VO*).
- **Zero-Knowledge Proof (ZKP):** Cryptographic technique proving that a statement is true (e.g., *"All 500 parcels have ≤ 50% empty space"* or *"My secret SBOM has 0 active KEVs"*) without revealing the underlying confidential data.
