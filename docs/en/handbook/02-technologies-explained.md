<!--
SPDX-License-Identifier: Apache-2.0
Copyright 2026 Wolfgang Preier & Antigravity (AI Co-Author)
License: Apache License, Version 2.0 (see LICENSE)
Co-Authors: Wolfgang Preier & Antigravity (Google DeepMind AI Assistant)
-->

# 02 – All Technologies Used Explained Simply (Classroom to Architecture)

> 🌐 **Language / Sprache:** [Deutsch](../../handbook/02-technologien-einfach-erklaert.md) · **English**  
> **Co-Authors:** Wolfgang Preier & Antigravity (Google DeepMind AI Assistant) · **License:** Apache License 2.0

In this chapter, we explain **every single technology** inside CRADiPa — first so that a school class grasps the core principle immediately (*"Everyday Analogy"*), and directly underneath with full technical precision (*"How CRADiPa implements it"* and *"How it remains replaceable"*).

---

## 1. Programming Language: Rust (and Why We Avoid Scripting Languages)

### Everyday Analogy
Imagine building a bridge:
- With a **scripting language** (such as Python, PHP, or Ruby), you assemble the bridge from snap-together blocks and only find out when the first truck drives across (at *runtime*) whether a bolt is missing or a wrong data type slipped in. On top of that, every user first needs a whole toolbox (Python environment, PHP server) just to keep the bridge standing.
- With **Rust**, an ultra-strict **safety inspector (the compiler)** checks every single bolt, memory address, and failure path on the blueprint *before a single stone is moved*. What comes out is one single, blazing-fast, self-contained executable (`.exe` on Windows or a Linux binary) that launches without any external runtime environment.

### How CRADiPa Implements It
- The entire core (all 16 crates, including the `xtask` build tool, policy engine, cryptography, database adapters, web API, MCP server, ZK/WASM verifier, and federation node) is written in **Rust (Edition 2024)** with **`unsafe_code = "forbid"`** (no unsafe raw memory access allowed!) and strict `clippy::pedantic -D warnings` rules.
- **Only permitted scripting language:** **JavaScript** (or compiled TypeScript) strictly inside the browser for the `<cradipa-passport>` storefront widget and the local SME admin dashboard `web/edge-dashboard/` (both fully bilingual DE/EN and 100% strict-CSP compliant) — because web browsers natively execute JavaScript (and WebAssembly).
- **Bonus for the future:** Rust compiles directly to **WebAssembly (WASM)** (running in the browser at near-native speed) and directly into modern **Zero-Knowledge Virtual Machines (`SP1`)**!

---

## 2. Hexagonal Architecture (Ports & Adapters), Internal Proxies, API & MCP

### Everyday Analogy
Think of a **USB-C socket**: your laptop neither knows nor cares whether you plug in a charger from Austria, a mouse from Switzerland, or a monitor from the USA — as long as the device speaks the standardised **USB-C plug (the "Port")**. If a device breaks or you find a better one, you unplug it and plug in a new one. Your laptop does **not** have to be rebuilt.

### How CRADiPa Implements It (`ADR-0008`)
- The **`cradipa-ports`** crate contains **only the standardised sockets (Rust traits)** — not a single concrete database, shop API, or cryptography library:
  - `ComplianceVault` (storage/database)
  - `PolicyEvaluator` (regulatory rule engine)
  - `SbomParser` & `VexEvaluator` (software bills of materials & vulnerabilities)
  - `DataCarrierEncoder` & `DppRegistryPort` (QR codes & EU registry)
  - `PackagingCompliancePort` & `EprExporter` (packaging & waste registries)
  - `CatalogSource` (shop/ERP data import)
  - `AttestationPort` & `AttestationVerifier` (privacy-preserving signatures / ZK proofs)
  - `FederationSyncPort` (node-to-node synchronisation)
  - `ExternalProxyPort` (internal proxy for arbitrary external authority or AI services)
- **REST/HTTP API (`cradipa-edge`):** A clean web interface with JSON messages through which other programs, shop frontends, or internal proxy services talk to CRADiPa.
- **MCP – Model Context Protocol (`cradipa-mcp`):** Think of MCP as a **standardised interpreter between software and AI assistants** (based on JSON-RPC 2.0). An AI agent or ERP bot can ask CRADiPa via MCP: *"Please evaluate GTIN `4023125030574` for Germany and generate the DPP QR code!"* — without the AI agent needing to know anything about internal databases.

```mermaid
flowchart TB
    subgraph External["Replaceable Adapters & Consumers (swappable at any time)"]
        CSV["CSV / JTL / Shopify / Shopware"]
        SQLite["SQLite / JSON-File / Postgres"]
        Rego["regorus (Rego) / External Policy Proxy"]
        Crypto["Ed25519 SD-JWT / BBS+ / SP1 zkVM"]
        MCP["AI Assistants (MCP) & Webshop Widget"]
    end

    subgraph Ports["cradipa-ports (Stable USB-C Sockets / Traits)"]
        P1["CatalogSource"]
        P2["ComplianceVault"]
        P3["PolicyEvaluator"]
        P4["AttestationPort & Verifier"]
        P5["HTTP API & MCP Router"]
    end

    Core["CRADiPa Domain Logic & Data Model (CCE v0.1 / v0.2)"]

    CSV --> P1 --> Core
    SQLite --> P2 --> Core
    Rego --> P3 --> Core
    Crypto --> P4 --> Core
    MCP --> P5 --> Core
```

---

## 3. Unified Data Model: `CRADiPa Compliance Envelope (CCE)`

### Everyday Analogy
Instead of a traveller carrying five loose slips of paper in different pockets (passport, vaccination certificate, customs slip, luggage tag, contact card), everything is neatly organised inside **one standardised document folder** — with their unique ID printed prominently on the outside.

### How CRADiPa Implements It (`ADR-0002`, `cradipa-schema`)
- The **CRADiPa Compliance Envelope (CCE v0.1 / v0.2)** (formally defined as JSON Schema in `schemas/cce-v0.1.schema.json` and extended backwards-compatibly in `schemas/cce-v0.2.schema.json`) bundles product identity (GS1 GTIN), manufacturer & EU Responsible Person (GPSR), CRA cybersecurity (SBOM hash, VEX), DPP & Battery Regulation, PPWR packaging, and the 2026/2027 blocks (EmpCo/R2R, Data Act, Machinery Reg, AI Act, RED-DA & `human_approval`) into a single validated object.
- **GS1 GTIN-13 Check Digit:** The last digit of every barcode number (EAN/GTIN) is a mathematical checksum (Modulo 10 with 3/1 weighting). `cradipa-schema` recalculates it on every import — which immediately caught a faulty merchant EAN in our own benchmark (`ERR-0002`)!
- **GS1 Digital Link (ISO/IEC 15459):** Turns a classic barcode number like `4023125030574` into a standardised web address `https://id.cradipa.eu/01/04023125030574`. A browser receives a clean product-passport web page there; a customs scanner (`Accept: application/json`) receives machine-readable data at the exact same address (*Content Negotiation*).

---

## 4. Declarative Policy Engine: OPA / Rego (`regorus`)

### Everyday Analogy
Imagine a board game whose rules the EU adjusts slightly every year. If you carve the rules permanently into the wooden board (hard-code them into the program), you have to build a brand-new board every time. If instead you print the rules on **replaceable rule cards**, you simply swap out the card whenever a law changes — the board remains untouched.

### How CRADiPa Implements It (`cradipa-policy`, `policies/eu-core.rego`)
- **Rego** is a globally established language for security and compliance policies (originating from the Cloud Native Computing Foundation's Open Policy Agent / OPA project).
- With **`regorus`** (open source by Microsoft), Rego runs **entirely in pure Rust** — with no external server, no scripting language, and with minimal feature flags even `no_std`/WASM-capable (`ERR-0004`).
- `policies/eu-core.rego` contains clearly readable rules such as `GPSR-001`, `CRA-001..004`, `BAT-2027-01`, `PPWR-FR-01`, `PPWR-IT-01`. When a new EU law or SME exemption arrives in 2027, we only update the `.rego` file!

---

## 5. Independent Database Interface: `ComplianceVault` & SQLite (WAL)

### Everyday Analogy
A small shop does not need a giant data centre with three database administrators — a **single fireproof ledger (SQLite file)** right on its own computer is plenty. Yet if the shop eventually grows into a retail chain, it should be able to swap that ledger for a full vault system (PostgreSQL) without retraining the cashier.

### How CRADiPa Implements It (`ADR-0009`, `cradipa-vault`)
- All storage access flows exclusively through the `ComplianceVault` port.
- **SQLite in WAL Mode (Write-Ahead Logging):** Stores data reliably in a single local file and allows concurrent reads and writes without stalls.
- **Proven Replaceability:** `SqliteVault`, `JsonFileVault` (pure Rust file), and `InMemoryVault` (RAM) all pass the exact same automated **contract test suite (`run_vault_contract_suite`)**.

---

## 6. Cryptography, Privacy & Zero-Knowledge (Stage 1 -> Stage 2)

This is one of the most technically compelling core pieces of CRADiPa. Here are its four building blocks explained as simply as possible:

### 6.1 SHA-256 Hash (The Digital Fingerprint)
> **Classroom Analogy:** If you feed an entire book through a special cryptographic mincer, out comes a unique 64-character code (e.g. `9f86d0...`). If someone changes even a single comma in the book, a completely different code comes out. Conversely, nobody can reconstruct the book from that 64-character code!

- **Use in CRADiPa:** Instead of uploading a product's secret software ingredient list (SBOM) to the internet, `cradipa-cra` computes its **SHA-256 fingerprint** locally. The ingredients stay secret — yet the fingerprint later proves unambiguously which exact list is being referenced.

### 6.2 Merkle Tree (The Fingerprint Family Tree)
> **Classroom Analogy:** Imagine a classroom of 30 students. Each student receives a fingerprint code. Each pair of neighbours combines their codes into a new code until a **single class code (the "Merkle Root")** sits at the very top. If a single student later wants to prove they belong to that class, they do not have to reveal the other 29 names — they only need 5 small intermediate codes along the path to the top (*Inclusion Proof*).

- **Use in CRADiPa (`cradipa-crypto/src/merkle.rs`):** Binds all packaging components (PPWR BOM) and software components (SBOM) together into a single root — ideally prepared for future Zero-Knowledge proofs!

### 6.3 Ed25519 Digital Signature & DID (The Tamper-Proof Wax Seal)
> **Classroom Analogy:** A king possesses a **secret signet ring** (Private Key) that only he holds, and a **public crest specimen** (Public Key) posted in every town square. Every citizen can verify whether a letter was genuinely sealed by the king — yet nobody can forge the seal.

- **Use in CRADiPa (`ed25519-dalek`):** Modern elliptic-curve cryptography (64-byte signature, ultra-fast, secure, compatible with **DID** `did:key` / `did:web` and future **European Business Wallets / eIDAS 2.0**).

### 6.4 SD-JWT (RFC 9901) – Selective Disclosure ("The Selectively Redacted ID Card")
> **Classroom Analogy:** Imagine your student ID lists your name, date of birth, address, grade, and photo — digitally signed by the school principal. At the cinema, you only need to prove you are over 16 without showing your home address. With a normal signed document, that fails: black out the address and the signature breaks!  
> **SD-JWT solves this puzzle:** The principal does not sign the plaintext fields, but only the **fingerprints (hashes)** of each individual field (`_sd`). Now you choose for which fingerprints you hand over the real plaintext ("Disclosure") — and which fields stay secret! The verifier recomputes the hashes of the revealed fields, checks the principal's signature, and knows with 100% certainty: *"Genuine, untampered — and 10 further fields remain safely hidden!"*

- **Use in CRADiPa (`cradipa-crypto` + `cradipa-edge`):** From *one* signed compliance attestation, the shop can derive — without touching the private key — a compact storefront version (only CE + support end + manufacturer) or an extended marketplace version (`present_sd_jwt`). If anyone tampers with a field or smuggles in a fake one, `SdJwtVerifier` raises an alarm immediately!

### 6.5 Stage 2 Outlook: Zero-Knowledge Proofs (`SP1` zkVM / `Noir`)
> **Classroom Analogy:** With a true **Zero-Knowledge Proof**, you even prove the *result of a secret calculation* without showing the underlying numbers — for example: *"I checked all 500 parcels this quarter, none exceeded 50% empty space, and together the cartons weigh exactly 84.3 kg — yet I will not tell you how many customers I have or who bought what!"*

- **Why two stages (`ADR-0003`)?** Stage 1 (`Ed25519` + `SD-JWT` + `Merkle`) already runs today in under 1 millisecond on any ordinary PC. Stage 2 (`SP1` zkVM, which turns normal Rust code directly into provable computations) plugs in after **Gate 2 (Q2 2027)** as an additional adapter behind the exact same `AttestationPort`, once the EU rules stabilise!

---

## 7. Federated GTIN Compliance Commons (`cradipa-federation`)

### Everyday Analogy
Imagine 1,000 small bookshops all selling the exact same book. Instead of every bookshop counting pages, weighing the book, and typing the publisher's address themselves, several independent bookseller associations maintain a **jointly synchronised, digitally signed index-card system (federation)**:
- **Tier 1 (Gold – Signed by Publisher/Manufacturer):** Highest trust.
- **Tier 2 (Silver – Signed by EU Importer):** High trust.
- **Tier 3 (Bronze – Community Quorum):** Only when at least 2 independent shops/nodes report the exact same packaging weight is the entry considered community-verified.
- **Tier 0 (Draft / AI Suggestion):** Always clearly labelled as an unverified template.
- **Dispute:** If someone discovers an error, they flag the card — it drops immediately in precedence.
- **No central data monopolist, no slow blockchain:** Simply signed cards uniquely identified by their SHA-256 hash (*Content-Addressed*), synchronised over plain HTTP between independent EU nodes — **without** any shop ever exposing its sales volumes or customers!

---

## 8. Storefront Web Component (`<cradipa-passport>`), Shadow DOM & Accessibility (WCAG)

### Everyday Analogy
Imagine a **shop-window display in its own glass frame** that can be hung inside any store (Shopware, Shopify, WooCommerce, plain HTML page) with a single line of code:
- **Web Component (Custom Element):** A built-in standard across all modern web browsers — requires neither React nor Angular nor PHP plugins.
- **Shadow DOM (the glass frame):** The shop's styling cannot break the widget — and conversely, the widget cannot break the shop's styling.
- **Zero Tracking:** No cookies, no Google Analytics, no remotely loaded fonts — 100% GDPR-friendly.
- **WCAG 2.1 AA / BFSG (Accessibility):** Since June 2025, e-commerce sites in the EU must be operable by people with visual or motor impairments. Therefore, `<cradipa-passport>` works completely via keyboard (arrow keys between tabs), with clear contrast ratios and screen-reader semantics (`role="tablist"`, `aria-selected`).

---

## 9. What Happens in 5 Milliseconds When a Shopper Clicks? (End-to-End Data Flow)

Imagine a customer in Italy opening the **AVM FRITZ!Box 7690** page in an Austrian online shop. What happens behind the scenes?

```mermaid
sequenceDiagram
    participant Customer as Customer in Browser (IT)
    participant Widget as &lt;cradipa-passport&gt; (JS in Shop)
    participant Edge as cradipa-edge (Rust at Merchant)
    participant Vault as ComplianceVault (Local SQLite)
    participant Policy as regorus Policy Engine (Rego)
    participant Crypto as cradipa-crypto (Ed25519 / SD-JWT)

    Customer->>Widget: 1. Opens product page (country="IT")
    Widget->>Edge: 2. GET /api/v1/public/passport/4023125030574?country=IT
    Edge->>Vault: 3. Reads product envelope locally (purchase prices stay in ERP!)
    Vault-->>Edge: 4. ComplianceEnvelope (CCE v0.1 / v0.2)
    Edge->>Policy: 5. Evaluates 26 EU & country rules (eu-core.rego)
    Policy-->>Edge: 6. PolicyDecision (traffic light + findings)
    Edge->>Edge: 7. Strictly filters to PublicPassportDto + generates QR SVG
    Edge-->>Widget: 8. Public JSON (zero trade secrets)
    Widget-->>Customer: 9. Displays passport, QR, CRA status, IT disposal & GPSR
    Note over Edge,Crypto: Optional for B2B/Marketplaces: GET /api/v1/public/attestation/... -> signed SD-JWT!
```

**Decisive Privacy Proof:** Neither the customer's browser nor any external cloud ever gains access to the merchant's ERP system, purchase prices, suppliers, or internal raw SBOMs.

---

## 9a. Active Security & Recall Monitoring (CSAF, EU Safety Gate & ENISA SRP)

### Classroom Explanation: "The Weather Alert Inside Your Own House Instead of in the Town Square"
Imagine you are a small electronics retailer with 1,500 products in stock. Every day, manufacturers and EU authorities publish new alerts: *"Warning: Router X has an actively exploited security vulnerability (CRA)!"* or *"Charger Y can overheat — immediate EU recall (Safety Gate)!"*
- **The insecure cloud way:** You send your entire purchasing and product catalogue to a third-party cloud service so it can check it. Now an outsider knows your entire assortment.
- **The CRADiPa way (`crates/cradipa-monitor`):** CRADiPa fetches the **public** advisory lists (*CSAF feeds*, *EU Safety Gate*, *KEV*) locally onto your own machine and compares them **behind closed doors** against your local `ComplianceVault`. No outsider ever learns which products you sell!
- **No false-alarm fatigue thanks to OpenVEX:** If a manufacturer has already published a machine-readable *OpenVEX* statement (*"This vulnerability is not exploitable in this firmware version (`not_affected`) or already patched (`fixed`)"*), CRADiPa automatically filters out the false alarm.
- **The 24h / 72h / 14d ENISA Clock (CRA Art. 14):** If an actively exploited vulnerability is reported for a private-label or imported product, a strict statutory countdown towards the EU cybersecurity agency **ENISA** (*Single Reporting Platform, SRP*) has been running since **11 September 2026**:
  1. **24 Hours:** Early Warning
  2. **72 Hours:** Detailed Vulnerability Notification
  3. **14 Days:** Final Report

  `cradipa-monitor` computes all three UTC deadlines automatically (including month, leap-year, and year rollovers) and generates a structured **ENISA SRP draft** that the merchant only needs to review and submit.

### Technical Details & Replaceability (`ADR-0012`)
- **Replaceable Feed Adapters (`AdvisoryFeedSource`):** `CsafFeedAdapter` (OASIS CSAF 2.0/2.1), `SafetyGateFeedAdapter` (EU Safety Gate), and `StaticFeedAdapter` implement the exact same port trait. Live HTTP downloaders, BSI CSAF aggregators, or internal security proxies plug in later without touching the scanning core.
- **Replaceable Reporting Exporter (`IncidentReportExporter`):** `EnisaSrpExporter` generates structured JSON drafts; once the final official ENISA SRP API or national CSIRT endpoints (BSI, CERT.at) are finalised, only a new adapter needs to be plugged in.

---

## 9b. Privacy-Preserving Guest Circuits, ZK Adapters & CLI/WASM Verifier (`cradipa-zk`)

### Classroom Explanation: "The Sealed Report Card Without the Grade Sheet"
Consider two real secrets of a small online shop:
1. **Secret 1 (Software Bill of Materials / SBOM):** A merchant with a private-label product wants to prove to a major marketplace: *"My firmware has **0 actively exploited vulnerabilities** today (CRA)"* — without handing a competitor the full list of internal software libraries.
2. **Secret 2 (Shipping Cartons / PPWR Art. 24):** The merchant wants to prove to a packaging auditor: *"All my parcels in Q1 2027 had at most 50% empty space"* — without revealing *how many* parcels they actually sold (revenue secret!).

That is precisely what **`crates/cradipa-zk`** (`ADR-0013`) is built for:
- **Deterministic Guest Programs (Pure Rust):** Two cleanly separated computation programs (`execute_sbom_vex_guest` and `execute_ppwr_batch_guest`) run locally at the merchant. They condense the secret inputs (*Private Witness*) into cryptographic SHA-256 Merkle commitments and tiny public statements (*"0 active KEVs, band 1–9 components"* or *"100% Art. 24 compliant, max 40% empty space, band 1–99 shipments"*).
- **Two-Stage Replaceable (`ZkProverPort` / `ZkVerifierPort`):**
  - **Stage 2a (active now – `CommitAndAttestZkBackend`):** Signs the deterministic output + program verification key (`program_vkey_sha256`) with Ed25519 — ultra-fast (**< 1 millisecond** verification in the browser/WASM or via the `cradipa-verify` CLI) with 100% zero plaintext leakage.
  - **Stage 2b (seamlessly swappable in future – `SP1` Rust zkVM / `Noir`):** The exact same two Rust guest functions compile without code changes into a Zero-Knowledge Virtual Machine, producing a mathematical STARK/SNARK proof requiring zero trust in the issuer!

---

## 9c. EU DPP Registry (EN 18222), EUBW Trust Anchors & Self-SBOM ("Dogfooding")

### Classroom Explanation: "The Official Seal Book & Your Own Safety Certificate"
1. **How does an auditor know a digital stamp really came from manufacturer AVM? (EUBW / eIDAS 2.0 & `did:web`):**
   A digital signature only proves: *"Someone holding key X signed this."* To know that key X truly belongs to **AVM GmbH** (and has not been revoked!), CRADiPa looks it up via the replaceable `TrustAnchorResolverPort` in the **EU Seal Book** (*EU Trusted List / European Business Wallet*) or at `https://avm.de/.well-known/did.json`. If a certificate is revoked (`revoked: true`), CRADiPa immediately rejects the proof.
2. **The Official EU Product Passport Registry (EN 18222):**
   Through `En18222RegistryProxy`, CRADiPa can check every GTIN-14 directly against the upcoming EU DPP Registry API — cleanly isolated behind `ExternalProxyPort`.
3. **CRADiPa's Own SBOM (Dogfooding):**
   Anyone helping other businesses verify CRA-compliant Software Bills of Materials (SBOMs) should lead by example! That is why `cargo xtask sbom` (pure Rust, zero scripts!) automatically generates a reproducible **CycloneDX 1.6 SBOM** of CRADiPa itself (`sbom/cradipa-cyclonedx-1.6.json`, 140 components including SHA-256 hashes) — and CRADiPa's own CRA validator verifies on every test run that CRADiPa's own SBOM complies with BSI TR-03183-2!

---

## 10. Engineering & Quality Tools Explained Simply (Git, GitHub, CI/CD, SemVer & Apache 2.0)

For readers outside software engineering (e.g., commercial project managers or funding evaluators), here is a brief overview of the quality and traceability tools in use:
- **Git & GitHub (The Complete Site Diary):** Every single change to the plan or source code is recorded with an exact timestamp, author, rationale, and cryptographic checksum (commit hash). Nothing vanishes without a trace — even mistakes and their fixes remain permanently auditable.
- **Semantic Versioning (`v0.1.0` -> `v0.14.0` -> `v1.0.0`):** The three numbers mean `Major.Feature-Milestone.Patch`. Each release is marked as an immutable **Release Tag** on GitHub.
- **GitHub Actions CI (The Automated Robot Inspector):** After every single upload, a neutral Linux server at GitHub automatically starts up, downloads the entire codebase fresh, and verifies: (1) Does *every* file carry the Apache 2.0 license and both co-authors? (2) Do the version numbers match across `Cargo.toml`, `README` & `CHANGELOG` (DE & EN)? (3) Is the code cleanly formatted and does `clippy` report zero warnings? (4) Do all **76 local / 78 CI tests** pass, including `SqliteVault`, `SqliteCommonsNode`, security hardening, adversarial fuzzing, DE/EN bilingualism, `wasm32` build, and our own CycloneDX 1.6 SBOM? Only when everything is 100% green is a state accepted.
- **Apache License 2.0:** A globally recognised, business-friendly open-source license. Anyone may freely use, audit, improve, and deploy the code — while preserving copyright and license notices and benefiting from an explicit patent grant.
