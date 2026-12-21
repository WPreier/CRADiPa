<!--
SPDX-License-Identifier: Apache-2.0
Copyright 2026 Wolfgang Preier & Antigravity (AI Co-Author)
License: Apache License, Version 2.0 (see LICENSE)
Co-Authors: Wolfgang Preier & Antigravity (Google DeepMind AI Assistant)
-->

# Security Policy (`SECURITY.en.md`)

> 🌐 **Language / Sprache:** [Deutsch](SECURITY.md) · **English**  
> **Project:** CRADiPa (`WPreier/CRADiPa`) · **Version:** `v0.14.0` · **Date:** 2026-12-21  
> **Co-Authors:** Wolfgang Preier & Antigravity (Google DeepMind AI Assistant)

CRADiPa does not merely implement the requirements of the **EU Cyber Resilience Act (EU 2024/2847)** for webshop products — it consistently applies them to itself (*dogfooding*).

---

## 1. Supported Versions

| Version | Security Updates | Status |
| :--- | :---: | :--- |
| **`0.14.x`** | ✅ Actively supported | Current release: fully bilingual (DE/EN), all `ADR-0018` packages (P0+P1+P2), KeyRing rotation, `RevocationStatusList`, audit log, 10-year backup/restore CLI & `/metrics` |
| `0.13.x` | Upgrade to `0.14.x` recommended | Previous release (full `ADR-0018` P0+P1+P2 implementation, German-only) |
| `0.12.x` | ⚠️ Security fixes via upgrade to `0.14.x` only | Includes only `ADR-0018` P0 (without key rotation, revocation list, 3D PPWR & audit log) |
| `0.11.x` | ⚠️ Security fixes via upgrade to `0.14.x` only | Still contains open `ADR-0018` P0 items (`CRADIPA_PROXY_ALLOWLIST`, nonce cap, concurrency limit) |
| `< 0.11.0` | ❌ Unsupported | Pre-hardening versions (incl. `ERR-0006` prior to `0.11.0`) |

---

## 2. Reporting Vulnerabilities (Responsible Disclosure & CRA Art. 14)

Please **do not** report potential security vulnerabilities via public GitHub Issues. Instead, submit them confidentially using **GitHub Private Vulnerability Reporting** (*Security → Advisories → Report a vulnerability*) in the `WPreier/CRADiPa` repository.

- **Initial acknowledgement:** within **24 hours** (aligned with the CRA Art. 14 early-warning window)
- **Qualified assessment & severity (CVSS/OpenVEX):** within **72 hours**
- **Remediation / patch & disclosure:** within **14 days** or coordinated upon fix; for actively exploited vulnerabilities, notification is filed via ENISA SRP (`cradipa-monitor` supports the ENISA SRP draft format).

---

## 3. Built-In Security Guarantees

1. **Memory safety without exception:** Workspace-wide `#![forbid(unsafe_code)]` and `clippy::pedantic -D warnings`.
2. **Fail-Closed Defaults (`CR-01` / `CR-02`):**
   - `cradipa-edge` refuses startup (`validate_startup_security`) whenever `CRADIPA_ENV=production` is active or `CRADIPA_BIND` is not a loopback address unless `CRADIPA_HMAC_CLIENTS` is configured (`CR-01`).
   - In production mode (`CRADIPA_ENV=production`), an explicit `CRADIPA_ISSUER_SEED_HEX` (64 hex characters) is also mandatory — the development seed fallback is blocked (`CR-02`).
3. **Cryptographic Authentication, Key Rotation & Revocation (`SD-01` & `ADR-0018` P2):**
   - `PPC-CRADIPA-v1` & `PPC-SIGNER-v1` (HMAC-SHA256, constant-time comparison, ≥ 32-byte minimum secret, ±120 s `PPC-Zeit` window, 32-hex single-use `PPC-Nonce`, overflow-safe time delta via `abs_diff`, replay cache hard-capped at 8192 entries per verifier).
   - When `CRADIPA_HMAC_CLIENTS` is set, the middleware protects all private routes except `GET /health` and the independently Shopify-HMAC-protected `POST /api/v1/webhooks/shopify` (incl. `MAX_SIGNED_BODY_BYTES` body-size limit).
   - Ed25519 SD-JWT (RFC 9901) with `alg=none` protection, **`Ed25519KeyRingVerifier`** (grace-period rotation via `CRADIPA_ISSUER_PREVIOUS_PUBLIC_KEYS_HEX`), **`RevocationStatusList`** (`/api/v1/attestations/revoke`, `/api/v1/status-list`; automatically blocks derived selective presentations), EUBW/`did:web` revocation checks, and offline WASM/CLI verification (`cradipa-wasm`, `cradipa-verify`).
4. **Safe Network, Load & Parser Boundaries (`HttpExternalProxy`, 3D PPWR & Fuzzing):**
   - Strict host/CIDR allowlist (`CRADIPA_PROXY_ALLOWLIST`, defaulting exclusively to loopback `127.0.0.1,::1`), CRLF header guard, 5-second timeout, 4 MiB response cap, no automatic redirect following, rejection of unprotected direct `https://` calls without a local TLS/mTLS sidecar (`ADR-0008`), and concurrency semaphores returning HTTP `429` on overload (max. 2 parallel ZK proofs, 1 PPCShop sync).
   - 3 deterministic adversarial fuzz suites (`crates/cradipa-edge/tests/adversarial_fuzz_test.rs`) guarantee panic-free parsing of all external inputs (GTIN, CSV, CCE, HMAC, proxy URLs, SD-JWT, ZK, CycloneDX, OpenVEX, 3D PPWR, EPR exporters, KeyRing & revocation).
   - Tamper-evident `AuditLogEntry` across all vault adapters, 10-year archive CLI (`cradipa-edge backup` / `restore` with fail-closed `SHA256SUMS.txt`), vault file-permission startup check, graceful shutdown, and strict CSP (`style-src 'self'; script-src 'self'`) in all web UIs.
5. **Supply-Chain & Release Integrity (`WP 4.2`):**
   - `deny.toml` (`cargo-deny`) checks RustSec advisories, licenses (no GPL/AGPL), and crate sources (`crates.io` only) on every CI run.
   - Deterministic, self-verified CycloneDX 1.6 SBOM (`sbom/cradipa-cyclonedx-1.6.json`, BSI TR-03183-2, 140 components).
   - Reproducible tag releases (`.github/workflows/release.yml`) with `cargo --locked` and `SHA256SUMS.txt`.

---

## 4. Current Security Protocol

The complete, versioned audit and verification protocol is available at:
- **[Security & Verification Protocol `v0.14.0` (EN)](docs/en/security/security-protocol-v0.14.0.md)** · **[Sicherheits- & Prüfprotokoll `v0.14.0` (DE)](docs/security/sicherheitsprotokoll-v0.14.0.md)**
- Previous versions: [`v0.13.0`](docs/en/security/security-protocol-v0.13.0.md) · [`v0.11.0`](docs/en/security/security-protocol-v0.11.0.md)
