<!--
SPDX-License-Identifier: Apache-2.0
Copyright 2026 Wolfgang Preier & Antigravity (AI Co-Author)
Lizenz: Apache License, Version 2.0 (siehe LICENSE)
Co-Autoren: Wolfgang Preier & Antigravity (Google DeepMind AI Assistant)
-->

# CRADiPa Gesamthandbuch & Technik-Kompendium

> 🌐 **Sprache / Language:** **Deutsch** · [English](../en/handbook/00-index.md)  
> **Version:** `v0.14.0` · **Stand:** 21. Dezember 2026 · **Lizenz:** Apache License 2.0  
> **Co-Autoren:** Wolfgang Preier & Antigravity (Google DeepMind AI Assistant)

Willkommen im vollständigen, menschenlesbaren Handbuch zur Open-Source-Software **CRADiPa** (**C**yber **R**esilience **A**ct + **Di**gitaler Produkt**pa**ss + **PPWR**).

Dieses Handbuch verfolgt ein bewusstes Ziel: **Jeder interessierte Mensch** – egal ob Webshop-Betreiber, Fördergutachter (z. B. FFG, ZIM, Horizon Europe), Jurist, Schüler oder Software-Architekt – soll **ohne Vorwissen** verstehen können:
1. **Welches reale Problem** kleine europäische Webshops ab 2026/2027 haben,
2. **Wie jede einzelne eingesetzte Technologie funktioniert** (erklärt mit anschaulichen Alltagsanalogien wie für eine Schulklasse – und anschließend technisch exakt),
3. **Wie jedes der 16 Software-Module von CRADiPa aufgebaut ist** und wie alles zusammenspielt, ohne dass irgendeine Komponente unersetzlich wäre.

---

## Inhaltsverzeichnis & empfohlene Lesepfade

| Kapitel | Inhalt | Besonders relevant für |
| :--- | :--- | :--- |
| **[01 – Einführung & EU-Gesetze einfach erklärt](01-einfuehrung-und-gesetze-einfach-erklaert.md)** | Warum ein kleiner Webshop 2026/2027 an bis zu 14 EU-Rechtsakten gleichzeitig scheitern kann – anschaulich erklärt an realen Produkten (AVM FRITZ!Box, Logitech Maus, DeLOCK Kabel). | Alle Leser, Shop-Betreiber, Fördergutachter |
| **[02 – Alle Technologien einfach erklärt](02-technologien-einfach-erklaert.md)** | Rust, Hexagonale Architektur (Ports & Adapters), interne Proxies, REST-API, MCP, OPA/Rego (`regorus`), SQLite, GS1 Digital Link, QR-Codes, SBOM/VEX, CSAF/Safety-Gate-Monitoring & ENISA-SRP, Ed25519, SD-JWT, Merkle-Trees, Zero-Knowledge Proofs, Föderation & WCAG Web Components – **jedes Thema mit Schulklassen-Analogie + Tiefenerklärung**. | Nicht-Techniker, Fördergutachter, Architekten |
| **[03 – Komplette Software-, Modul- & API-Referenz](03-software-module-und-api-referenz.md)** | Vollständige Referenz aller **16 Rust-Crates** (inkl. `CCE v0.2`, 3D-PPWR, 5 EPR-Exporter, KeyRing-Rotation, Revocation, Backup/Restore CLI, zweisprachiger DE/EN-APIs & `web/edge-dashboard/`), 26 EU-Regeln & aller HTTP/MCP-APIs. | Entwickler, Integratoren, technische Prüfer |
| **[04 – Durchsuchbares Glossar (A–Z)](04-glossar-a-bis-z.md)** | Alphabetisches Nachschlagewerk aller Fachbegriffe, EU-Verordnungen (inkl. 2026/2027-Rechtsakte), Normen (EN 18219–18222, ISO/IEC 15459, RFC 9901, BSI TR-03183-2) und Kürzel. | Alle Leser (Strg+F zum schnellen Nachschlagen) |
| **[Sicherheits- & Prüfprotokoll `v0.14.0`](../security/sicherheitsprotokoll-v0.14.0.md)** | Bedrohungsmodell, vollständige Härtungsmatrix (`ADR-0018` P0+P1+P2, DE/EN-Verifikation, Key-Rotation, Widerruf, 10-Jahres-Backup, `/metrics`, Adversarial-Fuzzing) & offene externe Hürden vor `v1.0.0`. | Security-Prüfer, Betreiber, Fördergutachter |

---

## Verbindung zum Planungs-Repository (`CRADiPa-Plan`)

Planung und Implementierung sind gemäß **ADR-0007** sauber getrennt:
- **Dieses Repository (`WPreier/CRADiPa`, Public, Apache 2.0):** Enthält den kompletten Quellcode, die automatisierten Tests inkl. Adversarial-Fuzzing, die GitHub Actions CI & Release-Pipelines, `deny.toml`, `SECURITY.md`, das Sicherheitsprotokoll (`docs/security/`), die JSON-Schemas, die 20-SKU-Testdaten und dieses Software-Handbuch.
- **Planungs-Repository (`WPreier/CRADiPa-Plan`, Privat):** Enthält die ausführlichen regulatorischen Dossiers (`docs/01`–`docs/08`, komplett auf Deutsch und Englisch unter `docs/en/`), das **Förderantrags- & Innovations-Dossier (`docs/09-funding-and-innovation-dossier.md`)**, alle 18 Architekturentscheidungen (**`ADR-0001`–`ADR-0018`**), die **PPCShop-Integrationsabstimmung (`docs/integration/`)**, die **20-SKU-Geizhals-Studie**, das **Fehler- & Behebungsprotokoll (`ERR-0001`–`ERR-0009`)**, das **Aktionsprotokoll (`ACT-0001`–`ACT-0015`)**, den **DE/EN-Prüfbericht (`docs/logs/pruefbericht-v0.14.0-de-en.md`)** sowie die **vollständige, zeitgestempelte Projekt- & Gesprächschronik (`docs/logs/project-chronicle-and-qa.md`)**.
