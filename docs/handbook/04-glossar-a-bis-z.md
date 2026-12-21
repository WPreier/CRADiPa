<!--
SPDX-License-Identifier: Apache-2.0
Copyright 2026 Wolfgang Preier & Antigravity (AI Co-Author)
Lizenz: Apache License, Version 2.0 (siehe LICENSE)
Co-Autoren: Wolfgang Preier & Antigravity (Google DeepMind AI Assistant)
-->

# 04 – Durchsuchbares Glossar (A–Z): EU-Recht, Normen & Technologien

> 🌐 **Sprache / Language:** **Deutsch** · [English](../en/handbook/04-glossary-a-to-z.md)  
> **Co-Autoren:** Wolfgang Preier & Antigravity (Google DeepMind AI Assistant) · **Lizenz:** Apache License 2.0  
> **Tipp:** Mit `Strg + F` (bzw. `Cmd + F`) lässt sich dieses Glossar jederzeit schnell nach jedem Begriff durchsuchen.

---

## A
- **AAS (Asset Administration Shell / Verwaltungsschale):** Industriestandard für Digitale Zwillinge (z. B. *Eclipse BaSyx*). CRADiPa bleibt über sein JSON-LD-/CCE-Modell exportkompatibel zur AAS, erzwingt aber keine schwere Java-Enterprise-Infrastruktur für kleine Webshops.
- **ADR (Architecture Decision Record):** Kurzes, unveränderlich versioniertes Dokument, das festhält, *welche* Architekturentscheidung getroffen wurde, *warum* und mit welchen Folgen. Alle CRADiPa-ADRs liegen unter `CRADiPa-Plan/docs/adr/` (DE) bzw. `CRADiPa-Plan/docs/en/adr/` (EN).
- **AGEC (Loi Anti-Gaspillage pour une Économie Circulaire):** Französisches Kreislaufwirtschaftsgesetz. Verlangt u. a. das **Triman-Logo + Info-tri** Sortierkennzeichen auf Verpackungen sowie den französischen Reparierbarkeitsindex für Elektronik.
- **AI Act (Verordnung (EU) 2024/1689):** EU-Verordnung über Künstliche Intelligenz. Für Elektronik- und Smart-Home-Produkte relevant als Transparenzpflicht (Art. 50 seit 02.08.2026) und für Hochrisiko-KI (Anhang III ab 02.12.2027, Anhang I ab 02.08.2028) – in CRADiPa über `ai_act_scope` und Regel `AI-ACT-01` abgebildet.
- **Apache License 2.0:** Permissive, wirtschaftsfreundliche Open-Source-Lizenz mit expliziter Patentlizenz-Klausel. Wird im gesamten CRADiPa-Projekt durchgängig verwendet und automatisch per `cargo xtask license-check` geprüft.
- **ARA (Altstoff Recycling Austria):** Führendes österreichisches Sammel- und Verwertungssystem (PRO) für Verpackungen im Rahmen der erweiterten Herstellerverantwortung (EPR).

## B
- **Batterieverordnung (Verordnung (EU) 2023/1542):** Regelt den gesamten Lebenszyklus von Batterien in der EU. Wichtige Stichtage ab **18.02.2027**: (1) Pflicht zum **Batterie-DPP** für EV-, LMT- und Industriebatterien > 2 kWh; (2) **Art. 11**: Tragbare Batterien in Konsumgütern/Elektronik müssen für Endnutzer leicht entnehm- und austauschbar sein.
- **BBS+ Signaturen:** Kryptografisches Signaturverfahren, das unverkettbare (*unlinkable*) selektive Offenlegung erlaubt – geplante Erweiterung hinter `AttestationPort` neben SD-JWT.
- **BDO (*Baza Danych o Produktach i Opakowaniach*):** Staatliches polnisches Produkt- und Verpackungsregister (EPR). Ohne BDO-Nummer sperren Marktplätze polnische Angebote.
- **BFSG / EAA (Barrierefreiheitsstärkungsgesetz / European Accessibility Act):** Seit Juni 2025 geltende Barrierefreiheitspflicht für E-Commerce-Webseiten in der EU (Norm **WCAG 2.1 AA**). Das `<cradipa-passport>` Widget erfüllt dies von Beginn an.
- **BSI TR-03183:** Technische Richtlinie des deutschen Bundesamts für Sicherheit in der Informationstechnik (BSI) zur praktischen Ausgestaltung des CRA. Besonders wichtig: **TR-03183-2 v2.1.0** (SBOM-Mindestanforderungen: CycloneDX ≥ 1.6 oder SPDX ≥ 3.0.1, SHA-256/SHA-512 Hashes).

## C
- **CCE (CRADiPa Compliance Envelope):** Das einheitliche, standardkonforme Meta-Datenmodell von CRADiPa (`schemas/cce-v0.1.schema.json` & rückwärtskompatibel `schemas/cce-v0.2.schema.json`), das CRA, DPP/BatterieVO, PPWR, GPSR sowie die 2026/2027-Blöcke (EmpCo/R2R, Data Act, MaschinenVO, AI Act, RED-DA & `human_approval`) für ein Produkt unter einer GTIN zusammenführt.
- **CEN / CENELEC JTC 24:** Europäisches Normungsgremium für den Digitalen Produktpass (Mandat M/604, DIN-Sekretariat). Erarbeitet die Normenreihe **EN 18216–EN 18246**.
- **CIRPASS / CIRPASS-2:** EU-Flaggschiff-Projekt (Digital Europe, bis April 2027) zur Pilotierung interoperabler Digitaler Produktpässe und der *EU DPP Core Ontology*.
- **CITEO:** Führende französische Producer Responsibility Organization (PRO) für Haushaltsverpackungen.
- **CONAI:** Italienisches Verpackungskonsortium; regelt u. a. die italienische Umweltkennzeichnung (*Etichettatura ambientale*), die auch digital per QR-Code bereitgestellt werden darf.
- **Content-Addressing:** Prinzip, ein Dokument eindeutig über seinen kryptografischen Hash (z. B. `card_sha256`) statt über eine veränderbare Datenbank-ID zu identifizieren. Jede Manipulation ändert sofort den Hash.
- **CRA (Cyber Resilience Act, Verordnung (EU) 2024/2847):** EU-Verordnung für Cybersicherheit von Produkten mit digitalen Elementen. Meldepflicht (ENISA SRP) aktiv seit **11.09.2026**, Vollanwendung ab **11.12.2027**.
- **CSAF (Common Security Advisory Framework 2.0 / 2.1):** Maschinenlesbarer OASIS-JSON-Standard für Sicherheitshinweise und VEX-Aussagen von Hardware-/Softwareherstellern (`/.well-known/csaf/`).
- **CycloneDX (v1.6 / v1.7):** Offener OWASP-Standard für maschinenlesbare Software Bills of Materials (SBOM), Hardware-BOMs und VEX.

## D
- **Data Act (Verordnung (EU) 2023/2854):** EU-Datenverordnung. Seit **12.09.2026** verlangt Art. 3 Abs. 1 vorvertragliche Informationen über erzeugte Nutzungsdaten und den Datenzugang bei vernetzten IoT-Produkten (`data_act_iot`, Regel `DATA-ACT-01`).
- **DID (Decentralized Identifier, z. B. `did:web`, `did:key`):** Standardisierte, dezentrale digitale Kennung eines Ausstellers (Hersteller, Einführer, Shop), verknüpft mit dessen öffentlichem kryptografischem Schlüssel.
- **DPP (Digitaler Produktpass):** Maschinenlesbarer digitaler Lebenslauf eines Produkts gemäß ESPR bzw. Batterieverordnung, verknüpft über einen physischen Datenträger (QR-Code / GS1 Digital Link) und das zentrale **EU DPP Registry**.

## E
- **Ed25519 (`EdDSA`):** Modernes, schnelles und hochsicheres digitales Signaturverfahren auf elliptischen Kurven (64-Byte-Signaturen). In CRADiPa rein in Rust (`ed25519-dalek` mit `zeroize`) implementiert.
- **eIDAS 2.0 & EUBW (European Business Wallet):** EU-Rechtsrahmen (EU 2024/1183) für verifizierbare digitale Identitäten von Bürgern (*EUDI Wallet*) und Unternehmen (*EUBW*). Ermöglicht künftig rechtsverbindliche elektronische Unternehmenssiegel (*QESeal*) direkt in DPPs und CRA-Attestaten.
- **EmpCo (Richtlinie (EU) 2024/825) & R2R (Richtlinie (EU) 2024/1799):** EU-Richtlinien zur Stärkung der Verbraucher für den ökologischen Wandel (seit 27.09.2026: Verbot unbelegter Umweltaussagen, Update-Dauer-Anzeige) und zum Recht auf Reparatur (seit 31.07.2026: Europäisches Reparatur-Informationsformular) – abgebildet über `empco_consumer_info` und `EMPCO-01`/`EMPCO-02`.
- **EN 18216–EN 18246:** Harmonisierte europäische DPP-Normenreihe von CEN-CENELEC JTC 24 (u. a. EN 18219 Identifikatoren, EN 18220 Datenträger/QR, EN 18221/18222 Datenaustausch/APIs, EN 18223 Archivierung).
- **ENISA SRP (Single Reporting Platform):** Seit **11.09.2026** aktives zentrales EU-Meldeportal der Cybersicherheitsagentur ENISA für aktiv ausgenutzte Schwachstellen und schwere Sicherheitsvorfälle nach CRA Art. 14 (24h / 72h / 14d).
- **EPR (Extended Producer Responsibility / Erweiterte Herstellerverantwortung):** Rechtliche und finanzielle Pflicht, die Sammlung und Verwertung von Verpackungen, Elektronik (WEEE) und Batterien in jedem EU-Zielland zu registrieren und zu melden.
- **EPREL (European Product Registry for Energy Labelling):** Offizielle EU-Datenbank für Energielabels (z. B. Monitore, Displays, Haushaltsgeräte) mit öffentlicher API.
- **ESPR (Ecodesign for Sustainable Products Regulation, Verordnung (EU) 2024/1781):** EU-Ökodesign-Verordnung, die den Rechtsrahmen für den Digitalen Produktpass (DPP) und das seit 20.07.2026 aktive EU DPP Registry schafft.

## G
- **GPSR (General Product Safety Regulation, Verordnung (EU) 2023/988):** Seit 13.12.2024 geltende EU-Produktsicherheitsverordnung. Verlangt u. a. auf jeder Webshop-Produktseite Angaben zu Hersteller, EU-verantwortlicher Person (bei Nicht-EU-Herstellern) und Warnhinweisen (Art. 19).
- **GS1 Digital Link (ISO/IEC 15459):** Standard zur Umwandlung klassischer GTIN-/EAN-Strichcodes in webfähige URIs (z. B. `https://id.cradipa.eu/01/04023125030574`), die per QR-Code sowohl Menschen (HTML) als auch Maschinen/Zoll (JSON) bedienen.
- **GTIN / EAN (Global Trade Item Number):** Weltweit eindeutige 8-, 12-, 13- oder 14-stellige Artikelnummer mit mathematischer Modulo-10-Prüfziffer.

## H – M
- **Hexagonale Architektur (Ports & Adapters):** Software-Architekturmuster, bei dem die fachliche Kernlogik ausschließlich gegen abstrakte Schnittstellen (*Ports*) programmiert wird, sodass Datenbanken, APIs, Regel-Engines oder Kryptografie-Module (*Adapter*) jederzeit austauschbar bleiben (`ADR-0008`).
- **KEV (Known Exploited Vulnerabilities):** Verzeichnis nachweislich aktiv ausgenutzter Sicherheitslücken (z. B. CISA/ENISA KEV). Löst im CRA sofortige Handlungspflichten aus.
- **Key-Ring & Revocation (`Ed25519KeyRingVerifier` & `RevocationStatusList`):** Mechanismus in `cradipa-crypto` zur nahtlosen Schlüsselrotation (Grace-Period über `CRADIPA_ISSUER_PREVIOUS_PUBLIC_KEYS_HEX`) und zum kryptografischen Widerruf kompromittierter oder veralteter SD-JWT-Attestate (`/api/v1/attestations/revoke`, `/api/v1/status-list`).
- **LUCID:** Zentrales deutsches Verpackungsregister der Stiftung Zentrale Stelle Verpackungsregister (ZSVR) nach VerpackG / PPWR.
- **Maschinenverordnung (Verordnung (EU) 2023/1230):** Gilt ab **20.01.2027** und erfasst u. a. vernetzte Maschinen, Mähroboter und 3D-Drucker inkl. digitaler Betriebsanleitung und CE-Nachweis (`machinery_reg_2023_1230`, Regel `MACH-2027-01`).
- **MCP (Model Context Protocol):** Offenes, auf JSON-RPC 2.0 basierendes Protokoll, über das KI-Assistenten und Automationswerkzeuge standardisiert auf Software-Funktionen (Tools) zugreifen (`crates/cradipa-mcp`).
- **Merkle-Tree:** Kryptografischer Hash-Baum, mit dem eine komplette Liste (z. B. SBOM oder Verpackungs-BOM) auf einen einzigen 64-Zeichen-Code (*Merkle-Root*) verdichtet wird und einzelne Einträge selektiv beweisbar bleiben (*Inclusion Proof*).

## O – R
- **OPA / Rego (`regorus`):** Deklarative Policy-Sprache (*Open Policy Agent*), um Gesetzes- und Compliance-Regeln getrennt vom Programmcode zu beschreiben. `regorus` ist eine reine Rust-Implementierung von Rego.
- **OpenVEX:** Minimaler, offener OpenSSF-Standard für VEX-Aussagen (*Vulnerability Exploitability Exchange*: `affected`, `not_affected`, `fixed`, `under_investigation`).
- **PLD (Produkthaftungsrichtlinie, Richtlinie (EU) 2024/2853):** Neue EU-Produkthaftung (Umsetzung bis **09.12.2026**), die Software, Firmware-Updates und KI ausdrücklich einbezieht und bei fehlenden Nachweisen Beweislastumkehr vorsieht – adressiert durch `AuditLogEntry`, `human_approval` und 10-Jahres-`backup`/`restore` mit `SHA256SUMS.txt`.
- **PPWR (Packaging and Packaging Waste Regulation, Verordnung (EU) 2025/40):** Direkt geltende EU-Verpackungsverordnung (allgemeine Anwendung seit **12.08.2026**). Regelt Verpackungsminimierung (Art. 10), Konformitätserklärung, Sortierlabels (Art. 12), EPR und das **50-%-Leervolumen-Limit im E-Commerce (Art. 24)** (Füllmaterial zählt als Leervolumen!).
- **Quasi-Hersteller (CRA Art. 21):** Händler oder Einführer, der ein fremdes Produkt unter eigenem Namen/Markenzeichen vertreibt oder wesentlich verändert – er übernimmt rechtlich die vollen Herstellerpflichten.
- **RED-DA (Delegierte Verordnung (EU) 2022/30 / EN 18031):** Cybersicherheits-Anforderungen für Funkanlagen als gesetzliche Übergangsbrücke bis zur CRA-Vollanwendung am 11.12.2027 (`red_da_en18031_compliant`, Regel `RED-DA-01`).
- **Rust:** Moderne, kompilierte Systemprogrammiersprache mit garantierter Speichersicherheit ohne Garbage Collector. Verhindert ganze Klassen von Sicherheitslücken und kompiliert zu einzelnen Binaries sowie WebAssembly (WASM).

## S – Z
- **Safety Gate (EU Safety Gate / ehem. RAPEX):** Offizielles europäisches Schnellwarnsystem für gefährliche Non-Food-Produkte (z. B. überhitzende Netzteile, fehlerhafte Akkus, fehlende GPSR-Sicherheit). Wird in CRADiPa über `SafetyGateFeedAdapter` lokal mit dem Sortiment abgeglichen.
- **SBOM (Software Bill of Materials):** Maschinenlesbare Stückliste aller Software-Komponenten und Abhängigkeiten eines digitalen Produkts (CycloneDX ≥ 1.6 oder SPDX ≥ 3.0.1).
- **SD-JWT (Selective Disclosure JSON Web Token, RFC 9901):** Standard für digital signierte Nachweise, aus denen der Inhaber einzelne Felder selektiv offenlegen und andere geheim halten kann, ohne die Signatur zu brechen.
- **Shadow DOM:** Browser-Standard zur vollständigen Kapselung von HTML und CSS eines Web Components (`<cradipa-passport>`), damit keine Stil-Konflikte mit dem Webshop entstehen.
- **SIOC (Ships In Own Container):** Direktversand eines Produkts im Original-Herstellerkarton ohne zusätzlichen Umverpackungskarton (0 % Umverpackungs-Leervolumen nach PPWR Art. 24).
- **SP1 / Noir:** Moderne Open-Source-Frameworks für **Zero-Knowledge Proofs** (Stufe 2 in CRADiPa). `SP1` ist eine in Rust geschriebene **zkVM** (Zero-Knowledge Virtual Machine), die regulären Rust-Code kryptografisch beweisbar ausführt.
- **SQLite (WAL-Modus):** Eingebettete relationale Datenbank in einer einzigen Datei ohne separaten Datenbank-Server. *WAL (Write-Ahead Logging)* ermöglicht schnelles, gleichzeitiges Lesen und Schreiben.
- **TRL (Technology Readiness Level):** Europäische Skala von TRL 1 (Grundprinzip) bis TRL 9 (Serienbetrieb), zentral für F&E-Förderanträge (FFG, ZIM, Horizon Europe). CRADiPa steht mit `v0.14.0` auf **TRL 5/6 (Validiertes Gesamtsystem in relevanter Umgebung)** mit 16 Crates (**76 lokale / 78 CI-Tests**), vollständiger Zweisprachigkeit (DE/EN) in Software & Dokumentation, echtem `wasm32`-Browser-Verifier, Docker/Compose-Deployment, `CCE v0.2`, **26 EU- & 2027-Regeln**, 3D-PPWR-Prüfung, 5 nationalen EPR-Exportern, Key-Rotation & Widerrufsliste, 10-Jahres-Backup/Restore-CLI, CSP-konformem KMU-Dashboard, PPCShop-/Shopware-6-/WooCommerce-/Shopify-Adaptern, persistenter Föderation, lokalem Monitoring, EN-18222-/EUBW-Brücke, ZK-Guest-Schaltungen und eigener BSI-TR-03183-2 CycloneDX-1.6-SBOM (140 Komponenten).
- **VEX (Vulnerability Exploitability Exchange):** Maschinenlesbare Ergänzung zur SBOM, die Falschalarme vermeidet, indem sie angibt, ob eine bekannte CVE ein bestimmtes Produkt tatsächlich betrifft.
- **WASM (WebAssembly):** Kompaktes, sicheres Binärformat, das aus Rust kompiliert wird und direkt im Webbrowser läuft.
- **WCAG 2.1 AA:** Internationaler Standard für digitale Barrierefreiheit (Grundlage des BFSG / European Accessibility Act).
- **WEEE (Waste Electrical and Electronic Equipment):** EU-Richtlinie über Elektro- und Elektronik-Altgeräte (in DE: *ElektroG / stiftung ear*, in AT: *EAG-VO*).
- **Zero-Knowledge Proof (ZKP):** Kryptografisches Verfahren, mit dem man beweisen kann, dass eine Aussage wahr ist (z. B. *„Alle 500 Pakete haben ≤ 50 % Leervolumen"* oder *„Meine geheime SBOM hat 0 aktive KEVs"*), ohne die zugrundeliegenden geheimen Daten offenzulegen.
