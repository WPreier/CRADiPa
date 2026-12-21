<!--
SPDX-License-Identifier: Apache-2.0
Copyright 2026 Wolfgang Preier & Antigravity (AI Co-Author)
Lizenz: Apache License, Version 2.0 (siehe LICENSE)
Co-Autoren: Wolfgang Preier & Antigravity (Google DeepMind AI Assistant)
-->

# 02 – Alle eingesetzten Technologien einfach erklärt (Schulklasse bis Architektur)

> 🌐 **Sprache / Language:** **Deutsch** · [English](../en/handbook/02-technologies-explained.md)  
> **Co-Autoren:** Wolfgang Preier & Antigravity (Google DeepMind AI Assistant) · **Lizenz:** Apache License 2.0

In diesem Kapitel erklären wir **jede einzelne Technologie**, die in CRADiPa steckt – zuerst so, dass eine Schulklasse das Prinzip sofort versteht (*„Alltagsanalogie"*), und direkt darunter technisch präzise (*„Wie CRADiPa es konkret umsetzt"* und *„Wie es austauschbar bleibt"*).

---

## 1. Programmiersprache: Rust (und warum wir Scriptsprachen vermeiden)

### Alltagsanalogie
Stell dir vor, du baust eine Brücke:
- Bei einer **Scriptsprache** (wie Python, PHP oder Ruby) baust du die Brücke aus Steckbausteinen und schaust erst, wenn der erste LKW darüberfährt (zur *Laufzeit*), ob irgendwo eine Schraube fehlt oder ein falscher Datentyp steckt. Außerdem braucht jeder Nutzer erst einen ganzen Werkzeugkoffer (Python-Umgebung, PHP-Server), damit die Brücke überhaupt steht.
- Bei **Rust** prüft ein extrem strenger **TÜV-Ingenieur (der Compiler)** schon am Bauplan – *bevor ein einziger Stein bewegt wird* – jede Schraube, jede Speicheradresse und jeden möglichen Fehlerfall. Heraus kommt ein einziges, blitzschnelles, fertiges Programm (eine `.exe` unter Windows oder eine Linux-Binary), das ohne fremde Laufzeitumgebung startet.

### Wie CRADiPa es konkret umsetzt
- Der gesamte Kern (alle 16 Crates, inklusive Build-Tool `xtask`, Policy-Engine, Kryptografie, Datenbank-Adapter, Web-API, MCP-Server, ZK-/WASM-Verifier und Föderations-Node) ist in **Rust (Edition 2024)** mit **`unsafe_code = "forbid"`** (kein unsicherer Direkt-Speicherzugriff erlaubt!) und strengen `clippy::pedantic -D warnings`-Regeln geschrieben.
- **Einzige erlaubte Scriptsprache:** **JavaScript** (bzw. kompiliertes TypeScript) ausschließlich im Browser für das Storefront-Widget `<cradipa-passport>` und das lokale KMU-Admin-Dashboard `web/edge-dashboard/` (beide vollständig zweisprachig DE/EN und 100 % strikt CSP-konform) – weil Webbrowser nativ JavaScript (und WebAssembly) ausführen.
- **Bonus für die Zukunft:** Rust lässt sich direkt in **WebAssembly (WASM)** kompilieren (läuft im Browser mit nahezu nativer Geschwindigkeit) und direkt in moderne **Zero-Knowledge Virtual Machines (`SP1`)**!

---

## 2. Hexagonale Architektur (Ports & Adapters), interne Proxies, API & MCP

### Alltagsanalogie
Stell dir eine **USB-C-Steckdose** vor: Dein Laptop weiß nicht und interessiert sich nicht dafür, ob du gerade ein Ladegerät aus Österreich, eine Maus aus der Schweiz oder einen Monitor aus den USA einsteckst – Hauptsache, das Gerät spricht den genormten **USB-C-Stecker (den „Port")**. Wenn ein Gerät kaputtgeht oder du ein besseres findest, ziehst du es ab und steckst ein neues ein. Dein Laptop muss dafür **nicht** umgebaut werden.

### Wie CRADiPa es konkret umsetzt (`ADR-0008`)
- Das Crate **`cradipa-ports`** enthält **nur die genormten Steckdosen (Rust Traits)** – keine einzige konkrete Datenbank, keine Shop-API und keine Kryptografie-Bibliothek:
  - `ComplianceVault` (Speicher/Datenbank)
  - `PolicyEvaluator` (Gesetzes-Regelwerk)
  - `SbomParser` & `VexEvaluator` (Software-Stücklisten & Schwachstellen)
  - `DataCarrierEncoder` & `DppRegistryPort` (QR-Codes & EU-Register)
  - `PackagingCompliancePort` & `EprExporter` (Verpackung & Müll-Register)
  - `CatalogSource` (Webshop-/WaWi-Datenimport)
  - `AttestationPort` & `AttestationVerifier` (Datenschutz-Signaturen / ZK-Proofs)
  - `FederationSyncPort` (Node-zu-Node-Austausch)
  - `ExternalProxyPort` (interner Proxy für beliebige externe Behörden- oder KI-Dienste)
- **REST/HTTP-API (`cradipa-edge`):** Eine saubere Web-Schnittstelle mit JSON-Nachrichten, über die andere Programme, Shop-Frontends oder interne Proxy-Services mit CRADiPa sprechen.
- **MCP – Model Context Protocol (`cradipa-mcp`):** Stell dir MCP wie einen **genormten Dolmetscher zwischen Software und KI-Assistenten** vor (basierend auf JSON-RPC 2.0). Ein KI-Agent oder ein ERP-Bot kann CRADiPa über MCP fragen: *„Prüfe bitte GTIN `4023125030574` für Deutschland und erzeuge den DPP-QR-Code!"* – ohne dass der KI-Agent interne Datenbanken kennen muss.

```mermaid
flowchart TB
    subgraph Außen["Austauschbare Adapter & Nutzer (jederzeit ersetzbar)"]
        CSV["CSV / JTL / Shopify / Shopware"]
        SQLite["SQLite / JSON-File / Postgres"]
        Rego["regorus (Rego) / Externer Policy-Proxy"]
        Crypto["Ed25519 SD-JWT / BBS+ / SP1 zkVM"]
        MCP["KI-Assistenten (MCP) & Webshop-Widget"]
    end

    subgraph Ports["cradipa-ports (Stabile USB-C-Steckdosen / Traits)"]
        P1["CatalogSource"]
        P2["ComplianceVault"]
        P3["PolicyEvaluator"]
        P4["AttestationPort & Verifier"]
        P5["HTTP API & MCP Router"]
    end

    Core["CRADiPa Fachlogik & Datenmodell (CCE v0.1 / v0.2)"]

    CSV --> P1 --> Core
    SQLite --> P2 --> Core
    Rego --> P3 --> Core
    Crypto --> P4 --> Core
    MCP --> P5 --> Core
```

---

## 3. Einheitliches Datenmodell: `CRADiPa Compliance Envelope (CCE)`

### Alltagsanalogie
Statt dass ein Reisender fünf lose Zettel in verschiedenen Taschen mit sich trägt (Reisepass, Impfpass, Zollzettel, Kofferanhänger, Kontaktkarte), steckt er alles ordentlich sortiert in **eine einzige genormte Dokumentenmappe** – außen steht groß seine eindeutige Nummer drauf.

### Wie CRADiPa es konkret umsetzt (`ADR-0002`, `cradipa-schema`)
- Das **CRADiPa Compliance Envelope (CCE v0.1 / v0.2)** (formal definiert als JSON Schema in `schemas/cce-v0.1.schema.json` und rückwärtskompatibel erweitert in `schemas/cce-v0.2.schema.json`) bündelt Produktidentität (GS1 GTIN), Hersteller & EU-Verantwortlichen (GPSR), CRA-Cybersicherheit (SBOM-Hash, VEX), DPP & BatterieVO, PPWR-Verpackung sowie die 2026/2027-Blöcke (EmpCo/R2R, Data Act, MaschinenVO, AI Act, RED-DA & `human_approval`) in einem einzigen validierten Objekt.
- **GS1 GTIN-13 Prüfziffer:** Die letzte Ziffer jeder Strichcode-Nummer (EAN/GTIN) ist eine mathematische Kontrollsumme (Modulo 10 mit 3/1-Gewichtung). `cradipa-schema` rechnet sie bei jedem Import nach – und hat damit in unserem eigenen Test sofort eine fehlerhafte Händler-EAN entlarvt (`ERR-0002`)!
- **GS1 Digital Link (ISO/IEC 15459):** Verwandelt eine klassische Strichcode-Nummer wie `4023125030574` in eine genormte Web-Adresse `https://id.cradipa.eu/01/04023125030574`. Ein Browser bekommt dort eine schöne Produktpass-Webseite; ein Zoll-Scanner (`Accept: application/json`) bekommt unter exakt derselben Adresse maschinenlesbare Daten (*Content Negotiation*).

---

## 4. Deklarative Policy-Engine: OPA / Rego (`regorus`)

### Alltagsanalogie
Stell dir ein Brettspiel vor, dessen Regeln jedes Jahr von der EU leicht geändert werden. Wenn du die Regeln fest in das Spielbrett einfräst (hart in den Programmcode schreibst), musst du jedes Mal ein neues Brett bauen. Legst du die Regeln stattdessen auf **austauschbare Regelkarten**, tauscht du bei einer Gesetzesänderung einfach die Karte aus – das Spielbrett bleibt unverändert.

### Wie CRADiPa es konkret umsetzt (`cradipa-policy`, `policies/eu-core.rego`)
- **Rego** ist eine weltweit anerkannte Sprache für Sicherheits- und Compliance-Regeln (ursprünglich aus dem Open Policy Agent / OPA-Projekt der Cloud Native Computing Foundation).
- Mit **`regorus`** (Open Source von Microsoft) läuft Rego **komplett in reinem Rust** – ohne fremden Server, ohne Scriptsprache, und mit minimalen Feature-Flags sogar `no_std`/WASM-fähig (`ERR-0004`).
- In `policies/eu-core.rego` stehen klar lesbare Regeln wie `GPSR-001`, `CRA-001..004`, `BAT-2027-01`, `PPWR-FR-01`, `PPWR-IT-01`. Kommt 2027 ein neues EU-Gesetz oder eine KMU-Ausnahme, aktualisieren wir nur die `.rego`-Datei!

---

## 5. Unabhängige Datenbank-Schnittstelle: `ComplianceVault` & SQLite (WAL)

### Alltagsanalogie
Ein kleiner Laden braucht kein riesiges Rechenzentrum mit drei Datenbank-Administratoren – ihm reicht ein **einziges, feuerfestes Kassenbuch (SQLite-Datei)** direkt auf dem eigenen Rechner. Wenn der Laden aber irgendwann zu einer Handelskette wächst, soll er das Kassenbuch gegen ein großes Tresor-System (PostgreSQL) tauschen können, ohne dass die Kassiererin neu angelernt werden muss.

### Wie CRADiPa es konkret umsetzt (`ADR-0009`, `cradipa-vault`)
- Alle Speicherzugriffe laufen ausschließlich über den Port `ComplianceVault`.
- **SQLite im WAL-Modus (Write-Ahead Logging):** Speichert Daten zuverlässig in einer einzigen lokalen Datei und erlaubt gleichzeitiges Lesen & Schreiben ohne Hänger.
- **Austauschbarkeit bewiesen:** `SqliteVault`, `JsonFileVault` (pure Rust Datei) und `InMemoryVault` (RAM) durchlaufen exakt dieselbe automatisierte **Vertrags-Testsuite (`run_vault_contract_suite`)**.

---

## 6. Kryptografie, Datenschutz & Zero-Knowledge (Stufe 1 -> Stufe 2)

Das ist eines der technisch spannendsten Herzstücke von CRADiPa. Hier die vier Bausteine so einfach wie möglich erklärt:

### 6.1 SHA-256 Hash (Der digitale Fingerabdruck)
> **Schulklassen-Analogie:** Wenn du ein ganzes Buch durch einen speziellen Fleischwolf drehst, kommt ein einzigartiger 64-stelliger Code heraus (z. B. `9f86d0...`). Ändert jemand im Buch auch nur ein einziges Komma, entsteht ein völlig anderer Code. Umgekehrt kann aber niemand aus dem 64-stelligen Code das Buch wieder zurückrechnen!

- **Einsatz in CRADiPa:** Statt die geheime Software-Zutatenliste (SBOM) eines Produkts ins Internet zu laden, berechnet `cradipa-cra` lokal den **SHA-256-Fingerabdruck**. Die Zutaten bleiben geheim – aber der Fingerabdruck beweist später eindeutig, über welche exakte Liste gesprochen wird.

### 6.2 Merkle-Tree (Der Fingerabdruck-Stammbaum)
> **Schulklassen-Analogie:** Stell dir eine Schulklasse mit 30 Kindern vor. Jedes Kind bekommt einen Fingerabdruck-Code. Immer zwei Nachbarn kombinieren ihre Codes zu einem neuen Code, bis ganz oben an der Spitze **ein einziger Klassen-Code (die „Merkle-Root")** steht. Will später ein einzelnes Kind beweisen, dass es zu dieser Klasse gehört, muss es nicht alle 29 anderen Namen verraten – es braucht nur 5 kleine Zwischen-Codes auf dem Weg zur Spitze (*Inclusion Proof*).

- **Einsatz in CRADiPa (`cradipa-crypto/src/merkle.rs`):** Bindet alle Verpackungs-Komponenten (PPWR-BOM) und Software-Komponenten (SBOM) in einer einzigen Root zusammen – perfekt vorbereitet für spätere Zero-Knowledge-Beweise!

### 6.3 Ed25519 Digitale Signatur & DID (Das fälschungssichere Wachssiegel)
> **Schulklassen-Analogie:** Ein König hat einen **geheimen Siegelring** (Private Key), den nur er besitzt, und ein **öffentliches Muster des Wappens** (Public Key), das an jedem Marktplatz aushängt. Jeder Bürger kann prüfen, ob ein Brief wirklich vom König gesiegelt wurde – aber niemand kann das Siegel fälschen.

- **Einsatz in CRADiPa (`ed25519-dalek`):** Moderne elliptische Kurven-Kryptografie (64-Byte-Signatur, superschnell, sicher, kompatibel mit **DID** `did:key` / `did:web` und künftigen **European Business Wallets / eIDAS 2.0**).

### 6.4 SD-JWT (RFC 9901) – Selective Disclosure („Der selektiv geschwärzte Ausweis")
> **Schulklassen-Analogie:** Stell dir vor, dein Schülerausweis enthält Name, Geburtsdatum, Adresse, Klasse und Foto – und der Schulleiter hat ihn digital unterschrieben. Im Kino musst du nur beweisen, dass du über 16 bist, willst aber deine Privatadresse nicht herzeigen. Mit einem normalen unterschriebenen Dokument ginge das nicht: Schwärzt du die Adresse, bricht die Unterschrift!  
> **SD-JWT löst dieses Rätsel:** Der Schulleiter unterschreibt nicht die Klartext-Felder, sondern nur die **Fingerabdrücke (Hashes)** der einzelnen Felder (`_sd`). Jetzt kannst du selbst entscheiden, zu welchen Fingerabdrücken du den echten Klartext („Disclosure") mitgibst – und welche Felder geheim bleiben! Der Prüfer rechnet die Fingerabdrücke der gezeigten Felder nach, prüft die Unterschrift des Schulleiters und weiß zu 100 %: *„Echt, unverfälscht – und 10 weitere Felder bleiben sicher verborgen!"*

- **Einsatz in CRADiPa (`cradipa-crypto` + `cradipa-edge`):** Aus *einem* signierten Compliance-Attestat leitet der Shop ohne privaten Schlüssel eine Mini-Version für den Webshop (nur CE + Support-Ende + Hersteller) oder eine erweiterte Version für einen Marktplatz ab (`present_sd_jwt`). Manipuliert jemand ein Feld oder schmuggelt ein falsches dazu, schlägt `SdJwtVerifier` sofort Alarm!

### 6.5 Ausblick Stufe 2: Zero-Knowledge Proofs (`SP1` zkVM / `Noir`)
> **Schulklassen-Analogie:** Bei einem echten **Zero-Knowledge-Beweis** beweist du jemandem sogar das *Ergebnis einer geheimen Rechnung*, ohne die Zahlen zu zeigen – zum Beispiel: *„Ich habe alle 500 Pakete dieses Quartals nachgerechnet, keines hatte mehr als 50 % Leervolumen, und zusammen wiegen die Kartons exakt 84,3 kg – aber wie viele Kunden ich habe und wer was gekauft hat, verrate ich dir nicht!"*

- **Warum zweistufig (`ADR-0003`)?** Stufe 1 (`Ed25519` + `SD-JWT` + `Merkle`) läuft schon heute in unter 1 Millisekunde auf jedem normalen PC. Stufe 2 (`SP1` zkVM, die normalen Rust-Code direkt beweisbar macht) wird nach **Gate 2 (Q2 2027)** als zusätzlicher Adapter hinter exakt demselben `AttestationPort` zugeschaltet, sobald die EU-Regeln stabil sind!

---

## 7. Föderiertes GTIN Compliance Commons (`cradipa-federation`)

### Alltagsanalogie
Stell dir 1.000 kleine Buchläden vor, die alle dasselbe Buch verkaufen. Statt dass jeder Buchladen selbst die Seitenzahl zählt, das Gewicht abwiegt und die Verlagsadresse abtippt, führen mehrere unabhängige Buchhändler-Verbände ein **gemeinsam synchronisiertes, digital unterschriebenes Karteikartensystem (Föderation)**:
- **Tier 1 (Gold – Verlag/Hersteller selbst unterschrieben):** Höchstes Vertrauen.
- **Tier 2 (Silber – EU-Importeur unterschrieben):** Hohes Vertrauen.
- **Tier 3 (Bronze – Community-Quorum):** Erst wenn mindestens 2 unabhängige Läden/Nodes dasselbe Verpackungsgewicht melden, gilt der Eintrag als gemeinschaftlich bestätigt.
- **Tier 0 (Entwurf / KI-Vorschlag):** Wird immer deutlich als ungeprüfte Vorlage markiert.
- **Widerspruch (Dispute):** Entdeckt jemand einen Fehler, markiert er die Karte – sie rutscht sofort nach hinten.
- **Keine zentrale Datenkrake, keine langsame Blockchain:** Einfach signierte, über ihren SHA-256-Hash eindeutig identifizierte Karten (*Content-Addressed*), die über normales HTTP zwischen unabhängigen EU-Nodes abgeglichen werden – **ohne** dass je ein Shop seine Verkaufszahlen oder Kunden preisgibt!

---

## 8. Storefront Web Component (`<cradipa-passport>`), Shadow DOM & Barrierefreiheit (WCAG)

### Alltagsanalogie
Stell dir ein **Schaufenster-Display im eigenen Glasrahmen** vor, das in jedes beliebige Geschäft (Shopware, Shopify, WooCommerce, einfache HTML-Seite) mit einer einzigen Zeile Code eingehängt wird:
- **Web Component (Custom Element):** Ein eingebauter Standard aller modernen Webbrowser – braucht weder React noch Angular noch PHP-Plugins.
- **Shadow DOM (der Glasrahmen):** Das Design des Webshops kann das Widget nicht kaputtmachen – und umgekehrt kann das Widget das Shop-Design nicht zerstören.
- **Zero-Tracking:** Keine Cookies, kein Google Analytics, keine nachgeladenen Schriften – 100 % DSGVO-freundlich.
- **WCAG 2.1 AA / BFSG (Barrierefreiheit):** Seit Juni 2025 müssen Webshops für Menschen mit Seh- oder Motorikeinschränkungen bedienbar sein. Deshalb funktioniert `<cradipa-passport>` komplett per Tastatur (Pfeiltasten zwischen den Reitern), mit klaren Kontrasten und Screenreader-Beschreibungen (`role="tablist"`, `aria-selected`).

---

## 9. Was passiert in 5 Millisekunden beim Klick im Webshop? (Der komplette Datenfluss)

Stell dir vor, eine Kundin in Italien öffnet in einem österreichischen Webshop die Seite der **AVM FRITZ!Box 7690**. Was passiert hinter den Kulissen?

```mermaid
sequenceDiagram
    participant Kundin as Kundin im Browser (IT)
    participant Widget as &lt;cradipa-passport&gt; (JS im Shop)
    participant Edge as cradipa-edge (Rust beim Händler)
    participant Vault as ComplianceVault (SQLite lokal)
    participant Policy as regorus Policy-Engine (Rego)
    participant Crypto as cradipa-crypto (Ed25519 / SD-JWT)

    Kundin->>Widget: 1. Öffnet Produktseite (country="IT")
    Widget->>Edge: 2. GET /api/v1/public/passport/4023125030574?country=IT
    Edge->>Vault: 3. Liest Produkt-Envelope lokal (EK-Preise bleiben im ERP!)
    Vault-->>Edge: 4. ComplianceEnvelope (CCE v0.1 / v0.2)
    Edge->>Policy: 5. Prüft 26 EU- & Länder-Regeln (eu-core.rego)
    Policy-->>Edge: 6. PolicyDecision (Ampel + Befunde)
    Edge->>Edge: 7. Filtert streng auf PublicPassportDto + erzeugt QR-SVG
    Edge-->>Widget: 8. Öffentliches JSON (ohne Geschäftsgeheimnisse)
    Widget-->>Kundin: 9. Zeigt Produktpass, QR, CRA-Status, IT-Entsorgung & GPSR
    Note over Edge,Crypto: Optional für B2B/Marktplätze: GET /api/v1/public/attestation/... -> signiertes SD-JWT!
```

**Entscheidender Datenschutz-Beweis:** Weder der Browser der Kundin noch eine fremde Cloud erhalten je Zugriff auf das Warenwirtschafts-System, Einkaufspreise, Lieferanten oder interne Roh-SBOMs des Händlers.

---

## 9a. Aktives Sicherheits- & Rückruf-Monitoring (CSAF, EU Safety Gate & ENISA SRP)

### Die Schulklassen-Erklärung: „Die Wetterwarnung im eigenen Haus statt auf dem Marktplatz"
Stell dir vor, du bist ein kleiner Elektronikhändler mit 1.500 Produkten im Lager. Jeden Tag veröffentlichen Hersteller und EU-Behörden neue Warnungen: *„Achtung, Router X hat eine aktiv ausgenutzte Sicherheitslücke (CRA)!"* oder *„Ladegerät Y kann überhitzen – sofortiger EU-Rückruf (Safety Gate)!"*
- **Der unsichere Cloud-Weg:** Du schickst deine komplette Einkaufs- und Sortimentsliste an einen fremden Cloud-Dienst, damit er sie prüft. Jetzt kennt ein Fremder genau dein gesamtes Sortiment.
- **Der CRADiPa-Weg (`crates/cradipa-monitor`):** CRADiPa holt die **öffentlichen** Warnlisten (*CSAF-Feeds*, *EU Safety Gate*, *KEV*) lokal auf deinen eigenen Rechner und vergleicht sie **hinter verschlossenen Türen** mit deinem lokalen `ComplianceVault`. Kein Außenstehender erfährt jemals, welche Artikel du verkaufst!
- **Kein Falschalarm-Stress dank OpenVEX:** Wenn ein Hersteller bereits ein maschinenlesbares *OpenVEX*-Dokument liefert (*„Diese Sicherheitslücke ist in dieser Firmware-Version gar nicht ausnutzbar (`not_affected`) oder bereits behoben (`fixed`)"*), filtert CRADiPa den Fehlalarm automatisch heraus.
- **Die 24h / 72h / 14d-Uhr der ENISA (CRA Art. 14):** Wird eine aktiv ausgenutzte Lücke bei einer Eigenmarke oder einem importierten Produkt gemeldet, tickt seit dem **11.09.2026** eine strenge gesetzliche Frist gegenüber der EU-Cybersicherheitsbehörde **ENISA** (*Single Reporting Platform, SRP*):
  1. **24 Stunden:** Frühwarnung (*Early Warning*)
  2. **72 Stunden:** Detaillierte Schwachstellenmeldung (*Vulnerability Notification*)
  3. **14 Tage:** Abschlussbericht (*Final Report*)

  `cradipa-monitor` berechnet alle drei UTC-Fristen automatisch (inkl. Monats-, Schaltjahr- und Jahreswechsel) und erzeugt einen strukturierten **ENISA-SRP-Entwurf**, den der Händler nur noch prüfen und absenden muss.

### Technische Details & Austauschbarkeit (`ADR-0012`)
- **Austauschbare Feed-Adapter (`AdvisoryFeedSource`):** `CsafFeedAdapter` (OASIS CSAF 2.0/2.1), `SafetyGateFeedAdapter` (EU Safety Gate) und `StaticFeedAdapter` implementieren denselben Port-Trait. Später lassen sich Live-HTTP-Downloader, BSI-CSAF-Aggregatoren oder interne Security-Proxies ohne Änderung am Scan-Kern andocken.
- **Austauschbarer Melde-Exporter (`IncidentReportExporter`):** `EnisaSrpExporter` erzeugt strukturierte JSON-Entwürfe; sobald die finale offizielle ENISA-SRP-API bzw. nationale CSIRT-Schnittstellen (BSI, CERT.at) feststehen, wird lediglich ein neuer Adapter eingehängt.

---

## 9b. Privacy-Preserving Guest-Schaltungen, ZK-Adapter & CLI/WASM-Verifier (`cradipa-zk`)

### Die Schulklassen-Erklärung: „Das versiegelte Zeugnis ohne Notenliste"
Stell dir zwei echte Geheimnisse eines kleinen Webshops vor:
1. **Geheimnis 1 (Software-Stückliste / SBOM):** Ein Händler mit einer Eigenmarke möchte einem großen Marktplatz beweisen: *„Meine Firmware hat heute **0 aktiv ausgenutzte Sicherheitslücken** (CRA)"* – aber er will dem Konkurrenten nicht die komplette Liste aller internen Software-Bibliotheken schicken.
2. **Geheimnis 2 (Versandkartons / PPWR Art. 24):** Der Händler möchte einer Verpackungs-Prüfstelle beweisen: *„Alle meine Pakete im 1. Quartal 2027 hatten höchstens 50 % Leervolumen"* – aber er will niemandem verraten, *wie viele* Pakete er genau verkauft hat (Umsatzgeheimnis!).

Genau dafür gibt es **`crates/cradipa-zk`** (`ADR-0013`):
- **Deterministische Guest-Programme (Reines Rust):** Zwei klar getrennte Rechenprogramme (`execute_sbom_vex_guest` und `execute_ppwr_batch_guest`) laufen lokal beim Händler. Sie verdichten die geheimen Eingaben (*Private Witness*) auf kryptografische SHA-256 Merkle-Commitments und winzige öffentliche Aussagen (*„0 aktive KEVs, Band 1–9 Komponenten"* bzw. *„100 % Art.-24-konform, max. 40 % Leervolumen, Band 1–99 Sendungen"*).
- **Zweistufig austauschbar (`ZkProverPort` / `ZkVerifierPort`):**
  - **Stufe 2a (jetzt aktiv – `CommitAndAttestZkBackend`):** Signiert das deterministische Ergebnis + Programm-Verifikationsschlüssel (`program_vkey_sha256`) per Ed25519 – extrem schnell (**< 1 Millisekunde** Verifikation im Browser/WASM oder im CLI `cradipa-verify`) und 100 % Zero-Plaintext-Leakage.
  - **Stufe 2b (künftig nahtlos austauschbar – `SP1` Rust-zkVM / `Noir`):** Dieselben beiden Rust-Guest-Funktionen werden ohne Codeänderung in eine Zero-Knowledge Virtual Machine kompiliert, sodass selbst ohne Vertrauen in den Aussteller ein mathematischer STARK/SNARK-Beweis entsteht!

---

## 9c. EU-DPP-Registry (EN 18222), EUBW-Trust-Anchors & eigene SBOM („Dogfooding")

### Die Schulklassen-Erklärung: „Das amtliche Siegelbuch & der eigene TÜV-Stempel"
1. **Woher weiß ein Prüfer, dass ein digitaler Stempel wirklich von Hersteller AVM stammt? (EUBW / eIDAS 2.0 & `did:web`):**
   Eine digitale Unterschrift beweist nur: *„Jemand mit Schlüssel X hat unterschrieben."* Um zu wissen, dass Schlüssel X wirklich der **AVM GmbH** gehört (und nicht widerrufen wurde!), schlägt CRADiPa über den austauschbaren Port `TrustAnchorResolverPort` im **EU-Siegelbuch** (*EU Trusted List / European Business Wallet*) oder unter `https://avm.de/.well-known/did.json` nach. Ist ein Zertifikat widerrufen (`revoked: true`), lehnt CRADiPa den Nachweis sofort ab.
2. **Das offizielle EU-Produktpass-Register (EN 18222):**
   Über `En18222RegistryProxy` kann CRADiPa jede GTIN-14 direkt gegen die künftige EU-DPP-Registry-API prüfen – sauber getrennt hinter `ExternalProxyPort`.
3. **Eigene CRADiPa-SBOM (Dogfooding):**
   Wer anderen Unternehmen hilft, CRA-konforme Software-Stücklisten (SBOMs) zu prüfen, sollte selbst mit gutem Beispiel vorangehen! Deshalb erzeugt `cargo xtask sbom` (reines Rust, kein Skript!) automatisch eine reproduzierbare **CycloneDX-1.6-SBOM** von CRADiPa selbst (`sbom/cradipa-cyclonedx-1.6.json`, 140 Komponenten inkl. SHA-256 Hashes) – und CRADiPas eigener CRA-Validator prüft bei jedem Testlauf, ob CRADiPas eigene SBOM BSI-TR-03183-2-konform ist!

---

## 10. Entwicklungs- & Qualitätswerkzeuge einfach erklärt (Git, GitHub, CI/CD, SemVer & Apache 2.0)

Für Leser außerhalb der Softwareentwicklung (z. B. kaufmännische Projektleitung oder Fördergutachter) erklären wir kurz die eingesetzten Qualitäts- und Nachvollziehbarkeits-Werkzeuge:
- **Git & GitHub (Das lückenlose Bautagebuch):** Jede einzelne Änderung am Plan oder am Programmcode wird mit genauem Zeitstempel, Autor, Begründung und Prüfsumme (Commit-Hash) gespeichert. Nichts verschwindet spurlos – auch Fehler und deren Behebung bleiben für immer nachvollziehbar.
- **Semantic Versioning (`v0.1.0` -> `v0.14.0` -> `v1.0.0`):** Die drei Zahlen bedeuten `Hauptversion.Funktions-Meilenstein.Fehlerbehebung`. Jede Version ist als unveränderlicher **Release-Tag** auf GitHub markiert.
- **GitHub Actions CI (Der automatische Roboter-Prüfer):** Nach jedem einzelnen Upload startet automatisch ein neutraler Linux-Server bei GitHub, lädt den gesamten Code frisch herunter und prüft: (1) Trägt *jede* Datei die Apache-2.0-Lizenz und beide Co-Autoren? (2) Stimmen die Versionsnummern in `Cargo.toml`, `README` & `CHANGELOG` (DE & EN)? (3) Ist der Code sauber formatiert und meldet `clippy` null Warnungen? (4) Bestehen alle **76 lokalen bzw. 78 CI-Tests** inkl. `SqliteVault`, `SqliteCommonsNode`, Security-Härtung, Adversarial-Fuzzing, Zweisprachigkeit (DE/EN), `wasm32`-Build und eigener CycloneDX-1.6-SBOM? Nur wenn alles zu 100 % grün ist, gilt ein Stand als abgenommen.
- **Apache License 2.0:** Eine weltweit anerkannte, wirtschaftsfreundliche Open-Source-Lizenz. Jeder darf den Code frei nutzen, prüfen, verbessern und einsetzen – unter Wahrung der Urheberrechts- und Lizenzhinweise sowie mit integriertem Patentschutz.
