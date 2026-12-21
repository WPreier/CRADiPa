<!--
SPDX-License-Identifier: Apache-2.0
Copyright 2026 Wolfgang Preier & Antigravity (AI Co-Author)
Lizenz: Apache License, Version 2.0 (siehe LICENSE)
Co-Autoren: Wolfgang Preier & Antigravity (Google DeepMind AI Assistant)
-->

# 01 – Einführung & EU-Gesetze einfach erklärt (wie für eine Schulklasse)

> 🌐 **Sprache / Language:** **Deutsch** · [English](../en/handbook/01-introduction-and-eu-laws-explained.md)  
> **Co-Autoren:** Wolfgang Preier & Antigravity (Google DeepMind AI Assistant) · **Lizenz:** Apache License 2.0

---

## 1. Worum geht es bei CRADiPa überhaupt?

Stell dir vor, du betreibst einen kleinen Online-Shop für Computer-Zubehör – zum Beispiel mit drei Mitarbeitenden in Österreich oder Deutschland. Du verkaufst WLAN-Router, kabellose Mäuse, USB-Kabel, Festplatten, Monitore und Smart-Home-Steckdosen. Bisher lief das einfach: Produkt beim Großhändler einkaufen, Foto und Preis in den Webshop stellen, bei Bestellung in einen Karton packen, Paketmarke drauf, fertig.

**Zwischen Ende 2024 und Ende 2027 hat die Europäische Union diese Spielregeln komplett umgekrempelt.** Plötzlich reichen Preis und Foto nicht mehr aus. Für **ein einziges Produkt** (z. B. eine kabellose Maus oder einen WLAN-Router) musst du **gleichzeitig vier bis sechs verschiedene EU-Gesetze** einhalten – und zwar nicht nur beim Produkt selbst, sondern auch bei der **Software darin**, beim **Akku**, beim **Versandkarton** und auf der **Webseite deines Shops**, noch **bevor** der Kunde auf „Kaufen" klickt!

Große Konzerne wie Amazon, Siemens oder MediaMarkt stellen dafür eigene Rechts- und IT-Abteilungen ein. Ein kleiner Webshop kann das weder bezahlen noch selbst in seine Warenwirtschaft einprogrammieren.

**Genau hier setzt CRADiPa an:**  
CRADiPa ist ein freies Open-Source-Softwarepaket (Apache 2.0), das wie ein **intelligenter Compliance-Beifahrer** neben dem bestehenden Webshop und der Warenwirtschaft läuft. Es sammelt, prüft, berechnet und veröffentlicht alle gesetzlich nötigen Nachweise – **und behält dabei alle Geschäftsgeheimnisse des Händlers (Einkaufspreise, Lieferanten, Kundendaten, vertrauliche Software-Stücklisten) sicher im eigenen Haus**.

---

## 2. Die EU-Gesetze im Alltagstest – einfach erklärt

### 2.1 CRA – Cyber Resilience Act (Verordnung (EU) 2024/2847)
> **Schulklassen-Analogie: Die „Lebensmittel-Zutatenliste + Rückruf-Ampel" für alles, worin ein Computerchip steckt.**

Wenn du im Supermarkt Kekse kaufst, steht hinten exakt drauf, welche Zutaten drin sind (Mehl, Nüsse, Milch), wie lange sie haltbar sind und wer sie hergestellt hat. Wenn sich herausstellt, dass eine Charge Nüsse verdorben ist, ruft der Hersteller genau diese Charge zurück.

Genau dasselbe verlangt der **EU Cyber Resilience Act (CRA)** ab jetzt für alle Produkte mit digitalen Elementen – also nicht nur Handys und Laptops, sondern auch **WLAN-Router, Überwachungskameras, smarte Türschlösser, SSD-Festplatten mit Firmware, Bluetooth-Mäuse und Drucker**:
1. **Zutatenliste der Software (SBOM – Software Bill of Materials):** Welche Software-Bausteine stecken in dem Gerät? (Format: *CycloneDX 1.6+* oder *SPDX 3.0.1*).
2. **Allergie-Entwarnung (VEX / CSAF):** Wenn irgendwo auf der Welt eine neue Sicherheitslücke (CVE) in einem Baustein entdeckt wird, muss maschinenlesbar erklärt werden: *„Betrifft dieses Produkt die Lücke wirklich – oder ist sie hier gar nicht ausnutzbar?"*
3. **Mindesthaltbarkeitsdatum für Sicherheit (Support-Zeitraum):** Der Hersteller muss klar angeben, bis zu welchem Datum kostenlose Sicherheits-Updates geliefert werden.
4. **24-Stunden-Notruf (ENISA Single Reporting Platform):** Seit dem **11. September 2026** müssen aktiv ausgenutzte Sicherheitslücken binnen **24 Stunden** (Frühwarnung) und **72 Stunden** (Detailmeldung) an die EU-Cybersicherheitsbehörde ENISA gemeldet werden!
5. **Vollanwendung ab 11. Dezember 2027:** Ab diesem Tag dürfen digitale Produkte ohne CRA-Konformität und CE-Kennzeichnung nicht mehr in der EU verkauft werden.

**Die gefährliche Falle für kleine Webshops:**
- **Gefahr 1 – Versteckte Risikoklassen (Annex III Class I):** Ein normaler WLAN-Router (wie die *AVM FRITZ!Box 7690*), ein verwalteter Netzwerk-Switch (*TP-Link TL-SG108E*), eine Sicherheitskamera (*TP-Link Tapo C200*) oder ein smartes Türschloss (*Nuki Smart Lock 4.0 Pro*) sind im CRA **keine normalen Produkte**, sondern **„Wichtige Produkte Klasse I"** mit deutlich strengeren Prüfregeln! In unserem echten 20-Produkte-Test fielen **20 %** der ganz normalen IT-Bestseller in diese verschärfte Klasse.
- **Gefahr 2 – Die Eigenmarken-Falle (CRA Art. 21):** Kauft ein kleiner Shop ein günstiges USB-C-Dock oder eine Smart-Home-Steckdose in Asien und druckt sein eigenes Shop-Logo darauf, **wird der Shop rechtlich zum Hersteller** – mit voller SBOM-, Update- und 24h-Meldepflicht!

---

### 2.2 Digitaler Produktpass – DPP (ESPR, EU 2024/1781) & Batterieverordnung (EU 2023/1542)
> **Schulklassen-Analogie: Der digitale Reisepass mit QR-Code für jedes Produkt.**

Jeder Mensch hat einen Reisepass, in dem Herkunft, Identität und Gültigkeit fälschungssicher stehen. Künftig bekommt jedes relevante Produkt in der EU genau so einen **Digitalen Produktpass (DPP)**:
- Auf dem Produkt oder der Verpackung klebt ein **QR-Code** (nach dem Standard **GS1 Digital Link** und **EN 18220**).
- Scannt ein Kunde, ein Zollbeamter oder ein Recyclingbetrieb diesen QR-Code, landet er auf den offiziellen Produktdaten: Woraus besteht das Gerät? Wie gut lässt es sich reparieren? Wie lange gibt es Ersatzteile? Wo liegen die Prüfzeugnisse?
- **Wichtig für Online-Shops (Fernabsatzregel ESPR Art. 36):** Im Internet kann niemand einen Karton in die Hand nehmen und einen QR-Code abfotografieren! Deshalb muss der Webshop den **Zugang zum Digitalen Produktpass direkt auf der Produktseite anzeigen**, noch vor dem Kauf.
- **Das EU DPP Registry** (das zentrale europäische Register, in dem Zoll und Behörden die Passnummern prüfen) ist bereits **seit 20. Juli 2026 in Betrieb**.
- **Erster harter Stichtag: 18. Februar 2027 (Batterieverordnung):**
  1. Große Batterien (E-Auto, E-Bike/LMT, Industriebatterien > 2 kWh) brauchen ab dem **18.02.2027** zwingend einen **Batterie-DPP**. *(In unserem 20-Produkte-Test liegt z. B. die EcoFlow DELTA 2 mit 1.024 Wh solo knapp darunter – mit Zusatzakku aber über 2 kWh und damit in der Pflicht!)*
  2. **Artikel 11 (Austauschbarkeit tragbarer Akkus):** Ebenfalls ab dem **18.02.2027** müssen tragbare Geräte-Akkus für Endnutzer **leicht entnehm- und austauschbar** sein. Das trifft Mainstream-Produkte wie kabellose Mäuse (*Logitech MX Master 3S*), Tastaturen (*Logitech MX Keys S*) und Kopfhörer (*Sony WH-1000XM5*) unmittelbar!

---

### 2.3 PPWR – EU-Verpackungsverordnung (Verordnung (EU) 2025/40)
> **Schulklassen-Analogie: Warum du eine Armbanduhr nicht in einem Schuhkarton voller Luftpolsterfolie verschicken darfst – und warum jedes EU-Land eigene Mülltonnen-Regeln hat.**

Die **PPWR** gilt als direktes EU-Gesetz bereits **seit 12. August 2026**. Für Online-Shops hat sie drei massive Folgen:
1. **Verpackungsminimierung (Art. 10, seit Aug 2026) & 50-%-Leervolumen-Limit (Art. 24, verbindlich ab 2030):**  
   Verschickst du eine kleine SSD-Festplatte (z. B. *Samsung 990 PRO*, Schachtel `14,5 × 9,8 × 2,2 cm`) in einem normalen kleinen Versandkarton (`25 × 17,5 × 10 cm`), dann sind **über 92 % des Kartons leer**! Und der Clou im Gesetz: **Knüllpapier, Luftpolster und Schaumstoff-Chips zählen rechtlich als leere Luft!** Du kannst das Leervolumen also *nicht* durch mehr Stopfmaterial schönrechnen, sondern brauchst passende Kartons oder Versandtaschen.
2. **Material-Nachweise & EU-Konformitätserklärung (DoC):**  
   Für Verpackungen muss nachvollziehbar sein, aus welchen Materialfraktionen (`PAP 20` Wellpappe, `PAP 21` Karton, `LDPE 04` Folie, `PS 06` Styropor) und wie vielen Gramm sie bestehen.
3. **27 verschiedene nationale EPR-Müll-Register (kein einheitliches EU-Register!):**  
   Sobald ein österreichischer oder deutscher Webshop ein Paket nach Frankreich, Italien, Polen oder Spanien schickt, gilt er in diesem Land als „Verpackungs-Inverkehrbringer" und muss die genauen Gramm-Mengen pro Material an nationale Stellen melden:
   - **Deutschland:** LUCID (ZSVR) + Duales System
   - **Österreich:** ARA u. a. Sammel- & Verwertungssysteme
   - **Frankreich:** CITEO + Pflicht zum **Triman-Logo & Info-tri** Sortierhinweis (AGEC-Gesetz)
   - **Italien:** CONAI + digitale oder gedruckte Umweltkennzeichnung (*Etichettatura ambientale*, z. B. `PAP 20 – Raccolta Carta`)
   - **Polen:** BDO-Register (Marktplätze sperren Shops ohne BDO-Nummer!)
   - sowie **Spanien** (Ecoembes), **Niederlande** (Verpact), **Belgien** (Fost Plus), **Schweden**, **Dänemark**, **Griechenland**.

---

### 2.4 GPSR – Allgemeine Produktsicherheitsverordnung (EU 2023/988)
> **Schulklassen-Analogie: Das „Impressum" direkt auf jeder Produktseite.**

Seit dem **13. Dezember 2024** muss auf jeder Online-Produktseite stehen: Wer hat das Produkt hergestellt (Name, Postadresse, E-Mail/URL)? Und wenn der Hersteller außerhalb der EU sitzt (z. B. China, USA, Taiwan, Südkorea, Japan, Großbritannien – in unserem 20-Produkte-Test waren das **50 % aller Produkte!**), wer ist die **EU-verantwortliche Person**? Plus alle Sicherheits- und Warnhinweise.

---

### 2.5 Weitere 2026/2027-EU-Pflichten im `CCE v0.2` (von EmpCo bis MaschinenVO & AI Act)
> **Schulklassen-Analogie: Die zusätzlichen Beipackzettel, die 2026 und 2027 für moderne Elektronik dazukommen.**

Ab `CRADiPa v0.13.0` (`CCE v0.2` und Regelwerk `eu-core-2026.12.2`) prüft CRADiPa zusätzlich die sieben angrenzenden EU-Rechtsakte, die kleine Elektronik-Shops in 2026/2027 direkt betreffen:
1. **EmpCo (EU 2024/825, seit 27.09.2026) & Recht auf Reparatur / R2R (EU 2024/1799, seit 31.07.2026):** Keine unbewiesenen „Grün/Klimaneutral"-Werbeversprechen, klare Anzeige der Software-Update-Dauer sowie Link zum Reparatur-Informationsformular (`EMPCO-01`, `EMPCO-02`).
2. **EU Data Act (EU 2023/2854, Art. 3 Abs. 1 seit 12.09.2026):** Vernetzte IoT-Geräte (Smart-Plugs, Kameras, Router) müssen schon vor dem Kauf informieren, welche Nutzungsdaten anfallen und wie der Kunde darauf zugreift (`DATA-ACT-01`).
3. **Neue Produkthaftungsrichtlinie – PLD (EU 2024/2853, Umsetzung 09.12.2026):** Software und KI-Updates gelten ausdrücklich als Produkt – fehlende Nachweise führen zur Beweislastumkehr. Deshalb speichert CRADiPa menschliche Freigaben (`human_approval`) und 10-Jahres-Archive (`cradipa-edge backup` mit `SHA256SUMS.txt`).
4. **EU-Maschinenverordnung (EU 2023/1230, ab 20.01.2027):** Vernetzte Maschinen (z. B. Mähroboter, 3D-Drucker, smarte Werkzeuge) brauchen CE-Nachweis und digitale Betriebsanleitung (`MACH-2027-01`).
5. **BatterieVO Lieferketten-Due-Diligence (Art. 48 / Omnibus IV EU 2025/1561, ab 18.08.2027):** Dokumentierte Sorgfaltspflicht für relevante Batterie-Lieferketten (`BAT-2027-DD-01`).
6. **EU AI Act als Produktmerkmal (EU 2024/1689, 2026–2028):** Transparenzpflicht für KI-Interaktion (Art. 50) und Stichtags-Prüfung für Hochrisiko-KI (Anhang III ab 02.12.2027, Anhang I ab 02.08.2028, `AI-ACT-01`).
7. **RED Delegated Act (EU 2022/30 / EN 18031):** Cybersicherheits-Übergangsbrücke für Funk-/WLAN-/Bluetooth-Geräte bis zur CRA-Vollanwendung am 11.12.2027 (`RED-DA-01`).

---

## 3. Ein konkretes Beispiel aus der Praxis: Wie CRADiPa alles vereint

Nehmen wir aus unserem echten 20-Produkte-Benchmark die **Logitech MX Master 3S** (EAN `5099206103726`) und die **AVM FRITZ!Box 7690** (EAN `4023125030574`):

```mermaid
flowchart LR
    SKU["Artikel im Webshop<br/>z. B. AVM FRITZ!Box 7690<br/>EAN 4023125030574"]
    Edge["CRADiPa Edge (läuft lokal!)<br/>1. Prüft EAN-Prüfziffer<br/>2. Prüft EU-Regeln (CRA/DPP/PPWR/GPSR)<br/>3. Berechnet Karton-Leervolumen & EPR<br/>4. Erzeugt signiertes Attestat (ohne Geschäftsgeheimnisse)"]
    Shop["Webshop-Produktseite<br/>&lt;cradipa-passport&gt;<br/>Zeigt QR-Code, CE, CRA-Klasse,<br/>Entsorgung DE/AT/FR/IT & GPSR"]
    Pack["Packtisch & Buchhaltung<br/>• Karton-Empfehlung (≤ 50 % Luft)<br/>• EPR-Gramm-Summen je EU-Land"]

    SKU --> Edge
    Edge --> Shop
    Edge --> Pack
```

1. **Ohne CRADiPa:** Der Händler muss für jedes Produkt einzeln recherchieren, ob es unter CRA Annex III fällt, ob ein Akku nach Art. 11 kritisch ist, wer der EU-Verantwortliche ist, wie viel Leervolumen der Versandkarton hat und welche Sortierhinweise Kunden in Frankreich oder Italien sehen müssen.
2. **Mit CRADiPa:** Der Händler importiert seine Artikel per CSV oder Shop-Adapter in seinen lokalen `cradipa-edge`. CRADiPa prüft automatisch alle Gesetze in einem einzigen Datenmodell (*CRADiPa Compliance Envelope*), meldet fehlende Nachweise per Ampel (`Grün` / `Gelb` / `Rot`), berechnet Karton-Leervolumen & EPR-Massen lokal und zeigt dem Kunden im Shop alle Pflichtinfos über ein einziges barrierefreies Element `<cradipa-passport>` an.

---

## 4. Zwei konkrete Rechenbeispiele „an der Tafel"

### Rechenbeispiel A: Wie entlarvt CRADiPa eine falsche EAN-Strichcode-Nummer?
Jede 13-stellige europäische Artikelnummer (EAN / GTIN-13) trägt ganz rechts eine mathematische Prüfziffer. Schauen wir uns die echte **AVM FRITZ!Box 7690** (`4023125030574`) an:
1. Wir nehmen die ersten 12 Ziffern: `4, 0, 2, 3, 1, 2, 5, 0, 3, 0, 5, 7`.
2. Von rechts nach links multiplizieren wir abwechselnd mit **3** und **1**:
   - $7 \times 3 + 5 \times 1 + 0 \times 3 + 3 \times 1 + 0 \times 3 + 5 \times 1 + 2 \times 3 + 1 \times 1 + 3 \times 3 + 2 \times 1 + 0 \times 3 + 4 \times 1$
   - $= 21 + 5 + 0 + 3 + 0 + 5 + 6 + 1 + 9 + 2 + 0 + 4 = 56$.
3. Wie viel fehlt bis zum nächsten Zehner (60)? $60 - 56 = \mathbf{4}$.
4. Die 13. Ziffer ist tatsächlich **`4`** -> **Gültig!**  
*(In unserem eigenen 20-Produkte-Test meldete `cradipa-schema` bei der Samsung T7 Shield sofort einen Fehler, weil eine aus dem Netz übernommene Nummer auf `2` statt `1` endete – protokolliert als `ERR-0002`!)*

### Rechenbeispiel B: Warum eine kleine SSD im Standardkarton das EU-Verpackungsgesetz verletzt
Nehmen wir die echte **Samsung SSD 990 PRO 2TB** (EAN `8806094215038`):
- **Verkaufsverpackung:** $145 \text{ mm} \times 98 \text{ mm} \times 22 \text{ mm} = \mathbf{312{,}62\text{ cm}^3}$.
- **Versand im kleinen Standardkarton (`BOX-S`):** $250 \text{ mm} \times 175 \text{ mm} \times 100 \text{ mm} = \mathbf{4.375{,}00\text{ cm}^3}$.
- **Leervolumen-Quote nach PPWR Art. 24:**
  $$\frac{4.375{,}00 - 312{,}62}{4.375{,}00} \times 100\,\% = \mathbf{92{,}85\,\%\text{ leere Luft!}}$$
- **Erlaubt (PPWR Art. 24):** Maximal **50,0 %** – und Knüllpapier/Luftpolster helfen **nicht**, weil sie rechtlich als Luft zählen!
- **Lösung von `cradipa-ppwr`:** Der Karton-Optimierer empfiehlt für den Packtisch sofort eine flache **Karton-Versandtasche (`MAILER-S`)** – halbiert das Kartongewicht (von 110 g auf 55 g), spart Porto und schützt die Umwelt.

---

## 5. Wer hat welche Rolle? (Einfache Entscheidungshilfe für Shopbetreiber)

| Frage an den Webshop-Betreiber | Rechtliche Rolle | Was bedeutet das praktisch? |
| :--- | :--- | :--- |
| „Ich kaufe Markenware (z. B. AVM, Noctua) bei einem Großhändler **innerhalb** der EU ein und verkaufe sie unverändert weiter." | **Händler (Distributor)** | Sorgfaltspflicht (CE, Herstellerkontakt, DPP-Link im Shop anzeigen) + volle PPWR/EPR-Pflicht für den eigenen **Versandkarton**. |
| „Ich bestelle Ware direkt in **China, Taiwan, USA oder Großbritannien** und bringe sie erstmals in die EU." | **Einführer (Importer)** | Strenge Prüfpflicht (CE, techn. Doku/SBOM-Fähigkeit, EU-Register), **eigenen Namen & Adresse** als EU-Verantwortlicher angeben, 10 Jahre Aufbewahrung + PPWR/EPR für Verkaufs- & Versandverpackung. |
| „Ich lasse Elektronik im Ausland fertigen und klebe **mein eigenes Shop-Logo** drauf oder installiere eigene Firmware." | **Quasi-Hersteller (CRA Art. 21)** | **Volle Herstellerpflicht:** Eigene Konformitätsbewertung, CycloneDX-SBOM, VEX, Support-Zeitraum, 24h-ENISA-Meldepflicht & eigener DPP-Eintrag! |
