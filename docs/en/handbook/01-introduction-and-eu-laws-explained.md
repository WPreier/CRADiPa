<!--
SPDX-License-Identifier: Apache-2.0
Copyright 2026 Wolfgang Preier & Antigravity (AI Co-Author)
License: Apache License, Version 2.0 (see LICENSE)
Co-Authors: Wolfgang Preier & Antigravity (Google DeepMind AI Assistant)
-->

# 01 – Introduction & EU Laws Explained Simply (Classroom-Style)

> 🌐 **Language / Sprache:** [Deutsch](../../handbook/01-einfuehrung-und-gesetze-einfach-erklaert.md) · **English**  
> **Co-Authors:** Wolfgang Preier & Antigravity (Google DeepMind AI Assistant) · **License:** Apache License 2.0

---

## 1. What Is CRADiPa All About?

Imagine running a small online shop for computer accessories — say, with three employees in Austria or Germany. You sell Wi-Fi routers, wireless mice, USB cables, hard drives, monitors, and smart-home plugs. Until recently, business was simple: buy a product from a wholesaler, put a photo and price in your online shop, pack it in a cardboard box when ordered, stick a shipping label on it, done.

**Between late 2024 and late 2027, the European Union completely rewrote these rules.** Suddenly, a price and photo are no longer enough. For **a single product** (e.g., a wireless mouse or a Wi-Fi router), you must comply with **four to six different EU laws simultaneously** — not only for the product itself, but also for the **software inside it**, its **battery**, the **shipping carton**, and your **shop's web page**, even **before** the customer clicks "Buy"!

Large corporations like Amazon, Siemens, or MediaMarkt hire dedicated legal and IT departments for this. A small online shop can neither afford that nor code it into its ERP system on its own.

**That is exactly where CRADiPa comes in:**  
CRADiPa is a free open-source software suite (Apache 2.0) that runs as an **intelligent compliance co-pilot** alongside your existing online shop and ERP system. It collects, verifies, calculates, and publishes all legally required evidence — **while keeping all of the merchant's trade secrets (purchase prices, suppliers, customer data, confidential software bills of materials) safely inside their own premises**.

---

## 2. The EU Laws in Everyday Practice – Explained Simply

### 2.1 CRA – Cyber Resilience Act (Regulation (EU) 2024/2847)
> **Classroom Analogy: The "food ingredient list + recall traffic light" for everything with a computer chip inside.**

When you buy biscuits at the supermarket, the back lists the exact ingredients (flour, nuts, milk), the best-before date, and who made them. If a batch of nuts turns out to be spoiled, the manufacturer recalls that exact batch.

The **EU Cyber Resilience Act (CRA)** now requires the exact same thing for all products with digital elements — not just phones and laptops, but also **Wi-Fi routers, security cameras, smart door locks, SSD drives with firmware, Bluetooth mice, and printers**:
1. **Software Ingredient List (SBOM – Software Bill of Materials):** Which software building blocks are inside the device? (Format: *CycloneDX 1.6+* or *SPDX 3.0.1*).
2. **Allergy All-Clear (VEX / CSAF):** When a new security vulnerability (CVE) is discovered somewhere in the world in a component, a machine-readable statement must clarify: *"Does this vulnerability actually affect this product — or is it not exploitable here?"*
3. **Security Best-Before Date (Support Period):** The manufacturer must clearly state until which date free security updates will be delivered.
4. **24-Hour Emergency Call (ENISA Single Reporting Platform):** Since **11 September 2026**, actively exploited vulnerabilities must be reported to the EU cybersecurity agency ENISA within **24 hours** (early warning) and **72 hours** (detailed notification)!
5. **Full Application from 11 December 2027:** From that date onwards, digital products without CRA conformity and CE marking may no longer be sold in the EU.

**The Dangerous Trap for Small Online Shops:**
- **Danger 1 – Hidden Risk Classes (Annex III Class I):** An ordinary Wi-Fi router (such as the *AVM FRITZ!Box 7690*), a managed network switch (*TP-Link TL-SG108E*), a security camera (*TP-Link Tapo C200*), or a smart door lock (*Nuki Smart Lock 4.0 Pro*) are **not normal products** under the CRA, but **"Important Products Class I"** subject to significantly stricter conformity rules! In our real 20-product test, **20%** of completely ordinary IT bestsellers fell into this stricter class.
- **Danger 2 – The Private-Label Trap (CRA Art. 21):** If a small shop buys an affordable USB-C dock or smart-home plug in Asia and prints its own shop logo on it, **the shop legally becomes the manufacturer** — with full SBOM, update, and 24-hour reporting obligations!

---

### 2.2 Digital Product Passport – DPP (ESPR, EU 2024/1781) & Battery Regulation (EU 2023/1542)
> **Classroom Analogy: The digital passport with a QR code for every product.**

Every person has a passport recording origin, identity, and validity in a tamper-proof way. In the future, every relevant product in the EU gets just such a **Digital Product Passport (DPP)**:
- A **QR code** (following the **GS1 Digital Link** and **EN 18220** standards) is affixed to the product or its packaging.
- When a customer, customs officer, or recycler scans this QR code, they reach the official product data: What is the device made of? How easily can it be repaired? How long are spare parts available? Where are the test certificates?
- **Crucial for Online Shops (Distance-Selling Rule, ESPR Art. 36):** On the internet, nobody can pick up a box and scan a QR code! Therefore, the online shop must display **access to the Digital Product Passport directly on the product page** before purchase.
- **The EU DPP Registry** (the central European registry where customs and authorities verify passport IDs) has already been **operational since 20 July 2026**.
- **First Hard Deadline: 18 February 2027 (Battery Regulation):**
  1. Large batteries (EV, e-bike/LMT, industrial batteries > 2 kWh) mandatorily require a **Battery DPP** from **18 February 2027**. *(In our 20-product test, for example, the EcoFlow DELTA 2 at 1,024 Wh sits just below on its own — but with its expansion battery it exceeds 2 kWh and becomes mandatory!)*
  2. **Article 11 (Removability & Replaceability of Portable Batteries):** Also from **18 February 2027**, portable appliance batteries must be **readily removable and replaceable** by end-users. This directly affects mainstream products such as wireless mice (*Logitech MX Master 3S*), keyboards (*Logitech MX Keys S*), and headphones (*Sony WH-1000XM5*)!

---

### 2.3 PPWR – EU Packaging and Packaging Waste Regulation (Regulation (EU) 2025/40)
> **Classroom Analogy: Why you cannot ship a wristwatch in a shoebox full of bubble wrap — and why every EU country has its own recycling-bin rules.**

The **PPWR** has already applied directly as EU law **since 12 August 2026**. For online shops, it has three massive consequences:
1. **Packaging Minimisation (Art. 10, since Aug 2026) & 50% Empty-Space Limit (Art. 24, binding from 2030):**  
   If you ship a small SSD drive (e.g., *Samsung 990 PRO*, retail box `14.5 × 9.8 × 2.2 cm`) inside an ordinary small shipping carton (`25 × 17.5 × 10 cm`), **over 92% of the carton is empty**! And the twist in the law: **crumpled paper, air pillows, and foam peanuts legally count as empty air!** So you *cannot* hide empty space with extra filler material — you need properly sized cartons or cardboard mailers.
2. **Material Evidence & EU Declaration of Conformity (DoC):**  
   Packaging must be traceable by material fractions (`PAP 20` corrugated board, `PAP 21` paperboard, `LDPE 04` film, `PS 06` polystyrene) and exact gram weights.
3. **27 Different National EPR Packaging Registries (No Single EU Registry!):**  
   As soon as an Austrian or German online shop ships a parcel to France, Italy, Poland, or Spain, it counts as a "packaging producer" in that country and must report exact gram quantities per material to national bodies:
   - **Germany:** LUCID (ZSVR) + Dual System
   - **Austria:** ARA and other collection & recovery systems
   - **France:** CITEO + mandatory **Triman logo & Info-tri** sorting label (AGEC law)
   - **Italy:** CONAI + digital or printed environmental labelling (*Etichettatura ambientale*, e.g. `PAP 20 – Raccolta Carta`)
   - **Poland:** BDO Registry (marketplaces suspend shops without a BDO number!)
   - plus **Spain** (Ecoembes), **Netherlands** (Verpact), **Belgium** (Fost Plus), **Sweden**, **Denmark**, **Greece**.

---

### 2.4 GPSR – General Product Safety Regulation (EU 2023/988)
> **Classroom Analogy: The legal "imprint" directly on every product page.**

Since **13 December 2024**, every online product page must state: Who manufactured the product (name, postal address, e-mail/URL)? And if the manufacturer is located outside the EU (e.g., China, USA, Taiwan, South Korea, Japan, UK — in our 20-product test that was **50% of all products!**), who is the **EU Responsible Person**? Plus all safety and warning notices.

---

### 2.5 Additional 2026/2027 EU Obligations in `CCE v0.2` (from EmpCo to Machinery Reg & AI Act)
> **Classroom Analogy: The additional package leaflets arriving in 2026 and 2027 for modern electronics.**

Starting with `CRADiPa v0.13.0` (`CCE v0.2` and policy pack `eu-core-2026.12.2`), CRADiPa additionally checks the seven adjacent EU legal acts directly affecting small electronics shops in 2026/2027:
1. **EmpCo (EU 2024/825, since 27 September 2026) & Right to Repair / R2R (EU 2024/1799, since 31 July 2026):** No unsubstantiated "green/climate-neutral" marketing claims, clear display of the software update period, and link to the European Repair Information Form (`EMPCO-01`, `EMPCO-02`).
2. **EU Data Act (EU 2023/2854, Art. 3(1) since 12 September 2026):** Connected IoT devices (smart plugs, cameras, routers) must inform customers prior to purchase what usage data is generated and how they can access it (`DATA-ACT-01`).
3. **New Product Liability Directive – PLD (EU 2024/2853, transposition 9 December 2026):** Software and AI updates explicitly count as products — missing evidence triggers a reversal of the burden of proof. That is why CRADiPa stores human approvals (`human_approval`) and 10-year archives (`cradipa-edge backup` with `SHA256SUMS.txt`).
4. **EU Machinery Regulation (EU 2023/1230, from 20 January 2027):** Connected machinery (e.g., robotic mowers, 3D printers, smart power tools) requires CE proof and digital operating instructions (`MACH-2027-01`).
5. **Battery Regulation Supply-Chain Due Diligence (Art. 48 / Omnibus IV EU 2025/1561, from 18 August 2027):** Documented due diligence for applicable battery supply chains (`BAT-2027-DD-01`).
6. **EU AI Act as a Product Characteristic (EU 2024/1689, 2026–2028):** Transparency obligation for AI interaction (Art. 50) and date-gated check for high-risk AI (Annex III from 2 December 2027, Annex I from 2 August 2028, `AI-ACT-01`).
7. **RED Delegated Act (EU 2022/30 / EN 18031):** Cybersecurity transition bridge for radio/Wi-Fi/Bluetooth devices until full CRA application on 11 December 2027 (`RED-DA-01`).

---

## 3. A Concrete Real-World Example: How CRADiPa Unifies Everything

Let us take the **Logitech MX Master 3S** (EAN `5099206103726`) and the **AVM FRITZ!Box 7690** (EAN `4023125030574`) from our real 20-product benchmark:

```mermaid
flowchart LR
    SKU["Item in Online Shop<br/>e.g. AVM FRITZ!Box 7690<br/>EAN 4023125030574"]
    Edge["CRADiPa Edge (runs locally!)<br/>1. Validates EAN check digit<br/>2. Evaluates EU rules (CRA/DPP/PPWR/GPSR)<br/>3. Computes carton empty space & EPR<br/>4. Generates signed attestation (zero trade secrets)"]
    Shop["Online Shop Product Page<br/>&lt;cradipa-passport&gt;<br/>Shows QR code, CE, CRA class,<br/>DE/AT/FR/IT disposal & GPSR"]
    Pack["Packing Bench & Accounting<br/>• Carton recommendation (≤ 50% air)<br/>• EPR gram totals per EU country"]

    SKU --> Edge
    Edge --> Shop
    Edge --> Pack
```

1. **Without CRADiPa:** For every single product, the merchant must manually research whether it falls under CRA Annex III, whether its battery is critical under Art. 11, who the EU Responsible Person is, how much empty space the shipping carton has, and which sorting notices customers in France or Italy must see.
2. **With CRADiPa:** The merchant imports their items via CSV or shop adapter into their local `cradipa-edge`. CRADiPa automatically evaluates all laws inside a single data model (*CRADiPa Compliance Envelope*), reports missing evidence via traffic light (`Green` / `Yellow` / `Red`), computes carton empty space & EPR masses locally, and displays all mandatory information to customers in the shop through one accessible `<cradipa-passport>` element.

---

## 4. Two Concrete "Blackboard" Calculation Examples

### Worked Example A: How Does CRADiPa Catch an Invalid EAN Barcode Number?
Every 13-digit European Article Number (EAN / GTIN-13) carries a mathematical check digit on the far right. Let us look at the real **AVM FRITZ!Box 7690** (`4023125030574`):
1. We take the first 12 digits: `4, 0, 2, 3, 1, 2, 5, 0, 3, 0, 5, 7`.
2. From right to left, we multiply alternately by **3** and **1**:
   - $7 \times 3 + 5 \times 1 + 0 \times 3 + 3 \times 1 + 0 \times 3 + 5 \times 1 + 2 \times 3 + 1 \times 1 + 3 \times 3 + 2 \times 1 + 0 \times 3 + 4 \times 1$
   - $= 21 + 5 + 0 + 3 + 0 + 5 + 6 + 1 + 9 + 2 + 0 + 4 = 56$.
3. How much is missing to reach the next multiple of ten (60)? $60 - 56 = \mathbf{4}$.
4. The 13th digit is indeed **`4`** -> **Valid!**  
*(In our own 20-product test, `cradipa-schema` immediately flagged an error on the Samsung T7 Shield because a number copied from the web ended in `2` instead of `1` — logged as `ERR-0002`!)*

### Worked Example B: Why a Small SSD in a Standard Carton Violates the EU Packaging Regulation
Let us take the real **Samsung SSD 990 PRO 2TB** (EAN `8806094215038`):
- **Sales Packaging:** $145 \text{ mm} \times 98 \text{ mm} \times 22 \text{ mm} = \mathbf{312.62\text{ cm}^3}$.
- **Shipping in a Small Standard Carton (`BOX-S`):** $250 \text{ mm} \times 175 \text{ mm} \times 100 \text{ mm} = \mathbf{4,375.00\text{ cm}^3}$.
- **Empty-Space Ratio under PPWR Art. 24:**
  $$\frac{4,375.00 - 312.62}{4,375.00} \times 100\,\% = \mathbf{92.85\,\%\text{ empty air!}}$$
- **Permitted (PPWR Art. 24):** Maximum **50.0%** — and crumpled paper/bubble wrap does **not** help because it legally counts as empty space!
- **Solution by `cradipa-ppwr`:** The carton optimiser immediately recommends a flat **cardboard mailer (`MAILER-S`)** for the packing bench — cutting cardboard weight in half (from 110 g to 55 g), saving postage, and protecting the environment.

---

## 5. Who Holds Which Legal Role? (Simple Decision Guide for Shop Operators)

| Question to the Online Shop Operator | Legal Role | What Does This Mean in Practice? |
| :--- | :--- | :--- |
| "I buy branded goods (e.g. AVM, Noctua) from a wholesaler **inside** the EU and resell them unchanged." | **Distributor** | Due diligence obligations (verify CE, manufacturer contact, display DPP link in shop) + full PPWR/EPR obligations for your own **shipping carton**. |
| "I order goods directly from **China, Taiwan, the USA, or the UK** and place them on the EU market for the first time." | **Importer** | Strict verification duty (CE, technical documentation/SBOM readiness, EU registry), state your **own name & address** as EU Responsible Person, 10-year retention + PPWR/EPR for both sales and shipping packaging. |
| "I have electronics manufactured abroad and put **my own shop logo** on them or install custom firmware." | **Quasi-Manufacturer (CRA Art. 21)** | **Full manufacturer obligations:** Own conformity assessment, CycloneDX SBOM, VEX, support period, 24h ENISA reporting duty & own DPP entry! |
