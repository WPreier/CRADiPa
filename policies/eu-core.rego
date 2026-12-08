# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Wolfgang Preier & Antigravity (AI Co-Author)
# Co-Autoren: Wolfgang Preier & Antigravity (Google DeepMind AI Assistant)
#
# Lizenziert unter der Apache License, Version 2.0 (siehe LICENSE).
#
# Versioniertes EU-Basis-Regelpaket (eu-core-2026.12) für CRA, BatterieVO (Feb 2027),
# ESPR/DPP, PPWR (DE/AT/FR/IT) und GPSR.

package cradipa.eu.core

import rego.v1

eu_eea_countries := {
	"AT", "BE", "BG", "HR", "CY", "CZ", "DK", "EE", "FI", "FR",
	"DE", "GR", "HU", "IE", "IT", "LV", "LT", "LU", "MT", "NL",
	"PL", "PT", "RO", "SK", "SI", "ES", "SE", "IS", "LI", "NO",
}

# GPSR-001 / CRA Art. 19: Nicht-EU-Hersteller ohne EU-verantwortliche Person
findings contains {
	"rule_id": "GPSR-001",
	"regulation": "GPSR/CRA",
	"severity": "red",
	"message": "Nicht-EU-Hersteller ohne hinterlegte EU-verantwortliche Person (Pflichtangabe auf Produktdetailseite nach GPSR Art. 19).",
} if {
	not input.envelope.economic_operators.manufacturer.country_iso2 in eu_eea_countries
	input.envelope.economic_operators.eu_responsible_person == null
}

# CRA-001: Aktiv ausgenutzte Schwachstellen (KEV / ENISA SRP Meldepflicht seit 11.09.2026)
findings contains {
	"rule_id": "CRA-001",
	"regulation": "CRA",
	"severity": "red",
	"message": "Aktive ausgenutzte Schwachstelle (KEV > 0) erkannt: Verkauf prüfen, Hersteller kontaktieren bzw. ENISA-SRP-Meldung (24h/72h) einleiten.",
} if {
	input.envelope.cra_digital_security.applicable == true
	input.envelope.cra_digital_security.vex_status.active_exploited_cves > 0
}

# CRA-002: Annex III Class I Warnhinweis (Router, Switch, Kamera, Smart-Lock)
findings contains {
	"rule_id": "CRA-002",
	"regulation": "CRA",
	"severity": "yellow",
	"message": "CRA Annex III Class I (Important Product): Verschärfte Konformitätsbewertung (harmonisierte Norm oder benannte Stelle) vor 11.12.2027 verifizieren.",
} if {
	input.envelope.cra_digital_security.applicable == true
	input.envelope.cra_digital_security.category == "important_class_1"
}

# CRA-003: Eigenmarke / Quasi-Hersteller (CRA Art. 21) ohne SBOM-Commitment
findings contains {
	"rule_id": "CRA-003",
	"regulation": "CRA",
	"severity": "red",
	"message": "Eigenmarke (Quasi-Hersteller nach CRA Art. 21) benötigt CycloneDX/SPDX SBOM-Commitment und definiertes Support-Ende.",
} if {
	input.envelope.cra_digital_security.applicable == true
	input.envelope.product_identity.shop_role == "manufacturer_own_brand"
	input.envelope.cra_digital_security.sbom_commitment == null
}

# CRA-004: Fehlende CE-Kennzeichnung bei CRA-Produkt
findings contains {
	"rule_id": "CRA-004",
	"regulation": "CRA",
	"severity": "red",
	"message": "CRA-pflichtiges Produkt hat keine bestätigte CE-Kennzeichnung.",
} if {
	input.envelope.cra_digital_security.applicable == true
	input.envelope.cra_digital_security.ce_marked != true
}

# BAT-2027-01: Batterieverordnung (EU 2023/1542) Art. 11 Austauschbarkeit ab 18.02.2027
findings contains {
	"rule_id": "BAT-2027-01",
	"regulation": "BATTERY",
	"severity": "yellow",
	"message": "EU-BatterieVO Art. 11 (Stichtag 18.02.2027): Tragbare Batterie nicht als leicht entnehmbar markiert – Hersteller-Nachweis bzw. Ausnahme prüfen.",
} if {
	input.envelope.dpp_physical_circularity.battery_regulation.contains_battery == true
	input.envelope.dpp_physical_circularity.battery_regulation.battery_type == "portable"
	input.envelope.dpp_physical_circularity.battery_regulation.user_replaceable_art11 == false
}

# BAT-2027-02: Batterie-DPP Pflicht ab 18.02.2027 ohne hinterlegten Pass-Link
findings contains {
	"rule_id": "BAT-2027-02",
	"regulation": "DPP/BATTERY",
	"severity": "yellow",
	"message": "Batterie-DPP-Pflichtbereich erkannt, aber noch keine battery_passport_uri / EU-DPP-Registry-UID hinterlegt.",
} if {
	input.envelope.dpp_physical_circularity.espr_scope == "battery_mandatory_2027_02"
	input.envelope.dpp_physical_circularity.battery_regulation.battery_passport_uri == null
}

# PPWR-001: Fehlende Verkaufsverpackungs-Materialdaten für EPR & Art. 10
findings contains {
	"rule_id": "PPWR-001",
	"regulation": "PPWR/EPR",
	"severity": "yellow",
	"message": "Keine Verkaufsverpackungs-Materialien/Gewichte gepflegt – EPR-Meldung (LUCID/ARA/CITEO/CONAI) unvollständig.",
} if {
	count(input.envelope.ppwr_packaging.sales_packaging_components) == 0
}

# PPWR-FR-01: Frankreich AGEC / Triman / Info-tri Sortierhinweis
findings contains {
	"rule_id": "PPWR-FR-01",
	"regulation": "PPWR/FR-AGEC",
	"severity": "yellow",
	"message": "Zielland FR aktiv: Französischer Sortierhinweis (Triman / Info-tri) fehlt in ppwr_packaging.sorting_labels['FR'].",
} if {
	"FR" in input.context.target_countries
	not object.get(input.envelope.ppwr_packaging.sorting_labels, "FR", "") != ""
}

# PPWR-IT-01: Italien Etichettatura ambientale (CONAI digital)
findings contains {
	"rule_id": "PPWR-IT-01",
	"regulation": "PPWR/IT-CONAI",
	"severity": "yellow",
	"message": "Zielland IT aktiv: Italienische digitale Umweltkennzeichnung (Materialcode + Entsorgung) fehlt in ppwr_packaging.sorting_labels['IT'].",
} if {
	"IT" in input.context.target_countries
	not object.get(input.envelope.ppwr_packaging.sorting_labels, "IT", "") != ""
}

# TRUST-001: Ungeprüfter Entwurf (Tier 0) darf niemals GRÜN sein (Risiko R-07)
findings contains {
	"rule_id": "TRUST-001",
	"regulation": "TRUST",
	"severity": "yellow",
	"message": "Ungeprüfter Entwurf (Tier 0 / KI-Vorlage): Menschliche Prüfung und Freigabe durch den Shopbetreiber erforderlich.",
} if {
	input.envelope.trust_and_proofs.trust_tier == "tier_0_unverified_draft"
}
