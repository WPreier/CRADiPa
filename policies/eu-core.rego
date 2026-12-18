# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Wolfgang Preier & Antigravity (AI Co-Author)
# Co-Autoren: Wolfgang Preier & Antigravity (Google DeepMind AI Assistant)
#
# Lizenziert unter der Apache License, Version 2.0 (siehe LICENSE).
#
# Versioniertes EU-Basis-Regelpaket (eu-core-2026.12.1) für CRA, BatterieVO (Feb 2027),
# ESPR/DPP, WEEE, PPWR (DE/AT/FR/IT/ES/NL/BE/PL/SE/DK/GR) und GPSR.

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

severity_on(date) := "red" if {
	input.context.evaluation_date >= date
} else := "yellow"

cra_classes := {
	"important_class_1": "Annex III Klasse I",
	"important_class_2": "Annex III Klasse II",
	"critical": "Annex IV kritisch",
}

# CRA-002: Prüfbedarf nach Risikokategorie
findings contains {
	"rule_id": "CRA-002",
	"regulation": "CRA",
	"severity": severity_on("2027-12-11"),
	"message": sprintf("CRA %s: Konformitätsbewertung prüfen.", [designation]),
} if {
	input.envelope.cra_digital_security.applicable == true
	designation := cra_classes[input.envelope.cra_digital_security.category]
}

own_brand_gap if {
	input.envelope.cra_digital_security.sbom_commitment == null
}

own_brand_gap if {
	end := input.envelope.cra_digital_security.support_period_end
	end == null
}

own_brand_gap if {
	input.envelope.cra_digital_security.support_period_end < input.context.evaluation_date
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
	own_brand_gap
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

# CCE v0.2: nur bei expliziter Anwendbarkeit auswerten.
findings contains {
	"rule_id": "MACH-2027-01",
	"regulation": "MACHINERY",
	"severity": severity_on("2027-01-20"),
	"message": "Digitale Betriebsanleitung und CE-Nachweis prüfen.",
} if {
	m := input.envelope.machinery_reg_2023_1230
	m.applicable == true
	some field in {"digital_manual_available", "ce_evidence_available"}
	object.get(m, field, false) != true
}

# BAT-2027-01: Batterieverordnung (EU 2023/1542) Art. 11 Austauschbarkeit ab 18.02.2027
findings contains {
	"rule_id": "BAT-2027-01",
	"regulation": "BATTERY",
	"severity": severity_on("2027-02-18"),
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
	"severity": severity_on("2027-02-18"),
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

# PPWR-ES-01: Spanien Real Decreto 1055/2022 (Ecoembes / Sortiercontainer-Symbol)
findings contains {
	"rule_id": "PPWR-ES-01",
	"regulation": "PPWR/ES-RD1055",
	"severity": "yellow",
	"message": "Zielland ES aktiv: Spanischer Verpackungs-Sortierhinweis (RD 1055/2022 / Ecoembes Contenedor) fehlt in ppwr_packaging.sorting_labels['ES'].",
} if {
	"ES" in input.context.target_countries
	not object.get(input.envelope.ppwr_packaging.sorting_labels, "ES", "") != ""
}

# PPWR-NL-01: Niederlande Verpact / Weggooiwijzer
findings contains {
	"rule_id": "PPWR-NL-01",
	"regulation": "PPWR/NL-VERPACT",
	"severity": "yellow",
	"message": "Zielland NL aktiv: Niederländischer Entsorgungs-/Verpact-Hinweis (Weggooiwijzer) fehlt in ppwr_packaging.sorting_labels['NL'].",
} if {
	"NL" in input.context.target_countries
	not object.get(input.envelope.ppwr_packaging.sorting_labels, "NL", "") != ""
}

# PPWR-BE-01: Belgien Fost Plus / Valipac (mehrsprachig NL/FR)
findings contains {
	"rule_id": "PPWR-BE-01",
	"regulation": "PPWR/BE-FOSTPLUS",
	"severity": "yellow",
	"message": "Zielland BE aktiv: Belgischer Sortierhinweis (Fost Plus / Valipac, NL/FR) fehlt in ppwr_packaging.sorting_labels['BE'].",
} if {
	"BE" in input.context.target_countries
	not object.get(input.envelope.ppwr_packaging.sorting_labels, "BE", "") != ""
}

# PPWR-PL-01: Polen BDO-Register (Baza Danych o Produktach i Opakowaniach)
findings contains {
	"rule_id": "PPWR-PL-01",
	"regulation": "PPWR/PL-BDO",
	"severity": "yellow",
	"message": "Zielland PL aktiv: Polnischer BDO-Register- & Verpackungs-Sortierhinweis fehlt in ppwr_packaging.sorting_labels['PL'] (Marktplatz-Sperrrisiko).",
} if {
	"PL" in input.context.target_countries
	not object.get(input.envelope.ppwr_packaging.sorting_labels, "PL", "") != ""
}

# PPWR-SE-01: Schweden NPA / Nordische Sortierpiktogramme
findings contains {
	"rule_id": "PPWR-SE-01",
	"regulation": "PPWR/SE-NPA",
	"severity": "yellow",
	"message": "Zielland SE aktiv: Schwedischer NPA-/Nordic-Sortierhinweis fehlt in ppwr_packaging.sorting_labels['SE'].",
} if {
	"SE" in input.context.target_countries
	not object.get(input.envelope.ppwr_packaging.sorting_labels, "SE", "") != ""
}

# PPWR-DK-01: Dänemark Dansk Producentansvar / Nordische Sortierpiktogramme
findings contains {
	"rule_id": "PPWR-DK-01",
	"regulation": "PPWR/DK-DPA",
	"severity": "yellow",
	"message": "Zielland DK aktiv: Dänischer Verpackungs-EPR- & Sortierhinweis (Dansk Producentansvar) fehlt in ppwr_packaging.sorting_labels['DK'].",
} if {
	"DK" in input.context.target_countries
	not object.get(input.envelope.ppwr_packaging.sorting_labels, "DK", "") != ""
}

# PPWR-GR-01: Griechenland HERRCO / Verpackungs-Recycling-Hinweis
findings contains {
	"rule_id": "PPWR-GR-01",
	"regulation": "PPWR/GR-HERRCO",
	"severity": "yellow",
	"message": "Zielland GR aktiv: Griechischer Verpackungs-EPR-/HERRCO-Sortierhinweis fehlt in ppwr_packaging.sorting_labels['GR'].",
} if {
	"GR" in input.context.target_countries
	not object.get(input.envelope.ppwr_packaging.sorting_labels, "GR", "") != ""
}

# WEEE-001: Fehlende nationale WEEE-/ElektroG-/EAG-Registrierung in einem aktiven EU-Zielland
findings contains {
	"rule_id": sprintf("WEEE-%s-01", [country]),
	"regulation": "WEEE/EPR",
	"severity": "yellow",
	"message": sprintf("Zielland %s aktiv: Produkt unterliegt WEEE/ElektroG, aber %s fehlt in dpp_physical_circularity.weee_registered_countries.", [country, country]),
} if {
	input.envelope.dpp_physical_circularity.weee_applicable == true
	some country in input.context.target_countries
	country in eu_eea_countries
	not country in input.envelope.dpp_physical_circularity.weee_registered_countries
}

# TRUST-001: Entwurf oder Community-Nachweis ohne Freigabe darf niemals GRÜN sein (Risiko R-07)
findings contains {
	"rule_id": "TRUST-001",
	"regulation": "TRUST",
	"severity": "yellow",
	"message": "Ungeprüfter Entwurf (Tier 0 oder Tier 3): Menschliche Prüfung und Freigabe durch den Shopbetreiber erforderlich.",
} if {
	input.envelope.trust_and_proofs.trust_tier in {"tier_0_unverified_draft", "tier_3_community_verified"}
}
