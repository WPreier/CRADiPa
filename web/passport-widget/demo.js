// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Wolfgang Preier & Antigravity (AI Co-Author)
// Co-Autoren: Wolfgang Preier & Antigravity (Google DeepMind AI Assistant)
//
// Lizenziert unter der Apache License, Version 2.0 (siehe LICENSE).

import "./cradipa-passport.js";

const widget = document.getElementById("demo-widget");

function makeDemoDto(lang) {
  const isEn = lang === "en";
  return {
    gtin: "4023125030574",
    product_name: "AVM FRITZ!Box 7690",
    mpn: "20003057",
    gs1_digital_link: "https://id.cradipa.eu/01/04023125030574",
    qr_svg:
      "<svg viewBox='0 0 100 100' xmlns='http://www.w3.org/2000/svg'><rect width='100' height='100' fill='#fff'/><rect x='10' y='10' width='24' height='24' fill='#000'/><rect x='66' y='10' width='24' height='24' fill='#000'/><rect x='10' y='66' width='24' height='24' fill='#000'/><text x='50' y='56' text-anchor='middle' font-size='10' font-family='monospace'>GS1 QR</text></svg>",
    country_iso2: "DE",
    lang,
    policy_decision: {
      engine_id: "regorus-0.15",
      policy_pack_version: "eu-core-2026.12.2",
      overall: "yellow",
      findings: [
        {
          rule_id: "CRA-002",
          regulation: "CRA",
          severity: "yellow",
          message: isEn
            ? "CRA Annex III Class I: verify conformity assessment before 2027-12-11."
            : "CRA Annex III Class I (Important Product): Verschärfte Konformitätsbewertung vor 11.12.2027 verifizieren.",
        },
      ],
    },
    cra: {
      applicable: true,
      category: "important_class_1",
      ce_marked: true,
      support_period_end: "2031-12-31",
      active_exploited_cves: 0,
      sbom_commitment_sha256: null,
    },
    dpp: {
      espr_scope: "electronics_ict_planned",
      eu_dpp_registry_uid: null,
      contains_battery: false,
      battery_type: null,
      user_replaceable_art11: null,
      eprel_id: null,
      repairability_score_fr: null,
      spare_parts_years: 5,
    },
    empco: {
      warranty_label_months: 60,
      software_update_period_months: 60,
      repair_info_uri: "https://avm.de/service/",
      sustainability_claim_verified: true,
    },
    data_act: {
      connected_product: true,
      generated_data_categories: ["network_diagnostics"],
      user_data_access_uri: "https://avm.de/data-access/",
      data_storage_location: "local_device",
    },
    ppwr: {
      material_codes: ["PAP 20"],
      country_sorting_label: "PAP 20 – Altpapier (LUCID / Kartonage)",
      all_sorting_labels: {
        DE: "PAP 20 – Altpapier (LUCID / Kartonage)",
        AT: "PAP 20 – Altpapier (ARA)",
        FR: "Triman + Info-tri: Boîte carton -> Bac de tri (CITEO)",
        IT: "PAP 20 – Raccolta Carta (CONAI)",
        ES: "PAP 20 – Contenedor Azul (RD 1055 / Ecoembes)",
        NL: "PAP 20 – Oud papier (Verpact / Weggooiwijzer)",
        BE: "PAP 20 – Papier & Karton / Papier & Carton (Fost Plus)",
        PL: "PAP 20 – Papier (BDO-Register)",
        SE: "PAP 20 – Pappersförpackning (NPA / Nordic)",
        DK: "PAP 20 – Pap (Dansk Producentansvar / Nordic)",
        GR: "PAP 20 – Μπλε Κάδος / Χαρτί (HERRCO)",
      },
    },
    gpsr: {
      manufacturer_name: "AVM GmbH",
      manufacturer_country: "DE",
      manufacturer_address: "Alt-Moabit 95, 10559 Berlin, DE",
      manufacturer_contact: "info@avm.de",
      eu_responsible_name: null,
      eu_responsible_address: null,
      eu_responsible_contact: null,
      warnings: [
        isEn
          ? "Operate only with the supplied power adapter in dry indoor rooms."
          : "Nur mit dem mitgelieferten Netzteil in trockenen Innenräumen betreiben.",
      ],
    },
  };
}

widget.setPassportData(makeDemoDto("de"));

document.getElementById("btn-fritz-de")?.addEventListener("click", () => {
  widget.removeAttribute("passport-url");
  widget.setAttribute("lang", "de");
  widget.setPassportData(makeDemoDto("de"));
});

document.getElementById("btn-fritz-en")?.addEventListener("click", () => {
  widget.removeAttribute("passport-url");
  widget.setAttribute("lang", "en");
  widget.setPassportData(makeDemoDto("en"));
});

document.getElementById("btn-fallback")?.addEventListener("click", () => {
  widget.removeAttribute("passport-url");
  widget.setPassportData(null);
});
