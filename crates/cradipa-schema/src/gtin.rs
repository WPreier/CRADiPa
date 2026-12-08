// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Wolfgang Preier & Antigravity (AI Co-Author)
// Co-Autoren: Wolfgang Preier & Antigravity (Google DeepMind AI Assistant)
//
// Lizenziert unter der Apache License, Version 2.0 (siehe LICENSE).

//! GS1 GTIN-8/12/13/14 Validierung und GS1 Digital Link URI-Erzeugung (ISO/IEC 15459).

use crate::SchemaError;

/// Prüft, ob ein String eine syntaktisch und mathematisch gültige GS1 GTIN (8, 12, 13 oder 14 Ziffern) ist.
pub fn validate_gtin(gtin: &str) -> Result<(), SchemaError> {
    if !matches!(gtin.len(), 8 | 12 | 13 | 14) || !gtin.bytes().all(|b| b.is_ascii_digit()) {
        return Err(SchemaError::InvalidGtinFormat(gtin.to_string()));
    }

    let expected = compute_check_digit(&gtin[..gtin.len() - 1])?;
    let actual = gtin.as_bytes()[gtin.len() - 1] - b'0';

    if actual != expected {
        return Err(SchemaError::InvalidGtinChecksum {
            gtin: gtin.to_string(),
            expected,
            actual,
        });
    }

    Ok(())
}

/// Berechnet die GS1-Prüfziffer (Modulo 10, Gewichtung 3/1 von rechts nach links) für die Nutzziffern ohne Prüfziffer.
pub fn compute_check_digit(payload_digits: &str) -> Result<u8, SchemaError> {
    if payload_digits.is_empty() || !payload_digits.bytes().all(|b| b.is_ascii_digit()) {
        return Err(SchemaError::InvalidGtinFormat(payload_digits.to_string()));
    }

    let sum: u32 = payload_digits
        .bytes()
        .rev()
        .enumerate()
        .map(|(idx, byte)| {
            let digit = u32::from(byte - b'0');
            let weight = if idx % 2 == 0 { 3 } else { 1 };
            digit * weight
        })
        .sum();

    let rem = sum % 10;
    let check = if rem == 0 { 0 } else { 10 - rem };
    u8::try_from(check).map_err(|_| SchemaError::InvalidGtinFormat(payload_digits.to_string()))
}

/// Erzeugt eine kanonische GS1 Digital Link URI (AI `01`, auf 14 Stellen mit führenden Nullen gepaddet).
pub fn build_gs1_digital_link(resolver_base_url: &str, gtin: &str) -> Result<String, SchemaError> {
    validate_gtin(gtin)?;
    let base = resolver_base_url.trim_end_matches('/');
    Ok(format!("{base}/01/{gtin:0>14}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_known_gtin13_examples() {
        assert!(validate_gtin("4023125030574").is_ok()); // AVM FRITZ!Box 7690
        assert!(validate_gtin("4716123315360").is_ok()); // Noctua NH-D15
        assert!(validate_gtin("5056561803326").is_ok()); // Raspberry Pi 5 8GB
    }

    #[test]
    fn rejects_corrupted_checksum() {
        let err = validate_gtin("4023125030575").unwrap_err();
        assert!(matches!(
            err,
            SchemaError::InvalidGtinChecksum {
                expected: 4,
                actual: 5,
                ..
            }
        ));
    }

    #[test]
    fn builds_gs1_digital_link_with_14_digits() {
        let uri = build_gs1_digital_link("https://id.cradipa.eu/", "4023125030574").unwrap();
        assert_eq!(uri, "https://id.cradipa.eu/01/04023125030574");
    }
}
