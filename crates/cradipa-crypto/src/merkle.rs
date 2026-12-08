// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Wolfgang Preier & Antigravity (AI Co-Author)
// Co-Autoren: Wolfgang Preier & Antigravity (Google DeepMind AI Assistant)
//
// Lizenziert unter der Apache License, Version 2.0 (siehe LICENSE).

//! Deterministische SHA-256 Merkle-Commitments & Inclusion-Proofs für SBOMs und Verpackungs-BOMs.
//!
//! **Domain Separation:** Blattknoten werden mit Präfix `0x00`, innere Knoten mit `0x01` gehasht,
//! um Second-Preimage-Angriffe auszuschließen. Das Format ist direkt anschlussfähig für
//! künftige Stufe-2-Zero-Knowledge-Circuits (`SP1` / `Noir`, ADR-0003).

use cradipa_schema::PackagingComponent;
use sha2::{Digest, Sha256};
use std::fmt::Write as _;

/// Schritt in einem Merkle-Inclusion-Proof.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MerkleProofStep {
    /// Hex-kodierter Nachbar-Hash (64 Zeichen).
    pub sibling_hex: String,
    /// `true`, wenn der Nachbar links steht; `false`, wenn er rechts steht.
    pub sibling_is_left: bool,
}

/// Berechnet den SHA-256-Hash eines einzelnen Blattes (mit `0x00`-Präfix).
#[must_use]
pub fn hash_leaf(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update([0x00]);
    hasher.update(data);
    hasher.finalize().into()
}

/// Berechnet den SHA-256-Hash eines inneren Knotens (mit `0x01`-Präfix).
#[must_use]
pub fn hash_internal(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update([0x01]);
    hasher.update(left);
    hasher.update(right);
    hasher.finalize().into()
}

/// Berechnet eine deterministische SHA-256 Merkle-Root über eine Menge von Einträgen
/// (werden vorab lexikografisch sortiert, damit die Reihenfolge kanonisch bleibt).
#[must_use]
pub fn compute_canonical_merkle_root(entries: &[String]) -> String {
    if entries.is_empty() {
        return to_hex(&hash_leaf(b"cradipa:empty"));
    }

    let mut sorted = entries.to_vec();
    sorted.sort();
    let mut level: Vec<[u8; 32]> = sorted.iter().map(|s| hash_leaf(s.as_bytes())).collect();

    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        for pair in level.chunks(2) {
            let left = pair[0];
            let right = if pair.len() == 2 { pair[1] } else { pair[0] };
            next.push(hash_internal(&left, &right));
        }
        level = next;
    }

    to_hex(&level[0])
}

/// Erzeugt ein kanonisches Merkle-Commitment über die Verkaufsverpackungs-Komponenten (PPWR-BOM),
/// ohne genaue Materialgewichte öffentlich preisgeben zu müssen.
#[must_use]
pub fn commit_packaging_bom(components: &[PackagingComponent]) -> Option<String> {
    if components.is_empty() {
        return None;
    }
    let rows: Vec<String> = components
        .iter()
        .map(|c| {
            let rec = c
                .recycled_content_pct
                .map_or_else(|| "none".to_string(), |v| format!("{v:.2}"));
            format!("{}|{:.3}|{rec}", c.material_code, c.mass_grams)
        })
        .collect();
    Some(compute_canonical_merkle_root(&rows))
}

/// Erzeugt einen Merkle-Inclusion-Proof für den angegebenen Eintrag innerhalb der kanonischen Menge.
#[must_use]
pub fn generate_inclusion_proof(
    entries: &[String],
    target: &str,
) -> Option<(String, Vec<MerkleProofStep>)> {
    if entries.is_empty() {
        return None;
    }
    let mut sorted = entries.to_vec();
    sorted.sort();
    let mut idx = sorted.iter().position(|e| e == target)?;
    let mut level: Vec<[u8; 32]> = sorted.iter().map(|s| hash_leaf(s.as_bytes())).collect();
    let mut proof = Vec::new();

    while level.len() > 1 {
        let is_right_child = idx % 2 == 1;
        let sibling_idx = if is_right_child {
            idx - 1
        } else if idx + 1 < level.len() {
            idx + 1
        } else {
            idx
        };
        proof.push(MerkleProofStep {
            sibling_hex: to_hex(&level[sibling_idx]),
            sibling_is_left: is_right_child,
        });

        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        for pair in level.chunks(2) {
            let left = pair[0];
            let right = if pair.len() == 2 { pair[1] } else { pair[0] };
            next.push(hash_internal(&left, &right));
        }
        level = next;
        idx /= 2;
    }

    Some((to_hex(&level[0]), proof))
}

/// Verifiziert einen Merkle-Inclusion-Proof gegen eine erwartete Hex-Root.
#[must_use]
pub fn verify_inclusion_proof(
    target: &str,
    proof: &[MerkleProofStep],
    expected_root_hex: &str,
) -> bool {
    let mut current = hash_leaf(target.as_bytes());
    for step in proof {
        let Some(sibling) = from_hex_32(&step.sibling_hex) else {
            return false;
        };
        current = if step.sibling_is_left {
            hash_internal(&sibling, &current)
        } else {
            hash_internal(&current, &sibling)
        };
    }
    to_hex(&current) == expected_root_hex
}

pub(crate) fn to_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

pub(crate) fn from_hex_32(hex: &str) -> Option<[u8; 32]> {
    if hex.len() != 64 {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, chunk) in hex.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let s = std::str::from_utf8(chunk).ok()?;
        out[i] = u8::from_str_radix(s, 16).ok()?;
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn merkle_root_is_order_independent_and_inclusion_proof_verifies() {
        let a = vec![
            "PAP 21|42.500|80.00".to_string(),
            "LDPE 04|5.200|30.00".to_string(),
            "PS 06|18.000|0.00".to_string(),
        ];
        let mut b = a.clone();
        b.reverse();

        let root_a = compute_canonical_merkle_root(&a);
        let root_b = compute_canonical_merkle_root(&b);
        assert_eq!(root_a, root_b);

        let (root, proof) = generate_inclusion_proof(&a, "LDPE 04|5.200|30.00").unwrap();
        assert_eq!(root, root_a);
        assert!(verify_inclusion_proof("LDPE 04|5.200|30.00", &proof, &root));
        assert!(!verify_inclusion_proof(
            "LDPE 04|9.999|30.00",
            &proof,
            &root
        ));
    }
}
