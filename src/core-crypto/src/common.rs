//! Shared types for the SP1 host <-> guest protocol.
//!
//! `PassportInput` is the private witness fed into the guest.
//! `PassportProof` is the public output committed by the guest --
//! it forms the "statement" of the zero-knowledge proof.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

// ── Inputs (private) ─────────────────────────────────────────────────────────

/// Everything the SP1 guest needs as its private witness.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PassportInput {
    /// Raw EF.SOD bytes (the ICAO 0x77-tagged CMS blob).
    pub sod_bytes: Vec<u8>,
    /// Raw bytes of each available Data Group, keyed by DG number (1-16).
    pub dg_bytes: BTreeMap<u8, Vec<u8>>,
    /// DER-encoded CSCA (Country Signing CA) certificate.
    pub csca_der: Vec<u8>,
    /// Expected Merkle root of the trusted CSCA set.
    pub csca_merkle_root: [u8; 32],
    /// Merkle proof that `csca_der` is a leaf in the trusted tree.
    pub csca_merkle_proof: MerkleProof,
    /// Selective-disclosure request.
    pub request: DisclosureRequest,
}

/// Which data the caller wants revealed in the public journal.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DisclosureRequest {
    /// MRZ field names to include in the journal.
    /// Valid values: "name", "document_number", "nationality",
    /// "date_of_birth", "date_of_expiry", "sex", "document_type", "country".
    pub reveal_fields: Vec<String>,
    /// Optional: prove the holder is at least `minimum_age` years old
    /// as of `reference_date` without revealing date of birth.
    pub age_check: Option<AgeCheck>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgeCheck {
    pub minimum_age: u8,
    /// Reference date in "YYYYMMDD" format. Included in the journal so
    /// verifiers can reject stale proofs.
    pub reference_date: String,
}

// ── Outputs (public journal) ──────────────────────────────────────────────────

/// The public output committed by the SP1 guest program.
/// A valid receipt + this struct proves the passport is genuine.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PassportProof {
    /// True when every step of the CSCA->DSC->SOD->DG chain passed.
    pub verified: bool,
    /// SHA-256(DG1_raw_bytes) -- pseudonymous, unique-per-issuance passport ID.
    /// Hex-encoded so it serialises cleanly to JSON.
    pub uid: String,
    /// 3-letter issuing country from the MRZ (always revealed).
    pub issuing_country: String,
    /// Subject DN of the CSCA that signed the DSC.
    pub csca_subject: String,
    /// Subject DN of the DSC (Document Signer Certificate).
    pub dsc_subject: String,
    /// Merkle root of the trusted CSCA set used during verification (hex).
    pub csca_merkle_root: String,
    /// DG numbers that were provided and whose hashes verified correctly.
    pub verified_dgs: Vec<u8>,
    /// Selectively disclosed MRZ fields (only those listed in the request).
    pub disclosed: BTreeMap<String, String>,
    /// Age-check result (present only when `request.age_check` was set).
    pub age_check_result: Option<AgeCheckResult>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgeCheckResult {
    pub minimum_age: u8,
    pub reference_date: String,
    pub is_over_age: bool,
}

// ── Merkle tree types ─────────────────────────────────────────────────────────

/// Merkle inclusion proof: a path from leaf to root.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MerkleProof {
    /// Each element is `(sibling_hash, sibling_is_left)`.
    /// `sibling_is_left = true` means `hash(sibling || current)`,
    /// `sibling_is_left = false` means `hash(current || sibling)`.
    pub path: Vec<([u8; 32], bool)>,
}

/// Compute the Merkle leaf hash for a DER-encoded CSCA certificate.
pub fn csca_leaf_hash(csca_der: &[u8]) -> [u8; 32] {
    use sha2::{Digest, Sha256};
    Sha256::digest(csca_der).into()
}

/// Verify a Merkle inclusion proof.
///
/// Returns `true` if walking the proof path from `leaf` produces `expected_root`.
pub fn verify_merkle_proof(leaf: [u8; 32], proof: &MerkleProof, expected_root: [u8; 32]) -> bool {
    use sha2::{Digest, Sha256};
    let mut current = leaf;
    for (sibling, sibling_is_left) in &proof.path {
        let mut hasher = Sha256::new();
        if *sibling_is_left {
            hasher.update(sibling);
            hasher.update(current);
        } else {
            hasher.update(current);
            hasher.update(sibling);
        }
        current = hasher.finalize().into();
    }
    current == expected_root
}
