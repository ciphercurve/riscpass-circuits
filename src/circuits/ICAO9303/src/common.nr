//! Shared types for the app (prover) <-> server (verifier) protocol.
//! Mirrors `core-crypto/src/common.rs`.
//!
//! `PassportInput` is the private witness.
//! `DisclosureRequest` is a public input chosen by the server.
//! `PassportProof` is the public output -- the "statement" of the proof.

/// DG1 = 61 L 5F1F L' <MRZ>: 93 bytes (TD3 passport) or 95 bytes (TD1 ID card).
pub global DG1_MAX: u32 = 95;
/// MRZ length: 88 (TD3) or 90 (TD1).
pub global MRZ_MAX: u32 = 90;

// ── Inputs (private) ─────────────────────────────────────────────────────────

/// Everything the circuit needs as its private witness. Byte arrays are
/// zero-padded to their maximum size; `*_len` is the real length. Offsets
/// are found by the prover outside the circuit and checked inside it.
pub struct PassportInput<let EC: u32, let SA: u32> {
    /// Raw EF.DG1 bytes.
    pub dg1: [u8; DG1_MAX],
    pub dg1_len: u32,
    /// LDSSecurityObject (SOD eContent) -- holds the DG hashes.
    pub e_content: [u8; EC],
    pub e_content_len: u32,
    /// Offset of DG1's hash value inside `e_content`.
    pub dg1_hash_offset: u32,
    /// Digest size of the LDS hash algorithm (20, 28, 32, 48 or 64); checked
    /// against the hashAlgorithm OID in `e_content`.
    pub dg_hash_len: u32,
    /// signerInfo.signedAttrs, re-tagged as SET (0x31) -- the signed message.
    pub signed_attrs: [u8; SA],
    pub signed_attrs_len: u32,
    /// Offset of the contentType attribute OID inside `signed_attrs`.
    pub content_type_offset: u32,
    /// Offset of the messageDigest attribute OID inside `signed_attrs`.
    pub message_digest_offset: u32,
}

/// Which data the caller wants revealed in the public journal.
pub struct DisclosureRequest {
    /// Reveal flags, indexed like `REVEAL_FIELD_NAMES` in `mrz.nr`:
    /// document_type, country, name, document_number, nationality,
    /// date_of_birth, date_of_expiry, sex.
    pub reveal_fields: [bool; REVEAL_FIELDS],
    /// Optional: prove the holder is at least `minimum_age` years old
    /// as of `reference_date` ("YYYYMMDD" ASCII) without revealing the DOB.
    pub age_check: bool,
    pub minimum_age: u8,
    pub reference_date: [u8; 8],
}

pub global REVEAL_FIELDS: u32 = 8;

// ── Outputs (public journal) ──────────────────────────────────────────────────

pub struct AgeCheckResult {
    pub minimum_age: u8,
    pub reference_date: [u8; 8],
    pub is_over_age: bool,
}

/// The public output of the circuit.
/// A valid proof + this struct proves the passport is genuine, given that
/// the server has checked the DSC with hash `dsc_key_hash` against a CSCA.
pub struct PassportProof {
    /// Always true; kept for parity with the SP1 journal.
    pub verified: bool,
    /// SHA-256(DG1_raw_bytes) -- pseudonymous, unique-per-issuance passport ID.
    /// Same value the SP1 circuit produced.
    pub uid: [u8; 32],
    /// 3-letter issuing country from the MRZ (always revealed).
    pub issuing_country: [u8; 3],
    /// SHA-256 of the DSC public key (RSA modulus, or EC x || y).
    pub dsc_key_hash: [u8; 32],
    /// The MRZ with every non-revealed character replaced by '<'
    /// (zero-padded to 90 for TD3).
    pub disclosed: [u8; MRZ_MAX],
    /// Age-check result (`is_over_age` is false when no age check was requested).
    pub age_check_result: AgeCheckResult,
}
