use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// The JSON structure exported by the Flutter app.
#[derive(Debug, Deserialize, Serialize)]
pub struct PassportExport {
    /// Hex-encoded raw SOD bytes (including the 0x77 outer tag).
    pub sod: String,

    /// Hex-encoded data group bytes, keyed by DG number as a string ("1", "2", …).
    pub dgs: HashMap<String, String>,
}

/// The result of a single verification step.
#[derive(Debug)]
pub enum VerifyStep {
    /// DSC certificate chain validation against the CSCA root.
    DscSignedByCsca { ok: bool, detail: String },
    /// SignedData signature check against the DSC public key.
    SodSignatureValid {
        ok: bool,
        algorithm: String,
        detail: String,
    },
    /// Data group hash comparison.
    DgHash {
        dg_num: u8,
        /// Whether the DG bytes were provided in the export.
        provided: bool,
        ok: bool,
        algorithm: String,
        /// Hex of computed hash (populated when verbose).
        computed_hex: Option<String>,
        /// Hex of stored hash (populated when verbose).
        stored_hex: Option<String>,
    },
}

/// Aggregate result returned from `verify_passport`.
#[derive(Debug)]
pub struct VerificationResult {
    /// Human-readable CSCA subject DN.
    pub csca_info: String,
    /// Human-readable DSC subject DN.
    pub dsc_info: String,
    /// Validity period and key type of the DSC.
    pub dsc_key_info: String,
    /// DSC serial number (hex), populated in verbose mode.
    pub dsc_serial_hex: Option<String>,
    /// The individual verification steps.
    pub steps: Vec<VerifyStep>,
    /// True only when every applicable step passed.
    pub overall_valid: bool,
}
