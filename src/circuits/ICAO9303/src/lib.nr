//! ICAO 9303 passport-verification circuit logic.
//!
//! Proves passport validity and produces a selective-disclosure journal.
//!
//! Private inputs  -> [`PassportInput`]  (eContent, signedAttrs, DG1, DSC key + SOD signature)
//! Public outputs  -> [`PassportProof`]  (UID, DSC key hash, disclosed fields, ...)
//!
//! The pure verification logic lives in [`prove`]; the per-algorithm circuit
//! entrypoint in `src/main.nr.tmpl` is a thin wrapper around it.
//!
//! Differences from the SP1 version, all forced by proving on the phone:
//!   * ASN.1 parsing of the SOD happens outside the circuit; the circuit only
//!     checks the bytes at the offsets the prover supplies (see `sod.nr`).
//!   * CSCA -> DSC (step 2/3 of the old circuit) involves no private data and
//!     is checked by the server natively with `core-crypto`; the circuit
//!     outputs `dsc_key_hash` so the server can bind the proof to that DSC.
//!   * Only DG1 is hashed in-circuit (it is the only DG the journal uses).

pub mod common;
pub mod mrz;
pub mod sod;
pub mod verify;

use mrz::{parse_dg1, MrzData};
use sod::verify_signed_attributes;
use verify::{compute_hash, compute_hash_by_len};

pub use common::{
    AgeCheckResult, DisclosureRequest, PassportInput, PassportProof, DG1_MAX, MRZ_MAX, REVEAL_FIELDS,
};

/// Verify the DSC -> SOD -> DG1 chain and build the public journal.
///
/// `H_SA`: digest size of the signerInfo digest algorithm (messageDigest + signature).
/// The LDS hash algorithm (DG hashes) is read from eContent at runtime.
/// `verify_cert_signature` checks the DSC signature over hash(signedAttrs).
pub fn prove<let H_SA: u32, let EC: u32, let SA: u32, let K: u32, Env>(
    input: PassportInput<EC, SA>,
    request: DisclosureRequest,
    dsc_key: [u8; K],
    verify_cert_signature: fn[Env]([u8; H_SA]) -> bool,
) -> PassportProof {
    // -- 1. SOD signature valid under the DSC key ---------------------------
    let signed_attrs_hash: [u8; H_SA] =
        compute_hash(input.signed_attrs, input.signed_attrs_len);
    assert(verify_cert_signature(signed_attrs_hash), "SOD signature invalid");

    // -- 2. signedAttrs: contentType + messageDigest == hash(eContent) ------
    verify_signed_attributes::<H_SA, EC, SA>(input);

    // -- 3. DG1 hash matches the one stored in eContent ---------------------
    let hash_len = sod::lds_hash_algorithm(input);
    let computed = compute_hash_by_len(input.dg1, input.dg1_len, hash_len);
    sod::check_dg_hash(input, 1, hash_len, computed);

    // -- 4. Parse DG1 (MRZ) --------------------------------------------------
    let mrz = parse_dg1(input.dg1, input.dg1_len);

    // -- 5. Build public outputs ---------------------------------------------
    let uid: [u8; 32] = compute_hash(input.dg1, input.dg1_len);

    let disclosed = build_disclosed_fields(mrz, request);

    // Only evaluated (and only able to fail) when an age check was requested
    let mut is_over_age = false;
    if request.age_check {
        is_over_age = mrz.is_age_over(request.minimum_age, request.reference_date);
    }
    let age_check_result = AgeCheckResult {
        minimum_age: request.minimum_age,
        reference_date: request.reference_date,
        is_over_age,
    };

    PassportProof {
        verified: true,
        uid,
        issuing_country: mrz.country(),
        dsc_key_hash: compute_hash(dsc_key, K),
        disclosed,
        age_check_result,
    }
}

fn build_disclosed_fields(mrz: MrzData, request: DisclosureRequest) -> [u8; MRZ_MAX] {
    let mut map = [0; MRZ_MAX];
    for i in 0..MRZ_MAX {
        if i < mrz.len {
            let field = mrz.field_at(i);
            // field == REVEAL_FIELDS means "not part of any revealable field"
            let reveal = (field != REVEAL_FIELDS) & request.reveal_fields[field % REVEAL_FIELDS];
            map[i] = if reveal { mrz.raw[i] } else { "<".as_bytes()[0] };
        }
    }
    map
}
