//! ICAO 9303 passport-verification circuit logic.
//!
//! Proves passport validity and produces a selective-disclosure journal.
//!
//! Private inputs  -> [`PassportInput`]  (SOD, DGs, CSCA cert, Merkle proof, disclosure request)
//! Public outputs  -> [`PassportProof`]  (UID, CSCA subject, Merkle root, disclosed fields, ...)
//!
//! The pure verification logic lives in [`prove`]; the SP1 guest entrypoint in
//! `src/main.rs` is a thin wrapper around it, so the same code can be tested
//! natively.

#![allow(non_snake_case)]

use std::collections::BTreeMap;

use digest::Digest as _;

use core_crypto::cert::parse_cert_der;
use core_crypto::mrz::{parse_dg1, MrzData};
use core_crypto::sod::{parse_sod, verify_signed_attributes};
use core_crypto::verify::{compute_hash, verify_cert_signature};

pub use core_crypto::common::{
    csca_leaf_hash, verify_merkle_proof, AgeCheckResult, DisclosureRequest, PassportInput,
    PassportProof,
};

/// Verify the full CSCA -> DSC -> SOD -> DG chain and build the public journal.
pub fn prove(input: &PassportInput) -> anyhow::Result<PassportProof> {
    // -- 1. Parse EF.SOD ---------------------------------------------------
    let sod = parse_sod(&input.sod_bytes)?;

    // -- 2. Parse CSCA and DSC certificates --------------------------------
    let csca = parse_cert_der(&input.csca_der)?;
    let dsc = parse_cert_der(&sod.dsc_cert_der)?;

    // -- 3. Verify CSCA is in the trusted Merkle tree ----------------------
    let csca_leaf = csca_leaf_hash(&input.csca_der);
    anyhow::ensure!(
        verify_merkle_proof(csca_leaf, &input.csca_merkle_proof, input.csca_merkle_root),
        "CSCA certificate is not in the trusted Merkle tree"
    );

    // -- 4. Verify DSC is signed by the CSCA -------------------------------
    verify_cert_signature(
        &csca.spki_der,
        &dsc.tbs_cert_der,
        &dsc.cert_signature,
        &dsc.sig_algorithm_oid,
        &dsc.sig_digest_oid,
    )?;

    // -- 5. Verify SOD SignedData is signed by the DSC ---------------------
    verify_cert_signature(
        &dsc.spki_der,
        &sod.signed_data_bytes,
        &sod.signer_info_signature,
        &sod.signature_algorithm_oid,
        &sod.digest_algorithm_oid,
    )?;

    // -- 5b. Bind the signed attributes to the DG hash list ----------------
    // The signature covers signedAttrs only; the hash list in eContent is
    // authenticated through the messageDigest attribute.
    verify_signed_attributes(&sod)?;

    // -- 6. Verify each provided DG hash against the SOD hash list --------
    let mut verified_dgs: Vec<u8> = Vec::new();
    for (&dg_num, dg_bytes) in &input.dg_bytes {
        if let Some(stored_hash) = sod.dg_hashes.get(&dg_num) {
            let computed = compute_hash(&sod.hash_algorithm_oid, dg_bytes)?;
            anyhow::ensure!(
                computed == *stored_hash,
                "DG{} hash mismatch: computed {} != stored {}",
                dg_num,
                hex::encode(&computed),
                hex::encode(stored_hash),
            );
            verified_dgs.push(dg_num);
        }
    }
    verified_dgs.sort_unstable();
    anyhow::ensure!(
        verified_dgs.contains(&1),
        "DG1 is not covered by the SOD hash list"
    );

    // -- 7. Parse DG1 / MRZ -----------------------------------------------
    let dg1_bytes = input
        .dg_bytes
        .get(&1)
        .ok_or_else(|| anyhow::anyhow!("DG1 not provided -- needed for UID and issuing country"))?;
    let mrz = parse_dg1(dg1_bytes)?;

    // -- 8. Compute UID = SHA-256(DG1_raw) ---------------------------------
    let uid_hex = hex::encode(sha2::Sha256::digest(dg1_bytes));

    // -- 9. Selective disclosure -------------------------------------------
    let disclosed = build_disclosed_fields(&mrz, &input.request);

    // -- 10. Optional age proof -------------------------------------------
    let age_check_result = input
        .request
        .age_check
        .as_ref()
        .map(|ac| -> anyhow::Result<AgeCheckResult> {
            let is_over = mrz.is_age_over(ac.minimum_age, &ac.reference_date)?;
            Ok(AgeCheckResult {
                minimum_age: ac.minimum_age,
                reference_date: ac.reference_date.clone(),
                is_over_age: is_over,
            })
        })
        .transpose()?;

    Ok(PassportProof {
        verified: true,
        uid: uid_hex,
        issuing_country: mrz.country.clone(),
        csca_subject: csca.subject_dn.clone(),
        dsc_subject: dsc.subject_dn.clone(),
        csca_merkle_root: hex::encode(input.csca_merkle_root),
        verified_dgs,
        disclosed,
        age_check_result,
    })
}

fn build_disclosed_fields(mrz: &MrzData, request: &DisclosureRequest) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for field in &request.reveal_fields {
        let value: Option<String> = match field.as_str() {
            "document_type" => Some(mrz.document_type.clone()),
            "country" => Some(mrz.country.clone()),
            "name" => Some(mrz.full_name()),
            "document_number" => Some(mrz.document_number.clone()),
            "nationality" => Some(mrz.nationality.clone()),
            "date_of_birth" => Some(mrz.date_of_birth.clone()),
            "date_of_expiry" => Some(mrz.date_of_expiry.clone()),
            "sex" => Some(mrz.sex.clone()),
            _ => None,
        };
        if let Some(v) = value {
            map.insert(field.clone(), v);
        }
    }
    map
}
