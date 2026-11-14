//! Full-chain integration tests: parse SOD → verify cert chain → verify DG hashes.
//!
//! ## Running with real passport data
//!
//! Export a scan from the Flutter scanner app, then:
//!
//! ```bash
//! # Minimal: verify the whole chain
//! PASSPORT_JSON=./mypassport.json \
//! CSCA_PEM=./de_csca.pem \
//! cargo test -p core-crypto --test full_chain -- --nocapture
//!
//! # To run only tests matching a country:
//! PASSPORT_JSON=./de.json CSCA_PEM=./de_csca.pem \
//! cargo test -p core-crypto --test full_chain germany -- --nocapture
//! ```
//!
//! The JSON file must match the format produced by the Flutter scanner app:
//! ```json
//! {
//!   "sod": "<hex>",
//!   "dgs": { "1": "<hex>", "2": "<hex>", ... }
//! }
//! ```
//!
//! CSCA certificates for many countries are available from the ICAO PKD:
//!   https://pkddownloadsg.icao.int/
//! And from individual country sources, e.g.:
//!   Germany: https://www.bsi.bund.de/EN/Themen/Oeffentliche-Verwaltung/Reisedokumente
//!   Netherlands: https://www.npkd.nl/csca.html
//!   France: https://ants.gouv.fr/
//!
//! ## Testdata directory
//!
//! You can also place files in `core/testdata/` following this naming convention:
//!   de.json       — German passport export
//!   de_csca.pem   — German CSCA certificate
//!   fr.json       — French passport export
//!   fr_csca.pem   — French CSCA certificate
//!   us.json, us_csca.pem, nl.json, nl_csca.pem, ...
//!
//! Files in testdata/ are gitignored (they contain real passport data).

use core_crypto::{
    cert::parse_cert_der,
    mrz::parse_dg1,
    sod::parse_sod,
    verify::{compute_hash, verify_cert_signature},
};
use std::collections::BTreeMap;

// ── Helpers ───────────────────────────────────────────────────────────────────

#[derive(serde::Deserialize)]
struct PassportJson {
    sod: String,
    dgs: BTreeMap<String, String>,
}

fn load_passport_json(path: &str) -> PassportJson {
    let text =
        std::fs::read_to_string(path).unwrap_or_else(|e| panic!("Cannot read {}: {}", path, e));
    serde_json::from_str(&text).unwrap_or_else(|e| panic!("JSON parse error in {}: {}", path, e))
}

fn load_csca_der(path: &str) -> Vec<u8> {
    let raw = std::fs::read(path).unwrap_or_else(|e| panic!("Cannot read CSCA {}: {}", path, e));
    core_crypto::cert::pem_or_der(&raw)
        .unwrap_or_else(|e| panic!("CSCA decode error: {}", e))
}

fn decode_hex_map(dgs: &BTreeMap<String, String>) -> BTreeMap<u8, Vec<u8>> {
    dgs.iter()
        .map(|(k, v)| {
            let num: u8 = k.parse().unwrap_or_else(|_| panic!("Bad DG key: {}", k));
            let bytes = hex::decode(v).unwrap_or_else(|_| panic!("Bad hex for DG{}", k));
            (num, bytes)
        })
        .collect()
}

/// Core verification logic extracted for reuse across per-country tests.
fn run_chain(json_path: &str, csca_pem_path: &str) {
    println!("=== Verifying: {} vs {}", json_path, csca_pem_path);

    // Load inputs
    let export = load_passport_json(json_path);
    let csca_der = load_csca_der(csca_pem_path);
    let sod_bytes = hex::decode(&export.sod).expect("SOD hex decode");
    let dg_bytes = decode_hex_map(&export.dgs);

    // Step 1: parse EF.SOD
    let sod = parse_sod(&sod_bytes).expect("parse_sod");
    println!("  SOD hash algo : {}", sod.hash_algorithm_oid);
    println!("  SOD sig algo  : {}", sod.signature_algorithm_oid);
    println!(
        "  DG hashes     : {:?}",
        sod.dg_hashes.keys().collect::<Vec<_>>()
    );

    // Step 2: parse CSCA and DSC
    let csca = parse_cert_der(&csca_der).expect("parse CSCA");
    let dsc = parse_cert_der(&sod.dsc_cert_der).expect("parse DSC");
    println!("  CSCA subject  : {}", csca.subject_dn);
    println!("  DSC  subject  : {}", dsc.subject_dn);
    println!("  DSC  key type : {}", dsc.key_type);

    // Step 3: verify DSC signed by CSCA
    verify_cert_signature(
        &csca.spki_der,
        &dsc.tbs_cert_der,
        &dsc.cert_signature,
        &dsc.sig_algorithm_oid,
        &dsc.sig_digest_oid,
    )
    .expect("CSCA→DSC signature");
    println!("  CSCA→DSC      : OK");

    // Step 4: verify SOD signed by DSC
    verify_cert_signature(
        &dsc.spki_der,
        &sod.signed_data_bytes,
        &sod.signer_info_signature,
        &sod.signature_algorithm_oid,
        &sod.digest_algorithm_oid,
    )
    .expect("DSC→SOD signature");
    println!("  DSC→SOD       : OK");

    // Step 4b: signedAttrs messageDigest binds the DG hash list
    core_crypto::sod::verify_signed_attributes(&sod).expect("signed attributes");
    println!("  messageDigest : OK");

    // Step 5: verify each DG hash
    for (&dg_num, dg_data) in &dg_bytes {
        if let Some(stored) = sod.dg_hashes.get(&dg_num) {
            let computed = compute_hash(&sod.hash_algorithm_oid, dg_data)
                .unwrap_or_else(|e| panic!("hash DG{}: {}", dg_num, e));
            assert_eq!(
                computed,
                *stored,
                "DG{} hash mismatch: computed {} != stored {}",
                dg_num,
                hex::encode(&computed),
                hex::encode(stored),
            );
            println!(
                "  DG{} hash      : OK ({})",
                dg_num,
                hex::encode(&computed[..4])
            );
        }
    }

    // Step 6: parse MRZ if DG1 is present
    if let Some(dg1_bytes) = dg_bytes.get(&1) {
        let mrz = parse_dg1(dg1_bytes).expect("parse_dg1");
        println!("  Country        : {}", mrz.country);
        println!("  Name           : {}", mrz.full_name());
        println!("  DOB            : {}", mrz.date_of_birth);
        println!("  Expiry         : {}", mrz.date_of_expiry);
    }

    println!("=== PASS");
}

// ── Environment-variable-driven test (always compiled) ────────────────────────

/// Generic test driven by PASSPORT_JSON + CSCA_PEM environment variables.
/// Skipped (not failed) if either env var is unset.
#[test]
fn verify_from_env() {
    let json_path = match std::env::var("PASSPORT_JSON") {
        Ok(p) => p,
        Err(_) => {
            println!("Skipping: set PASSPORT_JSON and CSCA_PEM to test with real data");
            return;
        }
    };
    let csca_path = match std::env::var("CSCA_PEM") {
        Ok(p) => p,
        Err(_) => {
            println!("Skipping: CSCA_PEM not set");
            return;
        }
    };
    run_chain(&json_path, &csca_path);
}

// ── Per-country tests (skip unless testdata/ files are present) ───────────────

macro_rules! country_test {
    ($name:ident, $cc:literal) => {
        #[test]
        fn $name() {
            let base = concat!("testdata/", $cc);
            let json = format!("{}.json", base);
            let csca = format!("{}_csca.pem", base);
            if !std::path::Path::new(&json).exists() || !std::path::Path::new(&csca).exists() {
                println!(
                    "Skipping {}: place {}.json and {}_csca.pem in core/testdata/",
                    $cc, $cc, $cc
                );
                return;
            }
            run_chain(&json, &csca);
        }
    };
}

country_test!(germany, "de"); // brainpoolP256r1 / ECDSA-SHA256
country_test!(france, "fr"); // typically RSA-SHA256 or P-256
country_test!(netherlands, "nl"); // RSA-SHA256 or ECDSA
country_test!(united_states, "us"); // RSA-SHA1 or RSA-SHA256
country_test!(united_kingdom, "gb"); // RSA-SHA256
country_test!(spain, "es");
country_test!(italy, "it");
country_test!(poland, "pl");
country_test!(sweden, "se");
country_test!(norway, "no");
country_test!(switzerland, "ch");
country_test!(japan, "jp");
country_test!(south_korea, "kr");
country_test!(australia, "au");
country_test!(canada, "ca");
country_test!(china, "cn");
country_test!(india, "in");
