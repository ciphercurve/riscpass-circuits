//! EF.SOD checks. Mirrors `core-crypto/src/sod.rs`.
//!
//! `parse_sod` itself stays outside the circuit (the app runs it and passes
//! eContent, signedAttrs and offsets); here we only check that the bytes at
//! those offsets have the expected DER structure.

use crate::common::PassportInput;
use crate::verify::compute_hash;

/// contentType attribute: OID 1.2.840.113549.1.9.3, SET { OID 2.23.136.1.1.1 }
/// (the LDS Security Object -- `OID_LDS_SECURITY_OBJECT`).
global CONTENT_TYPE_ATTR: [u8; 21] = [
    0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x03, //
    0x31, 0x08, 0x06, 0x06, 0x67, 0x81, 0x08, 0x01, 0x01, 0x01,
];

/// messageDigest attribute OID 1.2.840.113549.1.9.4 (followed by SET { OCTET STRING }).
global MESSAGE_DIGEST_OID: [u8; 11] =
    [0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x04];

/// Check the signed attributes bind the signature to eContent: contentType is
/// the LDS Security Object and messageDigest == hash(eContent).
pub fn verify_signed_attributes<let H: u32, let EC: u32, let SA: u32>(input: PassportInput<EC, SA>) {
    let attrs = input.signed_attrs;
    assert(attrs[0] == 0x31, "signedAttrs must be re-tagged as SET (0x31)");

    let ct = input.content_type_offset;
    assert(ct + CONTENT_TYPE_ATTR.len() <= input.signed_attrs_len, "contentType attribute missing");
    for i in 0..CONTENT_TYPE_ATTR.len() {
        assert(attrs[ct + i] == CONTENT_TYPE_ATTR[i], "contentType attribute is not LDS Security Object");
    }

    let md = input.message_digest_offset;
    let value = md + MESSAGE_DIGEST_OID.len() + 4;
    assert(value + H <= input.signed_attrs_len, "messageDigest attribute missing");
    for i in 0..MESSAGE_DIGEST_OID.len() {
        assert(attrs[md + i] == MESSAGE_DIGEST_OID[i], "messageDigest attribute missing");
    }
    // SET { OCTET STRING (H bytes) } -- exactly one value
    assert(attrs[value - 4] == 0x31, "messageDigest attribute: expected SET");
    assert(attrs[value - 3] as u32 == H + 2, "messageDigest attribute must have exactly one value");
    assert(attrs[value - 2] == 0x04, "messageDigest attribute: expected OCTET STRING");
    assert(attrs[value - 1] as u32 == H, "messageDigest attribute: wrong digest size");

    let computed: [u8; H] = compute_hash(input.e_content, input.e_content_len);
    for i in 0..H {
        assert(attrs[value + i] == computed[i], "messageDigest mismatch: signed != hash(eContent)");
    }
}

/// The LDS hash algorithm: LDSSecurityObject ::= SEQUENCE { version INTEGER,
/// hashAlgorithm AlgorithmIdentifier, ... }. Returns its digest size
/// (`sod.hash_algorithm_oid` in the SP1 circuit).
pub fn lds_hash_algorithm<let EC: u32, let SA: u32>(input: PassportInput<EC, SA>) -> u32 {
    let e = input.e_content;
    assert(e[0] == 0x30, "eContent: expected SEQUENCE");
    // Definite length: short form, or 0x81 / 0x82 long form
    let header = if e[1] < 0x80 { 2 } else { 2 + (e[1] - 0x80) as u32 };
    assert(header <= 4, "eContent: bad length");
    assert((e[header] == 0x02) & (e[header + 1] == 0x01), "LDS: expected version INTEGER");
    assert(e[header + 3] == 0x30, "LDS: expected hashAlgorithm SEQUENCE");
    let oid = header + 5;
    assert(e[oid] == 0x06, "LDS: expected hashAlgorithm OID");

    let h = input.dg_hash_len;
    let expected: [u8; 11] = if h == 20 {
        HASH_OID_SHA1
    } else {
        // 2.16.840.1.101.3.4.2.{4,1,2,3}
        let last = if h == 28 { 4 } else if h == 32 { 1 } else if h == 48 { 2 } else { 3 };
        assert((h == 28) | (h == 32) | (h == 48) | (h == 64), "Unknown hash algorithm");
        [0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, last]
    };
    let n = if h == 20 { 7 } else { 11 };
    for i in 0..11 {
        if i < n {
            assert(e[oid + i] == expected[i], "LDS hash algorithm does not match");
        }
    }
    h
}

/// 1.3.14.3.2.26 (padded to 11 bytes)
global HASH_OID_SHA1: [u8; 11] = [0x06, 0x05, 0x2B, 0x0E, 0x03, 0x02, 0x1A, 0, 0, 0, 0];

/// Check that `computed[..h]` is the hash stored for data group `dg_number`
/// in eContent: DataGroupHash ::= SEQUENCE { INTEGER dg_number, OCTET STRING hash }.
pub fn check_dg_hash<let EC: u32, let SA: u32>(
    input: PassportInput<EC, SA>,
    dg_number: u8,
    h: u32,
    computed: [u8; 64],
) {
    let e = input.e_content;
    let off = input.dg1_hash_offset;
    assert((off >= 7) & (off + h <= input.e_content_len), "DG hash not found in eContent");
    assert(e[off - 7] == 0x30, "DG hash: expected SEQUENCE");
    assert(e[off - 6] as u32 == h + 5, "DG hash: bad SEQUENCE length");
    assert((e[off - 5] == 0x02) & (e[off - 4] == 0x01), "DG hash: expected INTEGER");
    assert(e[off - 3] == dg_number, "DG hash: wrong data group number");
    assert(e[off - 2] == 0x04, "DG hash: expected OCTET STRING");
    assert(e[off - 1] as u32 == h, "DG hash: wrong digest size");
    for i in 0..64 {
        if i < h {
            assert(e[off + i] == computed[i], "DG hash mismatch");
        }
    }
}
