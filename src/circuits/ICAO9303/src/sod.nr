//! EF.SOD checks. Mirrors `core-crypto/src/sod.rs`.
//!
//! `parse_sod` itself stays outside the circuit (the app runs it and passes
//! eContent, signedAttrs and offsets); here we only check that the bytes at
//! those offsets have the expected DER structure. The prover can choose the
//! offsets, but every byte checked here is covered by the DSC signature, so
//! all it can do is point at bytes the issuer signed.
//!
//! Byte layouts: see the tables below and `src/circuits/README.md`.

use crate::common::PassportInput;
use crate::verify::compute_hash;

// ── signedAttrs ──────────────────────────────────────────────────────────────
//
// signedAttrs is a SET OF Attribute, each `SEQUENCE { OID, SET { value } }`.
// Two attributes are checked, at prover-supplied offsets:
//
// contentType, at `content_type_offset` (21 bytes, matched as a whole):
//
//   | bytes  | value                        | meaning                         |
//   |--------|------------------------------|---------------------------------|
//   | 0..11  | 06 09 2A 86 48 86 F7 0D 01 09 03 | OID 1.2.840.113549.1.9.3 (contentType) |
//   | 11..13 | 31 08                        | SET, 8 bytes                    |
//   | 13..21 | 06 06 67 81 08 01 01 01      | OID 2.23.136.1.1.1 (LDS Security Object) |
//
// messageDigest, at `message_digest_offset` (H = signature digest size):
//
//   | byte      | value | meaning                                   |
//   |-----------|-------|-------------------------------------------|
//   | 0..11     | 06 09 2A 86 48 86 F7 0D 01 09 04 | OID 1.2.840.113549.1.9.4 (messageDigest) |
//   | 11        | 31    | SET                                       |
//   | 12        | H + 2 | SET length: exactly one value             |
//   | 13        | 04    | OCTET STRING                              |
//   | 14        | H     | OCTET STRING length                       |
//   | 15..15+H  | ...   | the digest, must equal hash(eContent)     |

global CONTENT_TYPE_ATTR: [u8; 21] = [
    0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x03, //
    0x31, 0x08, 0x06, 0x06, 0x67, 0x81, 0x08, 0x01, 0x01, 0x01,
];

global MESSAGE_DIGEST_OID: [u8; 11] =
    [0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x04];

/// Check the signed attributes bind the signature to eContent: contentType is
/// the LDS Security Object and messageDigest == hash(eContent).
pub fn verify_signed_attributes<let H: u32, let EC: u32, let SA: u32>(input: PassportInput<EC, SA>) {
    let attrs = input.signed_attrs;
    assert(attrs[0] == 0x31, "signedAttrs must be re-tagged as SET (0x31)");

    // contentType
    let ct = input.content_type_offset;
    assert(ct + CONTENT_TYPE_ATTR.len() <= input.signed_attrs_len, "contentType attribute missing");
    for i in 0..CONTENT_TYPE_ATTR.len() {
        assert(attrs[ct + i] == CONTENT_TYPE_ATTR[i], "contentType attribute is not LDS Security Object");
    }

    // messageDigest
    let md = input.message_digest_offset;
    let digest_at = md + MESSAGE_DIGEST_OID.len() + 4; // + SET tag/len, OCTET STRING tag/len
    assert(digest_at + H <= input.signed_attrs_len, "messageDigest attribute missing");
    for i in 0..MESSAGE_DIGEST_OID.len() {
        assert(attrs[md + i] == MESSAGE_DIGEST_OID[i], "messageDigest attribute missing");
    }
    // The 4 header bytes just before the digest (table above, bytes 11..15)
    assert(attrs[digest_at - 4] == 0x31, "messageDigest attribute: expected SET");
    assert(attrs[digest_at - 3] as u32 == H + 2, "messageDigest attribute must have exactly one value");
    assert(attrs[digest_at - 2] == 0x04, "messageDigest attribute: expected OCTET STRING");
    assert(attrs[digest_at - 1] as u32 == H, "messageDigest attribute: wrong digest size");

    let computed: [u8; H] = compute_hash(input.e_content, input.e_content_len);
    for i in 0..H {
        assert(attrs[digest_at + i] == computed[i], "messageDigest mismatch: signed != hash(eContent)");
    }
}

// ── eContent (LDSSecurityObject) ─────────────────────────────────────────────
//
//   LDSSecurityObject ::= SEQUENCE {
//     version              INTEGER,               -- 02 01 vv
//     hashAlgorithm        AlgorithmIdentifier,   -- 30 LL 06 LL <OID> [05 00]
//     dataGroupHashValues  SEQUENCE OF DataGroupHash, ... }
//
//   | byte         | value      | meaning                                    |
//   |--------------|------------|--------------------------------------------|
//   | 0            | 30         | SEQUENCE                                   |
//   | 1..L         | length     | 1 byte (< 0x80), or 81 xx, or 82 xx xx     |
//   | L            | 02         | version: INTEGER                           |
//   | L+1          | 01         | version: length 1                          |
//   | L+2          | vv         | version value (not checked)                |
//   | L+3          | 30         | hashAlgorithm: SEQUENCE                    |
//   | L+4          | length     | (not checked)                              |
//   | L+5..        | 06 ...     | hashAlgorithm OID, compared in full        |
//
// L = `header`, the length of the outer tag + length bytes (2, 3 or 4).


/// The LDS hash algorithm (`sod.hash_algorithm_oid` in the SP1 circuit).
/// Checks the OID in eContent is the one for the prover-supplied
/// `dg_hash_len` and returns that digest size.
pub fn lds_hash_algorithm<let EC: u32, let SA: u32>(input: PassportInput<EC, SA>) -> u32 {
    let e = input.e_content;
    assert(e[0] == 0x30, "eContent: expected SEQUENCE");
    // Definite length: short form, or 0x81 / 0x82 long form
    let header = if e[1] < 0x80 { 2 } else { 2 + (e[1] - 0x80) as u32 };
    assert(header <= 4, "eContent: bad length");
    // Byte positions after the outer header: table above
    assert((e[header] == 0x02) & (e[header + 1] == 0x01), "LDS: expected version INTEGER");
    assert(e[header + 3] == 0x30, "LDS: expected hashAlgorithm SEQUENCE");
    let oid = header + 5;
    assert(e[oid] == 0x06, "LDS: expected hashAlgorithm OID");

    // The full OID TLV, by digest size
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

/// 1.3.14.3.2.26 (SHA-1; 7 bytes, zero-padded to 11)
global HASH_OID_SHA1: [u8; 11] = [0x06, 0x05, 0x2B, 0x0E, 0x03, 0x02, 0x1A, 0, 0, 0, 0];

// ── DataGroupHash, inside eContent ───────────────────────────────────────────
//
//   DataGroupHash ::= SEQUENCE { dataGroupNumber INTEGER, dataGroupHashValue OCTET STRING }
//
// `dg1_hash_offset` points at the hash value; the 7 header bytes before it
// (h = digest size):
//
//   | byte (from the hash) | value  | meaning                        |
//   |----------------------|--------|--------------------------------|
//   | -7                   | 30     | SEQUENCE                       |
//   | -6                   | h + 5  | SEQUENCE length                |
//   | -5                   | 02     | INTEGER                        |
//   | -4                   | 01     | INTEGER length                 |
//   | -3                   | dg     | data group number (1 for DG1)  |
//   | -2                   | 04     | OCTET STRING                   |
//   | -1                   | h      | OCTET STRING length            |
//   | 0..h                 | ...    | the hash, must equal hash(DG1) |

/// Check that `computed[..h]` is the hash stored for data group `dg_number`
/// in eContent (table above).
pub fn check_dg_hash<let EC: u32, let SA: u32>(
    input: PassportInput<EC, SA>,
    dg_number: u8,
    h: u32,
    computed: [u8; 64],
) {
    let e = input.e_content;
    let off = input.dg1_hash_offset;
    assert((off >= 7) & (off + h <= input.e_content_len), "DG hash not found in eContent");
    // The 7 header bytes before the hash (table above)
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
