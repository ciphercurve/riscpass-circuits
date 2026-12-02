//! MRZ (Machine Readable Zone) parser for ICAO 9303 travel documents.
//! Mirrors `core-crypto/src/mrz.rs`.
//!
//! Supports TD1 (ID cards, 3×30 chars) and TD3 (passports, 2×44 chars).
//! Instead of splitting the MRZ into strings, fields are described by their
//! character ranges (`field_at`); the server re-parses the disclosed MRZ with
//! `core_crypto::mrz::parse_mrz_string`.

use crate::common::{DG1_MAX, MRZ_MAX, REVEAL_FIELDS};

/// Field ids, in `DisclosureRequest::reveal_fields` order.
pub global DOCUMENT_TYPE: u32 = 0;
pub global COUNTRY: u32 = 1;
pub global NAME: u32 = 2;
pub global DOCUMENT_NUMBER: u32 = 3;
pub global NATIONALITY: u32 = 4;
pub global DATE_OF_BIRTH: u32 = 5;
pub global DATE_OF_EXPIRY: u32 = 6;
pub global SEX: u32 = 7;

pub struct MrzData {
    pub raw: [u8; MRZ_MAX],
    /// 88 (TD3) or 90 (TD1).
    pub len: u32,
}

impl MrzData {
    pub fn is_td1(self) -> bool {
        self.len == 90
    }

    /// 3-letter issuing country, characters [2..5] in both formats.
    pub fn country(self) -> [u8; 3] {
        [self.raw[2], self.raw[3], self.raw[4]]
    }

    /// Which revealable field character `i` belongs to (REVEAL_FIELDS = none).
    pub fn field_at(self, i: u32) -> u32 {
        let in_range = |start: u32, end: u32| (i >= start) & (i < end);
        if self.is_td1() {
            // Line 1: [0..2] type, [2..5] country, [5..14] doc#, [14] chk, [15..30] optional
            // Line 2: [30..36] DOB, [36] chk, [37] sex, [38..44] expiry, [44] chk,
            //         [45..48] nationality, [48..59] optional, [59] composite chk
            // Line 3: [60..90] name
            if in_range(0, 2) { DOCUMENT_TYPE }
            else if in_range(2, 5) { COUNTRY }
            else if in_range(5, 14) { DOCUMENT_NUMBER }
            else if in_range(30, 36) { DATE_OF_BIRTH }
            else if in_range(37, 38) { SEX }
            else if in_range(38, 44) { DATE_OF_EXPIRY }
            else if in_range(45, 48) { NATIONALITY }
            else if in_range(60, 90) { NAME }
            else { REVEAL_FIELDS }
        } else {
            // Line 1: [0..2] type, [2..5] country, [5..44] name
            // Line 2: [44..53] doc#, [53] chk, [54..57] nat, [57..63] DOB, [63] chk,
            //         [64] sex, [65..71] expiry, [71] chk, [72..86] optional, [86..88] chks
            if in_range(0, 2) { DOCUMENT_TYPE }
            else if in_range(2, 5) { COUNTRY }
            else if in_range(5, 44) { NAME }
            else if in_range(44, 53) { DOCUMENT_NUMBER }
            else if in_range(54, 57) { NATIONALITY }
            else if in_range(57, 63) { DATE_OF_BIRTH }
            else if in_range(64, 65) { SEX }
            else if in_range(65, 71) { DATE_OF_EXPIRY }
            else { REVEAL_FIELDS }
        }
    }

    /// Return `true` if the holder is at least `min_age` years old as of
    /// `reference_date` (format: "YYYYMMDD").  Does not reveal date of birth.
    /// Fails (like the Rust `parse()?`) if either date has a non-digit.
    pub fn is_age_over(self, min_age: u8, reference_date: [u8; 8]) -> bool {
        let dob_at = if self.is_td1() { 30 } else { 57 };
        for i in 0..8 {
            assert(is_digit(reference_date[i]), "is_age_over: bad date format");
        }
        for i in 0..6 {
            assert(is_digit(self.raw[dob_at + i]), "is_age_over: bad date format");
        }

        let ref_year = number(reference_date, 0, 4);
        let ref_month = number(reference_date, 4, 2);
        let ref_day = number(reference_date, 6, 2);

        // MRZ DOB: YYMMDD — interpret YY ≥ 30 as 19xx, < 30 as 20xx
        let dob_yy = number(self.raw, dob_at, 2);
        let dob_month = number(self.raw, dob_at + 2, 2);
        let dob_day = number(self.raw, dob_at + 4, 2);
        let dob_year = if dob_yy >= 30 { 1900 + dob_yy } else { 2000 + dob_yy };

        let mut age = if ref_year >= dob_year { ref_year - dob_year } else { 0 };
        if (ref_month < dob_month) | ((ref_month == dob_month) & (ref_day < dob_day)) {
            age = if age > 0 { age - 1 } else { 0 };
        }
        age >= min_age as u32
    }
}

fn is_digit(c: u8) -> bool {
    (c >= 48) & (c <= 57)
}

/// Decimal value of `len` ASCII digits starting at `start` (non-digits count as 0).
fn number<let N: u32>(s: [u8; N], start: u32, len: u32) -> u32 {
    let mut n: u32 = 0;
    for i in 0..4 {
        if i < len {
            let c = s[start + i];
            let d = if (c >= 48) & (c <= 57) { (c - 48) as u32 } else { 0 };
            n = n * 10 + d;
        }
    }
    n
}

// ── DG1 TLV parsing ───────────────────────────────────────────────────────────

/// Parse the EF.DG1 raw bytes and return the MRZ data.
///
/// DG1 structure (both lengths fit in one byte):
///
/// | byte    | value     | meaning                                  |
/// |---------|-----------|------------------------------------------|
/// | 0       | 61        | APPLICATION 1 (EF.DG1)                   |
/// | 1       | len + 3   | outer length                             |
/// | 2..4    | 5F 1F     | APPLICATION 31 (MRZ string)              |
/// | 4       | len       | MRZ length: 88 (TD3) or 90 (TD1)         |
/// | 5..5+len| ...       | the MRZ characters                       |
pub fn parse_dg1(dg1: [u8; DG1_MAX], dg1_len: u32) -> MrzData {
    assert(dg1[0] == 0x61, "DG1: expected APPLICATION 1 (0x61)");
    assert((dg1[2] == 0x5F) & (dg1[3] == 0x1F), "DG1: MRZ string (tag 0x5F1F) not found");
    let len = dg1[4] as u32; // MRZ length
    assert((len == 88) | (len == 90), "MRZ: unexpected total length (expected 88 or 90)");
    assert(dg1[1] as u32 == len + 3, "DG1: bad outer length");
    assert(dg1_len == len + 5, "DG1: bad length");

    let mut raw = [0; MRZ_MAX];
    for i in 0..MRZ_MAX {
        if i < len {
            raw[i] = dg1[5 + i]; // after the 5 header bytes
        }
    }
    MrzData { raw, len }
}
