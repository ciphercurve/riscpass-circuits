//! MRZ (Machine Readable Zone) parser for ICAO 9303 travel documents.
//!
//! Supports TD1 (ID cards, 3×30 chars) and TD3 (passports, 2×44 chars).

use crate::asn1::{parse_children, parse_tlv};
use anyhow::{anyhow, bail, Result};

#[derive(Debug, Clone)]
pub struct MrzData {
    pub document_type: String,
    pub country: String, // 3-letter issuing country code
    pub surname: String,
    pub given_names: Vec<String>,
    pub document_number: String,
    pub nationality: String,
    pub date_of_birth: String,  // YYMMDD
    pub sex: String,            // "M", "F", or "<"
    pub date_of_expiry: String, // YYMMDD
    pub optional_data: String,
    pub raw_mrz: String,
}

impl MrzData {
    pub fn full_name(&self) -> String {
        let mut parts = vec![self.surname.clone()];
        parts.extend_from_slice(&self.given_names);
        parts.join(" ")
    }

    /// Return `true` if the holder is at least `min_age` years old as of
    /// `reference_date` (format: "YYYYMMDD").  Does not reveal date of birth.
    pub fn is_age_over(&self, min_age: u8, reference_date: &str) -> Result<bool> {
        if self.date_of_birth.len() != 6 || reference_date.len() != 8 {
            bail!(
                "is_age_over: bad date format (dob={:?}, ref={:?})",
                self.date_of_birth,
                reference_date
            );
        }
        let ref_year: u32 = reference_date[..4].parse()?;
        let ref_month: u32 = reference_date[4..6].parse()?;
        let ref_day: u32 = reference_date[6..8].parse()?;

        // MRZ DOB: YYMMDD — interpret YY ≥ 30 as 19xx, < 30 as 20xx
        let dob_yy: u32 = self.date_of_birth[..2].parse()?;
        let dob_month: u32 = self.date_of_birth[2..4].parse()?;
        let dob_day: u32 = self.date_of_birth[4..6].parse()?;
        let dob_year: u32 = if dob_yy >= 30 {
            1900 + dob_yy
        } else {
            2000 + dob_yy
        };

        let mut age = ref_year.saturating_sub(dob_year);
        if (ref_month, ref_day) < (dob_month, dob_day) {
            age = age.saturating_sub(1);
        }
        Ok(age >= min_age as u32)
    }
}

// ── DG1 TLV parsing ───────────────────────────────────────────────────────────

/// Parse the EF.DG1 raw bytes and return the MRZ data.
///
/// DG1 structure:
///   APPLICATION 1 (0x61) {
///     APPLICATION 31 (0x5F 0x1F)  — MRZ UTF-8 string
///   }
pub fn parse_dg1(dg1_bytes: &[u8]) -> Result<MrzData> {
    let outer = parse_tlv(dg1_bytes)?;
    // Expect APPLICATION 1 (tag 0x61)
    if outer.tag != 0x61 {
        bail!(
            "DG1: expected APPLICATION 1 (0x61), got 0x{:02X}",
            outer.tag
        );
    }
    let children = parse_children(outer.value)?;
    for child in &children {
        // 0x5F is the first byte of the two-byte tag APPLICATION 31 (0x5F 0x1F).
        // Our parser stores only the first byte of multi-byte tags.
        if child.tag == 0x5F {
            let mrz_str = std::str::from_utf8(child.value)
                .map_err(|_| anyhow!("DG1: MRZ bytes are not valid UTF-8"))?;
            return parse_mrz_string(mrz_str);
        }
    }
    bail!("DG1: MRZ string (tag 0x5F1F) not found")
}

// ── MRZ string parsing ────────────────────────────────────────────────────────

/// Parse a raw MRZ string.  Accepts:
///   * TD3 — 2 lines × 44 chars (standard passports)
///   * TD1 — 3 lines × 30 chars (ID cards)
pub fn parse_mrz_string(mrz: &str) -> Result<MrzData> {
    let lines: Vec<&str> = mrz
        .lines()
        .map(|l| l.trim())
        .filter(|l| !l.is_empty())
        .collect();

    match lines.as_slice() {
        [l1, l2] if l1.len() == 44 && l2.len() == 44 => parse_td3(l1, l2),
        [l1, l2, l3] if l1.len() == 30 && l2.len() == 30 && l3.len() == 30 => parse_td1(l1, l2, l3),
        _ => {
            // Try as a single concatenated string
            let full: String = lines.join("");
            match full.len() {
                88 => parse_td3(&full[..44], &full[44..]),
                90 => parse_td1(&full[..30], &full[30..60], &full[60..]),
                n => bail!("MRZ: unexpected total length {} (expected 88 or 90)", n),
            }
        }
    }
}

// ── TD3 (passport, 2×44) ─────────────────────────────────────────────────────

fn parse_td3(l1: &str, l2: &str) -> Result<MrzData> {
    // Line 1: [0..2] type, [2..5] country, [5..44] name
    let doc_type = l1[..2].trim_end_matches('<').to_string();
    let country = l1[2..5].trim_end_matches('<').to_string();
    let (surname, given_names) = split_name(&l1[5..44]);

    // Line 2: [0..9] doc#, [9] chk, [10..13] nat, [13..19] DOB, [19] chk,
    //         [20] sex, [21..27] expiry, [27] chk, [28..42] optional, [42..44] chks
    let doc_number = l2[..9].trim_end_matches('<').to_string();
    let nationality = l2[10..13].trim_end_matches('<').to_string();
    let dob = l2[13..19].to_string();
    let sex = l2[20..21].to_string();
    let expiry = l2[21..27].to_string();
    let optional = l2[28..42].trim_end_matches('<').to_string();

    Ok(MrzData {
        document_type: doc_type,
        country,
        surname,
        given_names,
        document_number: doc_number,
        nationality,
        date_of_birth: dob,
        sex,
        date_of_expiry: expiry,
        optional_data: optional,
        raw_mrz: format!("{}{}", l1, l2),
    })
}

// ── TD1 (ID card, 3×30) ──────────────────────────────────────────────────────

fn parse_td1(l1: &str, l2: &str, l3: &str) -> Result<MrzData> {
    // Line 1: [0..2] type, [2..5] country, [5..14] doc#, [14] chk, [15..30] optional
    let doc_type = l1[..2].trim_end_matches('<').to_string();
    let country = l1[2..5].trim_end_matches('<').to_string();
    let doc_number = l1[5..14].trim_end_matches('<').to_string();
    let optional1 = l1[15..30].trim_end_matches('<').to_string();

    // Line 2: [0..6] DOB, [6] chk, [7] sex, [8..14] expiry, [14] chk,
    //         [15..18] nationality, [18..29] optional, [29] composite chk
    let dob = l2[..6].to_string();
    let sex = l2[7..8].to_string();
    let expiry = l2[8..14].to_string();
    let nationality = l2[15..18].trim_end_matches('<').to_string();

    // Line 3: name (30 chars)
    let (surname, given_names) = split_name(l3);

    Ok(MrzData {
        document_type: doc_type,
        country,
        surname,
        given_names,
        document_number: doc_number,
        nationality,
        date_of_birth: dob,
        sex,
        date_of_expiry: expiry,
        optional_data: optional1,
        raw_mrz: format!("{}{}{}", l1, l2, l3),
    })
}

// ── Helpers ───────────────────────────────────────────────────────────────────

/// Split a MRZ name field of the form "SURNAME<<GIVEN1<GIVEN2" into
/// `(surname, vec_of_given_names)`.
fn split_name(raw: &str) -> (String, Vec<String>) {
    let parts: Vec<&str> = raw.splitn(2, "<<").collect();
    let surname = parts
        .first()
        .map(|s| s.replace('<', " ").trim().to_string())
        .unwrap_or_default();
    let given_names = parts
        .get(1)
        .map(|s| {
            s.split('<')
                .map(|n| n.trim().to_string())
                .filter(|n| !n.is_empty())
                .collect()
        })
        .unwrap_or_default();
    (surname, given_names)
}
