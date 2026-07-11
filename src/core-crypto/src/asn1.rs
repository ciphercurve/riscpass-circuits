//! Minimal DER TLV parser.
//!
//! Supports:
//! - Multi-byte tags (only the first byte is exposed as `tag` for simplicity,
//!   which is sufficient for all tags encountered in ICAO 9303 structures).
//! - Multi-byte length encodings (definite form only).

use anyhow::{anyhow, bail, Result};

/// A single DER TLV item. The `value` slice borrows from the input buffer.
#[derive(Debug, Clone)]
pub struct Tlv<'a> {
    /// First tag byte.
    pub tag: u8,
    /// The raw value bytes (not including tag or length).
    pub value: &'a [u8],
    /// Total byte span consumed: tag_bytes + length_bytes + value_len.
    pub total_len: usize,
}

/// Parse one TLV from the beginning of `data`.
pub fn parse_tlv<'a>(data: &'a [u8]) -> Result<Tlv<'a>> {
    if data.is_empty() {
        bail!("parse_tlv: empty input");
    }

    let mut pos = 0usize;

    // --- Tag ---
    let tag = data[pos];
    pos += 1;

    // Handle multi-byte tags: if the low 5 bits are all set, subsequent bytes
    // are part of the tag. We only expose the first byte but skip correctly.
    if tag & 0x1F == 0x1F {
        while pos < data.len() {
            let b = data[pos];
            pos += 1;
            if b & 0x80 == 0 {
                break;
            }
            if pos >= data.len() {
                bail!("parse_tlv: unterminated multi-byte tag");
            }
        }
    }

    if pos >= data.len() {
        bail!("parse_tlv: no length byte");
    }

    // --- Length ---
    let len: usize = if data[pos] & 0x80 == 0 {
        // Short form
        let l = data[pos] as usize;
        pos += 1;
        l
    } else {
        // Long form
        let num_bytes = (data[pos] & 0x7F) as usize;
        pos += 1;
        if num_bytes == 0 {
            bail!("parse_tlv: indefinite length not supported");
        }
        if num_bytes > 4 {
            bail!("parse_tlv: length field too large ({} bytes)", num_bytes);
        }
        if pos + num_bytes > data.len() {
            bail!("parse_tlv: not enough bytes for length");
        }
        let mut l = 0usize;
        for i in 0..num_bytes {
            l = (l << 8) | (data[pos + i] as usize);
        }
        pos += num_bytes;
        l
    };

    if pos + len > data.len() {
        bail!(
            "parse_tlv: value extends beyond buffer (need {}, have {})",
            len,
            data.len() - pos
        );
    }

    Ok(Tlv {
        tag,
        value: &data[pos..pos + len],
        total_len: pos + len,
    })
}

/// Parse the contents of a SEQUENCE, SET, or other constructed TLV as a list
/// of child TLVs. `data` is the *value* bytes of the parent TLV.
pub fn parse_children<'a>(data: &'a [u8]) -> Result<Vec<Tlv<'a>>> {
    let mut items: Vec<Tlv> = Vec::new();
    let mut pos = 0usize;
    while pos < data.len() {
        // Skip stray padding / zero bytes
        if data[pos] == 0x00 {
            pos += 1;
            continue;
        }
        let tlv = parse_tlv(&data[pos..])
            .map_err(|e| anyhow!("parse_children at offset {}: {}", pos, e))?;
        let total = tlv.total_len;
        items.push(Tlv {
            tag: tlv.tag,
            value: tlv.value,
            total_len: total,
        });
        pos += total;
    }
    Ok(items)
}

/// Decode a DER OID value (not including tag/length) into dotted-decimal notation.
pub fn parse_oid(value_bytes: &[u8]) -> String {
    if value_bytes.is_empty() {
        return String::new();
    }

    let mut components: Vec<u64> = Vec::new();

    // First byte encodes the first two arcs: first = byte / 40, second = byte % 40
    let first = value_bytes[0] as u64;
    components.push(first / 40);
    components.push(first % 40);

    // Remaining bytes: base-128 big-endian encoding
    let mut acc: u64 = 0;
    for &b in &value_bytes[1..] {
        acc = (acc << 7) | ((b & 0x7F) as u64);
        if b & 0x80 == 0 {
            components.push(acc);
            acc = 0;
        }
    }

    components
        .iter()
        .map(|c| c.to_string())
        .collect::<Vec<_>>()
        .join(".")
}

/// Decode a DER INTEGER value (not including tag/length) as a `usize`.
/// Handles leading 0x00 padding bytes used for positive integers.
pub fn parse_integer_as_usize(value_bytes: &[u8]) -> usize {
    let mut result = 0usize;
    for &b in value_bytes {
        result = (result << 8) | (b as usize);
    }
    result
}

/// Re-encode a TLV with its original first tag byte replaced by `new_tag`,
/// keeping all other bytes unchanged.
///
/// Used when constructing the signed-attributes message: replace 0xA0 → 0x31.
pub fn retag_tlv(original_tlv_bytes: &[u8], new_tag: u8) -> Result<Vec<u8>> {
    if original_tlv_bytes.is_empty() {
        bail!("retag_tlv: empty input");
    }
    let mut out = original_tlv_bytes.to_vec();
    out[0] = new_tag;
    Ok(out)
}

/// Return the total byte span of the first TLV starting at `data[0]`.
pub fn tlv_total_len(data: &[u8]) -> Result<usize> {
    Ok(parse_tlv(data)?.total_len)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_oid_sha256() {
        // SHA-256 OID: 2.16.840.1.101.3.4.2.1
        let bytes = [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];
        assert_eq!(parse_oid(&bytes), "2.16.840.1.101.3.4.2.1");
    }

    #[test]
    fn test_parse_integer() {
        assert_eq!(parse_integer_as_usize(&[0x00, 0x03]), 3);
        assert_eq!(parse_integer_as_usize(&[0x01]), 1);
    }

    #[test]
    fn test_parse_tlv_simple() {
        // BOOLEAN TRUE: 01 01 FF
        let data = [0x01u8, 0x01, 0xFF];
        let tlv = parse_tlv(&data).unwrap();
        assert_eq!(tlv.tag, 0x01);
        assert_eq!(tlv.value, &[0xFF]);
        assert_eq!(tlv.total_len, 3);
    }

    #[test]
    fn test_parse_tlv_long_length() {
        // Tag 0x04, length 256 = 0x82 0x01 0x00
        let mut data = vec![0x04u8, 0x82, 0x01, 0x00];
        data.extend(vec![0xAAu8; 256]);
        let tlv = parse_tlv(&data).unwrap();
        assert_eq!(tlv.tag, 0x04);
        assert_eq!(tlv.value.len(), 256);
        assert_eq!(tlv.total_len, 4 + 256);
    }
}
