//! X.509 certificate utilities.
//!
//! Provides a lightweight parser that extracts the fields needed for
//! the passport verification chain.

use std::fs;

use anyhow::{anyhow, bail, Result};

use crate::asn1::{parse_children, parse_oid, parse_tlv};

/// The fields extracted from an X.509 certificate that are needed for
/// chain verification and display.
#[derive(Debug, Clone)]
pub struct ParsedCert {
    /// Human-readable subject DN (e.g. "CN=CSCA-GERMANY, O=Bundesdruckerei GmbH, C=DE").
    pub subject_dn: String,
    /// Human-readable issuer DN.
    pub issuer_dn: String,
    /// notBefore decoded to a readable date string.
    pub not_before: String,
    /// notAfter decoded to a readable date string.
    pub not_after: String,
    /// Human-readable key type, e.g. "EC P-256", "RSA-2048".
    pub key_type: String,
    /// Human-readable signature algorithm name.
    pub sig_algorithm: String,
    /// OID of the signature algorithm (for dispatch).
    pub sig_algorithm_oid: String,
    /// OID of the digest algorithm used in the signature.
    /// For RSA-PSS this is extracted from the PSS params; for all other
    /// algorithms it is derived from the sig algorithm OID.
    pub sig_digest_oid: String,
    /// Raw DER bytes of the TBSCertificate (what was signed by the issuer).
    pub tbs_cert_der: Vec<u8>,
    /// Raw signature bytes (BIT STRING value, unused-bits byte removed).
    pub cert_signature: Vec<u8>,
    /// Raw DER bytes of the SubjectPublicKeyInfo.
    pub spki_der: Vec<u8>,
    /// OID of the public key algorithm.
    pub spki_algorithm_oid: String,
    /// OID of the EC curve (EC keys only), empty otherwise.
    pub spki_curve_oid: String,
    /// Serial number as a hex string.
    pub serial_hex: String,
}

/// Parse a DER-encoded X.509 certificate.
pub fn parse_cert_der(der: &[u8]) -> Result<ParsedCert> {
    // Certificate ::= SEQUENCE { TBSCertificate, AlgorithmIdentifier, BIT STRING }
    let cert_tlv = parse_tlv(der)?;
    if cert_tlv.tag != 0x30 {
        bail!(
            "Certificate: expected SEQUENCE (0x30), got 0x{:02X}",
            cert_tlv.tag
        );
    }

    // Walk top-level children to locate TBS, outer AlgId, and signature.
    // We need byte-accurate offsets so we walk manually.
    let cv = cert_tlv.value;
    let mut pos = 0usize;

    // Child 0: TBSCertificate
    if pos >= cv.len() {
        bail!("Certificate: empty body");
    }
    let tbs_tlv = parse_tlv(&cv[pos..])?;
    if tbs_tlv.tag != 0x30 {
        bail!(
            "Certificate child 0: expected TBSCertificate SEQUENCE, got 0x{:02X}",
            tbs_tlv.tag
        );
    }
    let tbs_start = pos;
    let tbs_end = pos + tbs_tlv.total_len;
    let tbs_cert_der = cv[tbs_start..tbs_end].to_vec();
    pos = tbs_end;

    // Child 1: outer AlgorithmIdentifier
    if pos >= cv.len() {
        bail!("Certificate: missing outer AlgorithmIdentifier");
    }
    let outer_alg_tlv = parse_tlv(&cv[pos..])?;
    if outer_alg_tlv.tag != 0x30 {
        bail!("Certificate child 1: expected AlgorithmIdentifier SEQUENCE");
    }
    let outer_alg_children = parse_children(outer_alg_tlv.value)?;
    let outer_alg_oid = if !outer_alg_children.is_empty() && outer_alg_children[0].tag == 0x06 {
        parse_oid(outer_alg_children[0].value)
    } else {
        bail!("Certificate outer AlgorithmIdentifier: missing OID");
    };
    pos += outer_alg_tlv.total_len;

    // Child 2: signature BIT STRING
    if pos >= cv.len() {
        bail!("Certificate: missing signature BIT STRING");
    }
    let sig_bs_tlv = parse_tlv(&cv[pos..])?;
    if sig_bs_tlv.tag != 0x03 {
        bail!(
            "Certificate: expected BIT STRING (0x03) for signature, got 0x{:02X}",
            sig_bs_tlv.tag
        );
    }
    let cert_signature = if sig_bs_tlv.value.is_empty() {
        Vec::new()
    } else {
        sig_bs_tlv.value[1..].to_vec() // skip unused-bits byte
    };

    // ── Parse TBSCertificate ─────────────────────────────────────────────────
    let (
        serial_hex,
        issuer_dn,
        not_before,
        not_after,
        subject_dn,
        spki_der,
        spki_algorithm_oid,
        spki_curve_oid,
        key_type,
    ) = parse_tbs(tbs_tlv.value)?;

    let sig_alg_name = oid_to_friendly_name(&outer_alg_oid).to_string();

    // Derive the digest OID for this certificate's signature.
    let sig_digest_oid = if outer_alg_oid == "1.2.840.113549.1.1.10" {
        // RSA-PSS: try to parse hash OID from PSS params; fall back to SHA-256.
        extract_pss_hash_oid(&outer_alg_children)
            .unwrap_or_else(|_| "2.16.840.1.101.3.4.2.1".to_string())
    } else {
        sig_alg_to_digest_oid(&outer_alg_oid).to_string()
    };

    Ok(ParsedCert {
        subject_dn,
        issuer_dn,
        not_before,
        not_after,
        key_type,
        sig_algorithm: sig_alg_name,
        sig_algorithm_oid: outer_alg_oid,
        sig_digest_oid,
        tbs_cert_der,
        cert_signature,
        spki_der,
        spki_algorithm_oid,
        spki_curve_oid,
        serial_hex,
    })
}

/// Parse the interior of a TBSCertificate value.
///
/// Returns: (serial_hex, issuer_dn, not_before, not_after, subject_dn,
///           spki_der, spki_alg_oid, spki_curve_oid, key_type)
#[allow(clippy::type_complexity)]
fn parse_tbs(
    tbs_value: &[u8],
) -> Result<(
    String,
    String,
    String,
    String,
    String,
    Vec<u8>,
    String,
    String,
    String,
)> {
    let mut serial_hex = String::new();
    let mut issuer_dn = String::new();
    let mut not_before = String::new();
    let mut not_after = String::new();
    let mut subject_dn = String::new();
    let mut spki_der: Vec<u8> = Vec::new();
    let mut spki_algorithm_oid = String::new();
    let mut spki_curve_oid = String::new();
    let mut key_type = String::new();

    // State machine to identify which SEQUENCE we are looking at.
    let mut seen_sig_alg = false; // first SEQUENCE{OID, ...}
    let mut seen_issuer = false; // first SEQUENCE{SET, ...}
    let mut seen_validity = false; // SEQUENCE{time, time}
    let mut seen_subject = false; // second SEQUENCE{SET, ...}

    let mut pos = 0usize;
    while pos < tbs_value.len() {
        if tbs_value[pos] == 0x00 {
            pos += 1;
            continue;
        }
        let tag = tbs_value[pos];
        let tlv = parse_tlv(&tbs_value[pos..])?;

        match tag {
            0xA0 => {
                // [0] EXPLICIT version – skip
            }
            0x02 => {
                // serialNumber INTEGER (only before any SEQUENCE children)
                if serial_hex.is_empty() {
                    serial_hex = hex::encode(tlv.value);
                }
            }
            0x30 => {
                // SEQUENCE – figure out which field by contents
                let inner = parse_children(tlv.value)
                    .map_err(|e| anyhow!("TBS SEQUENCE at offset {}: {}", pos, e))?;

                if inner.is_empty() {
                    pos += tlv.total_len;
                    continue;
                }

                // AlgorithmIdentifier: starts with OID
                if inner[0].tag == 0x06 && !seen_sig_alg {
                    seen_sig_alg = true;
                    pos += tlv.total_len;
                    continue;
                }

                // Name: starts with SET (RDNSequence)
                if inner[0].tag == 0x31 && !seen_issuer {
                    seen_issuer = true;
                    issuer_dn = parse_name_value(tlv.value)?;
                    pos += tlv.total_len;
                    continue;
                }

                // Validity: two time-type children
                if inner.len() >= 2
                    && (inner[0].tag == 0x17 || inner[0].tag == 0x18)
                    && (inner[1].tag == 0x17 || inner[1].tag == 0x18)
                    && !seen_validity
                {
                    seen_validity = true;
                    not_before = decode_time(inner[0].tag, inner[0].value);
                    not_after = decode_time(inner[1].tag, inner[1].value);
                    pos += tlv.total_len;
                    continue;
                }

                // Subject: second Name (starts with SET)
                if inner[0].tag == 0x31 && seen_issuer && !seen_subject {
                    seen_subject = true;
                    subject_dn = parse_name_value(tlv.value)?;
                    pos += tlv.total_len;
                    continue;
                }

                // SubjectPublicKeyInfo: SEQUENCE { AlgorithmIdentifier, BIT STRING }
                // The AlgorithmIdentifier itself starts with OID.
                if inner.len() >= 2 && inner[0].tag == 0x30 && inner[1].tag == 0x03 && seen_subject
                {
                    // Capture the raw SPKI DER (includes tag + length + value)
                    spki_der = tbs_value[pos..pos + tlv.total_len].to_vec();

                    let alg_inner = parse_children(inner[0].value)?;
                    if !alg_inner.is_empty() && alg_inner[0].tag == 0x06 {
                        spki_algorithm_oid = parse_oid(alg_inner[0].value);
                    }
                    if alg_inner.len() >= 2 && alg_inner[1].tag == 0x06 {
                        spki_curve_oid = parse_oid(alg_inner[1].value);
                    }

                    // inner[1] is the BIT STRING; value[0] is unused-bits byte
                    let key_content = if inner[1].value.is_empty() {
                        &[][..]
                    } else {
                        &inner[1].value[1..]
                    };
                    key_type =
                        determine_key_type(&spki_algorithm_oid, &spki_curve_oid, key_content)?;
                    pos += tlv.total_len;
                    continue;
                }

                // AlgorithmIdentifier appearing after sig_alg (e.g. second OID-starting SEQUENCE)
                // — skip it.
            }
            _ => {
                // [1], [2], [3] context-specific fields — skip
            }
        }

        pos += tlv.total_len;
    }

    if spki_der.is_empty() {
        bail!("TBSCertificate: SubjectPublicKeyInfo not found");
    }

    Ok((
        serial_hex,
        issuer_dn,
        not_before,
        not_after,
        subject_dn,
        spki_der,
        spki_algorithm_oid,
        spki_curve_oid,
        key_type,
    ))
}

/// Load a certificate from a file path (auto-detect PEM or DER).
/// Returns `(ParsedCert, raw_der_bytes)`.
pub fn load_cert_from_path(path: &str) -> Result<(ParsedCert, Vec<u8>)> {
    let raw = fs::read(path).map_err(|e| anyhow!("Failed to read {}: {}", path, e))?;
    let der = pem_or_der(&raw)?;
    let parsed = parse_cert_der(&der)?;
    Ok((parsed, der))
}

/// If `data` starts with `-----BEGIN`, decode the first PEM block;
/// otherwise return a copy of `data` as DER.
pub fn pem_or_der(data: &[u8]) -> Result<Vec<u8>> {
    if data.starts_with(b"-----BEGIN") {
        let text = std::str::from_utf8(data).map_err(|_| anyhow!("PEM file is not valid UTF-8"))?;
        decode_pem(text)
    } else {
        Ok(data.to_vec())
    }
}

/// Decode the first PEM block from a string.
fn decode_pem(text: &str) -> Result<Vec<u8>> {
    let mut in_block = false;
    let mut b64 = String::new();
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with("-----BEGIN") {
            in_block = true;
            continue;
        }
        if line.starts_with("-----END") {
            break;
        }
        if in_block {
            b64.push_str(line);
        }
    }
    if b64.is_empty() {
        bail!("No PEM data found");
    }
    base64_decode(&b64)
}

/// Minimal standard base64 decoder (no external dependency).
fn base64_decode(input: &str) -> Result<Vec<u8>> {
    const TABLE: [i8; 256] = {
        let mut t = [-1i8; 256];
        let chars = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut i = 0usize;
        while i < 64 {
            t[chars[i] as usize] = i as i8;
            i += 1;
        }
        t
    };

    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() * 3 / 4);
    let mut buf = 0u32;
    let mut bits = 0u8;

    for &b in bytes {
        if b == b'=' || b == b'\n' || b == b'\r' || b == b' ' {
            continue;
        }
        let v = TABLE[b as usize];
        if v < 0 {
            bail!("Invalid base64 character: {}", b as char);
        }
        buf = (buf << 6) | (v as u32);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((buf >> bits) as u8);
            buf &= (1 << bits) - 1;
        }
    }
    Ok(out)
}

/// Map a well-known algorithm or curve OID to a human-readable name.
pub fn oid_to_friendly_name(oid: &str) -> &'static str {
    match oid {
        // Hash algorithms
        "1.3.14.3.2.26" => "SHA-1",
        "2.16.840.1.101.3.4.2.4" => "SHA-224",
        "2.16.840.1.101.3.4.2.1" => "SHA-256",
        "2.16.840.1.101.3.4.2.2" => "SHA-384",
        "2.16.840.1.101.3.4.2.3" => "SHA-512",
        // RSA
        "1.2.840.113549.1.1.1" => "RSA",
        "1.2.840.113549.1.1.5" => "RSA-SHA1",
        "1.2.840.113549.1.1.10" => "RSA-PSS",
        "1.2.840.113549.1.1.11" => "RSA-SHA256",
        "1.2.840.113549.1.1.12" => "RSA-SHA384",
        "1.2.840.113549.1.1.13" => "RSA-SHA512",
        // ECDSA
        "1.2.840.10045.2.1" => "EC",
        "1.2.840.10045.4.3.1" => "ECDSA-SHA224",
        "1.2.840.10045.4.3.2" => "ECDSA-SHA256",
        "1.2.840.10045.4.3.3" => "ECDSA-SHA384",
        "1.2.840.10045.4.3.4" => "ECDSA-SHA512",
        // EC curves
        "1.2.840.10045.3.1.7" => "P-256",
        "1.3.132.0.34" => "P-384",
        "1.3.132.0.35" => "P-521",
        "1.3.36.3.3.2.8.1.1.7" => "brainpoolP256r1",
        "1.3.36.3.3.2.8.1.1.11" => "brainpoolP384r1",
        "1.3.36.3.3.2.8.1.1.13" => "brainpoolP512r1",
        _ => "unknown",
    }
}

// ── Internal helpers ──────────────────────────────────────────────────────────

/// Parse a Name (SEQUENCE OF RDNSequence) *value* bytes into a human-readable string.
/// The caller passes the raw value bytes of the outer SEQUENCE.
fn parse_name_value(value: &[u8]) -> Result<String> {
    // Name is SEQUENCE OF SET OF SEQUENCE { OID, value }
    let rdns = parse_children(value)?;
    let mut parts: Vec<String> = Vec::new();
    for rdn in &rdns {
        if rdn.tag != 0x31 {
            continue;
        }
        let attrs = parse_children(rdn.value)?;
        for attr in &attrs {
            if attr.tag != 0x30 {
                continue;
            }
            let kv = parse_children(attr.value)?;
            if kv.len() < 2 || kv[0].tag != 0x06 {
                continue;
            }
            let oid = parse_oid(kv[0].value);
            let short = rdn_oid_to_name(&oid);
            let val = decode_string_value(kv[1].tag, kv[1].value);
            parts.push(format!("{}={}", short, val));
        }
    }
    // Parts are already in issuer-to-subject order; reverse to most-specific-first.
    parts.reverse();
    Ok(parts.join(", "))
}

fn rdn_oid_to_name(oid: &str) -> &'static str {
    match oid {
        "2.5.4.3" => "CN",
        "2.5.4.4" => "SN",
        "2.5.4.5" => "serialNumber",
        "2.5.4.6" => "C",
        "2.5.4.7" => "L",
        "2.5.4.8" => "ST",
        "2.5.4.9" => "street",
        "2.5.4.10" => "O",
        "2.5.4.11" => "OU",
        "2.5.4.12" => "title",
        "2.5.4.42" => "GN",
        "1.2.840.113549.1.9.1" => "emailAddress",
        "0.9.2342.19200300.100.1.25" => "DC",
        _ => "?",
    }
}

fn decode_string_value(tag: u8, value: &[u8]) -> String {
    match tag {
        // PrintableString, TeletexString, IA5String, VisibleString, etc.
        0x13 | 0x14 | 0x16 | 0x1A | 0x1B | 0x19 => String::from_utf8_lossy(value).into_owned(),
        0x0C => String::from_utf8_lossy(value).into_owned(), // UTF8String
        0x1E => {
            // BMPString: UTF-16 BE
            let words: Vec<u16> = value
                .chunks_exact(2)
                .map(|c| u16::from_be_bytes([c[0], c[1]]))
                .collect();
            String::from_utf16_lossy(&words)
        }
        _ => hex::encode(value),
    }
}

fn decode_time(tag: u8, value: &[u8]) -> String {
    let s = String::from_utf8_lossy(value);
    match tag {
        0x17 => {
            // UTCTime: YYMMDDHHMMSSZ
            if s.len() >= 6 {
                let yy: u32 = s[..2].parse().unwrap_or(0);
                let year = if yy >= 50 { 1900 + yy } else { 2000 + yy };
                format!("{}-{}-{}", year, &s[2..4], &s[4..6])
            } else {
                s.into_owned()
            }
        }
        0x18 => {
            // GeneralizedTime: YYYYMMDDHHMMSSZ
            if s.len() >= 8 {
                format!("{}-{}-{}", &s[..4], &s[4..6], &s[6..8])
            } else {
                s.into_owned()
            }
        }
        _ => s.into_owned(),
    }
}

fn determine_key_type(alg_oid: &str, curve_oid: &str, key_bytes: &[u8]) -> Result<String> {
    match alg_oid {
        "1.2.840.113549.1.1.1" => {
            let bits = estimate_rsa_bits(key_bytes);
            Ok(format!("RSA-{}", bits))
        }
        "1.2.840.10045.2.1" => {
            let curve = match curve_oid {
                "1.2.840.10045.3.1.7" => "P-256",
                "1.3.132.0.34" => "P-384",
                "1.3.132.0.35" => "P-521",
                "1.3.36.3.3.2.8.1.1.7" => "brainpoolP256r1",
                "1.3.36.3.3.2.8.1.1.11" => "brainpoolP384r1",
                "1.3.36.3.3.2.8.1.1.13" => "brainpoolP512r1",
                other => other,
            };
            Ok(format!("EC {}", curve))
        }
        other => Ok(format!("Unknown ({})", other)),
    }
}

/// For RSA-PSS AlgorithmIdentifier params, extract the hashAlgorithm OID.
/// `alg_children` = the children of the outer AlgorithmIdentifier SEQUENCE
/// (i.e. [OID, PSS-params-SEQUENCE]).
fn extract_pss_hash_oid(alg_children: &[crate::asn1::Tlv]) -> Result<String> {
    // alg_children[0] = OID, alg_children[1] = PSS params SEQUENCE
    if alg_children.len() < 2 || alg_children[1].tag != 0x30 {
        bail!("PSS params absent or not a SEQUENCE");
    }
    let params = parse_children(alg_children[1].value)?;
    // RSASSA-PSS-params ::= SEQUENCE {
    //   hashAlgorithm   [0] EXPLICIT HashAlgorithm DEFAULT sha1,
    //   maskGenAlg      [1] EXPLICIT MaskGenAlgorithm,
    //   saltLength      [2] EXPLICIT INTEGER,
    //   trailerField    [3] EXPLICIT INTEGER
    // }
    for p in &params {
        if p.tag == 0xA0 {
            // [0] EXPLICIT hashAlgorithm
            let inner = parse_tlv(p.value)?;
            if inner.tag == 0x30 {
                let ic = parse_children(inner.value)?;
                if !ic.is_empty() && ic[0].tag == 0x06 {
                    return Ok(parse_oid(ic[0].value));
                }
            }
        }
    }
    bail!("hashAlgorithm not found in PSS params")
}

/// Derive the digest OID from a combined signature algorithm OID.
/// Used for all non-PSS algorithms where the digest is encoded in the sig OID.
pub fn sig_alg_to_digest_oid(sig_alg_oid: &str) -> &'static str {
    match sig_alg_oid {
        "1.2.840.113549.1.1.5" => "1.3.14.3.2.26", // RSA-SHA1
        "1.2.840.113549.1.1.11" => "2.16.840.1.101.3.4.2.1", // RSA-SHA256
        "1.2.840.113549.1.1.12" => "2.16.840.1.101.3.4.2.2", // RSA-SHA384
        "1.2.840.113549.1.1.13" => "2.16.840.1.101.3.4.2.3", // RSA-SHA512
        "1.2.840.10045.4.3.1" => "2.16.840.1.101.3.4.2.4", // ECDSA-SHA224
        "1.2.840.10045.4.3.2" => "2.16.840.1.101.3.4.2.1", // ECDSA-SHA256
        "1.2.840.10045.4.3.3" => "2.16.840.1.101.3.4.2.2", // ECDSA-SHA384
        "1.2.840.10045.4.3.4" => "2.16.840.1.101.3.4.2.3", // ECDSA-SHA512
        _ => "2.16.840.1.101.3.4.2.1",             // default SHA-256
    }
}

fn estimate_rsa_bits(key_content: &[u8]) -> usize {
    if let Ok(seq) = parse_tlv(key_content) {
        if seq.tag == 0x30 {
            if let Ok(children) = parse_children(seq.value) {
                if !children.is_empty() && children[0].tag == 0x02 {
                    let modulus = children[0].value;
                    let effective = modulus.iter().position(|&b| b != 0).unwrap_or(0);
                    let significant = &modulus[effective..];
                    if !significant.is_empty() {
                        let msb = significant[0];
                        let bit_len =
                            (significant.len() - 1) * 8 + (8 - msb.leading_zeros() as usize);
                        return match bit_len {
                            0..=1024 => 1024,
                            1025..=2048 => 2048,
                            2049..=3072 => 3072,
                            _ => 4096,
                        };
                    }
                }
            }
        }
    }
    0
}
