//! SOD / CMS SignedData parsing.
//!
//! Parses the raw EF.SOD bytes (which may start with the ICAO 0x77 outer TLV)
//! and extracts everything needed for verification.

use std::collections::HashMap;

use anyhow::{anyhow, bail, Result};

use crate::asn1::{parse_children, parse_oid, parse_tlv, retag_tlv};
use crate::verify::compute_hash;

/// CMS `signedData` content type.
const OID_SIGNED_DATA: &str = "1.2.840.113549.1.7.2";
/// ICAO 9303 LDS Security Object content type (`id-icao-mrtd-security-ldsSecurityObject`).
pub const OID_LDS_SECURITY_OBJECT: &str = "2.23.136.1.1.1";
/// CMS signed attribute `contentType` (RFC 5652, 11.1).
const OID_ATTR_CONTENT_TYPE: &str = "1.2.840.113549.1.9.3";
/// CMS signed attribute `messageDigest` (RFC 5652, 11.2).
const OID_ATTR_MESSAGE_DIGEST: &str = "1.2.840.113549.1.9.4";

/// All data extracted from the EF.SOD needed for verification.
#[derive(Debug)]
pub struct ParsedSod {
    /// Raw DER bytes of the Document Signer Certificate.
    pub dsc_cert_der: Vec<u8>,
    /// OID of the hash algorithm used for DG hashes (from LDSSecurityObject).
    pub hash_algorithm_oid: String,
    /// Map from DG number to the stored hash bytes.
    pub dg_hashes: HashMap<u8, Vec<u8>>,
    /// OID of the signature algorithm recorded in signerInfo.
    pub signature_algorithm_oid: String,
    /// OID of the digest algorithm recorded in signerInfo.
    pub digest_algorithm_oid: String,
    /// Raw signature bytes from signerInfo.
    pub signer_info_signature: Vec<u8>,
    /// The actual bytes the signature covers:
    /// - signedAttrs present → DER(signedAttrs) with tag 0xA0 replaced by 0x31
    /// - signedAttrs absent  → raw eContent bytes
    pub signed_data_bytes: Vec<u8>,
    /// Raw eContent bytes (the DER LDSSecurityObject holding `dg_hashes`).
    pub econtent_bytes: Vec<u8>,
    /// OID of encapContentInfo.eContentType.
    pub econtent_type_oid: String,
    /// True when signedAttrs were present in signerInfo.
    pub has_signed_attrs: bool,
    /// The raw signed-attrs bytes with their original 0xA0 tag (for verbose display).
    pub signed_attrs_raw: Option<Vec<u8>>,
}

/// Parse the raw EF.SOD bytes and return a `ParsedSod`.
pub fn parse_sod(raw: &[u8]) -> Result<ParsedSod> {
    // ── Step 1: Strip the 0x77 ICAO wrapper if present ──────────────────────
    let cms_bytes: &[u8] = if raw.first() == Some(&0x77) {
        let outer = parse_tlv(raw)?;
        outer.value
    } else {
        raw
    };

    // ── Step 2: ContentInfo ::= SEQUENCE { OID, [0] EXPLICIT SignedData } ───
    let ci_tlv = parse_tlv(cms_bytes)?;
    if ci_tlv.tag != 0x30 {
        bail!(
            "ContentInfo: expected SEQUENCE (0x30), got 0x{:02X}",
            ci_tlv.tag
        );
    }
    let ci_children = parse_children(ci_tlv.value)?;
    if ci_children.len() < 2 {
        bail!(
            "ContentInfo: expected OID + [0] content, got {} children",
            ci_children.len()
        );
    }

    // ci_children[0] = contentType OID
    if ci_children[0].tag != 0x06 {
        bail!(
            "ContentInfo child 0: expected OID (0x06), got 0x{:02X}",
            ci_children[0].tag
        );
    }
    let content_type_oid = parse_oid(ci_children[0].value);
    if content_type_oid != OID_SIGNED_DATA {
        bail!(
            "ContentInfo: expected signedData OID (1.2.840.113549.1.7.2), got {}",
            content_type_oid
        );
    }

    // ci_children[1] = [0] EXPLICIT wrapping SignedData
    if ci_children[1].tag != 0xA0 {
        bail!(
            "ContentInfo child 1: expected [0] EXPLICIT (0xA0), got 0x{:02X}",
            ci_children[1].tag
        );
    }
    let sd_tlv = parse_tlv(ci_children[1].value)?;
    if sd_tlv.tag != 0x30 {
        bail!(
            "SignedData: expected SEQUENCE (0x30), got 0x{:02X}",
            sd_tlv.tag
        );
    }

    // ── Step 3: Walk SignedData ──────────────────────────────────────────────
    // SignedData ::= SEQUENCE {
    //   version           CMSVersion,          -- INTEGER
    //   digestAlgorithms  DigestAlgorithmIds,  -- SET OF
    //   encapContentInfo  EncapsulatedCI,      -- SEQUENCE
    //   certificates [0] IMPLICIT OPTIONAL,    -- tag 0xA0
    //   crls         [1] IMPLICIT OPTIONAL,    -- tag 0xA1
    //   signerInfos       SignerInfos }         -- SET OF
    //
    // We identify fields by tag rather than position.

    let sd_value = sd_tlv.value;
    let mut pos = 0usize;

    let mut digest_algos_raw: Option<Vec<u8>> = None;
    let mut encap_ci_raw: Option<Vec<u8>> = None;
    let mut certs_raw: Option<Vec<u8>> = None;
    let mut signer_infos_raw: Option<Vec<u8>> = None;
    let mut seen_sets = 0u8; // counts 0x31 (SET) children

    while pos < sd_value.len() {
        if sd_value[pos] == 0x00 {
            pos += 1;
            continue;
        }
        let tag = sd_value[pos];
        let tlv = parse_tlv(&sd_value[pos..])?;
        let end = pos + tlv.total_len;

        match tag {
            0x02 => { /* version INTEGER – skip */ }
            0x31 => {
                // SET OF – first is digestAlgorithms, last is signerInfos
                seen_sets += 1;
                if seen_sets == 1 {
                    digest_algos_raw = Some(sd_value[pos..end].to_vec());
                } else {
                    signer_infos_raw = Some(sd_value[pos..end].to_vec());
                }
            }
            0x30 => {
                // SEQUENCE – encapContentInfo
                encap_ci_raw = Some(sd_value[pos..end].to_vec());
            }
            0xA0 => {
                // [0] IMPLICIT certificates
                certs_raw = Some(sd_value[pos..end].to_vec());
            }
            0xA1 => { /* [1] IMPLICIT CRLs – skip */ }
            _ => {}
        }
        pos = end;
    }

    let digest_algos_bytes =
        digest_algos_raw.ok_or_else(|| anyhow!("SignedData: digestAlgorithms SET not found"))?;
    let encap_ci_bytes =
        encap_ci_raw.ok_or_else(|| anyhow!("SignedData: encapContentInfo not found"))?;
    let certs_bytes = certs_raw.ok_or_else(|| anyhow!("SignedData: certificates [0] not found"))?;
    let si_bytes =
        signer_infos_raw.ok_or_else(|| anyhow!("SignedData: signerInfos SET not found"))?;

    // ── digestAlgorithms ────────────────────────────────────────────────────
    // We only need it for later cross-check; the LDS object has the real hash OID.
    let _digest_alg_oid = {
        let da_tlv = parse_tlv(&digest_algos_bytes)?;
        let da_children = parse_children(da_tlv.value)?;
        if !da_children.is_empty() && da_children[0].tag == 0x30 {
            let alg_inner = parse_children(da_children[0].value)?;
            if !alg_inner.is_empty() && alg_inner[0].tag == 0x06 {
                parse_oid(alg_inner[0].value)
            } else {
                String::new()
            }
        } else {
            String::new()
        }
    };

    // ── encapContentInfo ────────────────────────────────────────────────────
    // SEQUENCE { eContentType OID, [0] EXPLICIT OCTET STRING }
    let eci_tlv = parse_tlv(&encap_ci_bytes)?;
    let eci_children = parse_children(eci_tlv.value)?;
    if eci_children.len() < 2 {
        bail!("encapContentInfo: expected at least 2 children");
    }
    if eci_children[1].tag != 0xA0 {
        bail!(
            "encapContentInfo child 1: expected [0] EXPLICIT (0xA0), got 0x{:02X}",
            eci_children[1].tag
        );
    }
    if eci_children[0].tag != 0x06 {
        bail!(
            "encapContentInfo child 0: expected OID (0x06), got 0x{:02X}",
            eci_children[0].tag
        );
    }
    let econtent_type_oid = parse_oid(eci_children[0].value);
    let econtent_os = parse_tlv(eci_children[1].value)?;
    if econtent_os.tag != 0x04 {
        bail!(
            "eContent: expected OCTET STRING (0x04), got 0x{:02X}",
            econtent_os.tag
        );
    }
    let econtent_bytes = econtent_os.value.to_vec();

    // ── Parse LDSSecurityObject ─────────────────────────────────────────────
    let (hash_algorithm_oid, dg_hashes) = parse_lds_security_object(&econtent_bytes)?;

    // ── Extract DSC from certificates [0] ───────────────────────────────────
    let certs_tlv = parse_tlv(&certs_bytes)?;
    let dsc_cert_der = extract_first_cert(certs_tlv.value)?;

    // ── Parse signerInfos ───────────────────────────────────────────────────
    let si_set_tlv = parse_tlv(&si_bytes)?;
    let si_set_children = parse_children(si_set_tlv.value)?;
    if si_set_children.is_empty() {
        bail!("signerInfos SET is empty");
    }

    // Use the first SignerInfo.
    let (digest_algorithm_oid, signature_algorithm_oid, signer_info_signature, signed_attrs_raw) =
        parse_signer_info(si_set_children[0].value)?;

    // ── Compute what the signature covers ───────────────────────────────────
    let (has_signed_attrs, signed_data_bytes) = match &signed_attrs_raw {
        Some(sa_raw) => {
            // Replace 0xA0 → 0x31 (SET)
            let retagged = retag_tlv(sa_raw, 0x31)?;
            (true, retagged)
        }
        None => (false, econtent_bytes.clone()),
    };

    Ok(ParsedSod {
        dsc_cert_der,
        hash_algorithm_oid,
        dg_hashes,
        signature_algorithm_oid,
        digest_algorithm_oid,
        signer_info_signature,
        signed_data_bytes,
        econtent_bytes,
        econtent_type_oid,
        has_signed_attrs,
        signed_attrs_raw,
    })
}

/// Binds the signed bytes to the data-group hash list.
///
/// The DSC signature covers `signed_data_bytes`. With signedAttrs present (the
/// normal case for passports) that is only the attribute set, so the
/// LDSSecurityObject in eContent, and with it every DG hash, is authenticated
/// solely through the `messageDigest` attribute. This checks, per RFC 5652
/// section 5.4 and ICAO 9303-10:
///
/// - eContentType is the LDS Security Object;
/// - exactly one `contentType` attribute, equal to eContentType;
/// - exactly one `messageDigest` attribute, equal to the signerInfo digest of eContent.
///
/// Without this, the signedAttrs and signature of any genuine passport could be
/// reused with an arbitrary hash list, and so with arbitrary DG1 data.
pub fn verify_signed_attributes(sod: &ParsedSod) -> Result<()> {
    if sod.econtent_type_oid != OID_LDS_SECURITY_OBJECT {
        bail!(
            "eContentType is {}, expected LDS Security Object ({})",
            sod.econtent_type_oid,
            OID_LDS_SECURITY_OBJECT
        );
    }
    let Some(attrs_raw) = &sod.signed_attrs_raw else {
        // No signedAttrs: the signature covers eContent directly.
        return Ok(());
    };

    let mut content_type: Option<String> = None;
    let mut message_digest: Option<Vec<u8>> = None;
    for (oid, values) in parse_signed_attributes(attrs_raw)? {
        let [value] = values.as_slice() else {
            bail!("signed attribute {} must have exactly one value", oid);
        };
        match oid.as_str() {
            OID_ATTR_CONTENT_TYPE => {
                let tlv = parse_tlv(value)?;
                if tlv.tag != 0x06 {
                    bail!("contentType attribute: expected OID");
                }
                if content_type.replace(parse_oid(tlv.value)).is_some() {
                    bail!("duplicate contentType attribute");
                }
            }
            OID_ATTR_MESSAGE_DIGEST => {
                let tlv = parse_tlv(value)?;
                if tlv.tag != 0x04 {
                    bail!("messageDigest attribute: expected OCTET STRING");
                }
                if message_digest.replace(tlv.value.to_vec()).is_some() {
                    bail!("duplicate messageDigest attribute");
                }
            }
            _ => {}
        }
    }

    let content_type =
        content_type.ok_or_else(|| anyhow!("signedAttrs: contentType attribute missing"))?;
    if content_type != sod.econtent_type_oid {
        bail!(
            "contentType attribute {} does not match eContentType {}",
            content_type,
            sod.econtent_type_oid
        );
    }
    let message_digest =
        message_digest.ok_or_else(|| anyhow!("signedAttrs: messageDigest attribute missing"))?;
    let computed = compute_hash(&sod.digest_algorithm_oid, &sod.econtent_bytes)?;
    if computed != message_digest {
        bail!(
            "messageDigest mismatch: signed {} != hash(eContent) {}",
            hex::encode(&message_digest),
            hex::encode(&computed)
        );
    }
    Ok(())
}

// ── Internal parsers ─────────────────────────────────────────────────────────

/// Raw DER bytes of each value in a CMS attribute.
type AttributeValues = Vec<Vec<u8>>;

/// Parse signedAttrs (`[0] IMPLICIT SET OF Attribute`) into `(attrType OID, values)`.
///
/// ```asn1
/// Attribute ::= SEQUENCE { attrType OBJECT IDENTIFIER, attrValues SET OF AttributeValue }
/// ```
fn parse_signed_attributes(attrs_raw: &[u8]) -> Result<Vec<(String, AttributeValues)>> {
    let set = parse_tlv(attrs_raw)?;
    let mut attributes = Vec::new();
    for attr in parse_children(set.value)? {
        if attr.tag != 0x30 {
            bail!("signed attribute: expected SEQUENCE, got 0x{:02X}", attr.tag);
        }
        let parts = parse_children(attr.value)?;
        if parts.len() != 2 || parts[0].tag != 0x06 || parts[1].tag != 0x31 {
            bail!("signed attribute: expected SEQUENCE {{ OID, SET }}");
        }
        let mut values = Vec::new();
        let mut pos = 0usize;
        while pos < parts[1].value.len() {
            let tlv = parse_tlv(&parts[1].value[pos..])?;
            values.push(parts[1].value[pos..pos + tlv.total_len].to_vec());
            pos += tlv.total_len;
        }
        attributes.push((parse_oid(parts[0].value), values));
    }
    Ok(attributes)
}

/// Parsed SignerInfo fields:
/// `(digestAlgOid, signatureAlgOid, signatureBytes, signedAttrsRaw)`.
type SignerInfoFields = (String, String, Vec<u8>, Option<Vec<u8>>);

/// Parse the interior of a SignerInfo SEQUENCE.
fn parse_signer_info(si_value: &[u8]) -> Result<SignerInfoFields> {
    // SignerInfo ::= SEQUENCE {
    //   version            CMSVersion,              -- INTEGER
    //   sid                SignerIdentifier,         -- SEQUENCE (IssuerAndSerialNumber)
    //                                                   or [0] IMPLICIT (subjectKeyIdentifier)
    //   digestAlgorithm    AlgorithmIdentifier,      -- SEQUENCE
    //   signedAttrs   [0]  IMPLICIT OPTIONAL,        -- tag 0xA0
    //   signatureAlgorithm AlgorithmIdentifier,      -- SEQUENCE
    //   signature          OCTET STRING,             -- tag 0x04
    //   unsignedAttrs [1]  IMPLICIT OPTIONAL }       -- tag 0xA1

    let mut digest_alg: Option<String> = None;
    let mut sig_alg: Option<String> = None;
    let mut sig_bytes: Option<Vec<u8>> = None;
    let mut signed_attrs_raw: Option<Vec<u8>> = None;
    // Track whether the sid has been consumed so that subsequent SEQUENCEs
    // are correctly identified as digestAlgorithm and signatureAlgorithm.
    // The old seq_count approach broke when sid used the [0] IMPLICIT
    // subjectKeyIdentifier form (tag 0x80) instead of a SEQUENCE, because
    // the first SEQUENCE was then misidentified as the sid.
    let mut sid_consumed = false;

    let mut pos = 0usize;

    while pos < si_value.len() {
        if si_value[pos] == 0x00 {
            pos += 1;
            continue;
        }
        let tag = si_value[pos];
        let tlv = parse_tlv(&si_value[pos..])?;
        let end = pos + tlv.total_len;

        match tag {
            0x02 => {
                // version INTEGER (first occurrence) — skip
            }
            0x80 => {
                // [0] IMPLICIT subjectKeyIdentifier — this IS the sid; consume it
                sid_consumed = true;
            }
            0x30 => {
                if !sid_consumed {
                    // IssuerAndSerialNumber SEQUENCE — this is the sid
                    sid_consumed = true;
                } else if digest_alg.is_none() {
                    // digestAlgorithm AlgorithmIdentifier
                    let inner = parse_children(tlv.value)?;
                    if !inner.is_empty() && inner[0].tag == 0x06 {
                        digest_alg = Some(parse_oid(inner[0].value));
                    }
                } else if sig_alg.is_none() {
                    // signatureAlgorithm AlgorithmIdentifier
                    let inner = parse_children(tlv.value)?;
                    if !inner.is_empty() && inner[0].tag == 0x06 {
                        sig_alg = Some(parse_oid(inner[0].value));
                    }
                }
            }
            0xA0 => {
                // [0] IMPLICIT signedAttrs
                signed_attrs_raw = Some(si_value[pos..end].to_vec());
            }
            0x04 => {
                // signature OCTET STRING
                sig_bytes = Some(tlv.value.to_vec());
            }
            0xA1 => {
                // [1] IMPLICIT unsignedAttrs — skip
            }
            _ => {}
        }
        pos = end;
    }

    Ok((
        digest_alg.ok_or_else(|| anyhow!("signerInfo: digestAlgorithm not found"))?,
        sig_alg.ok_or_else(|| anyhow!("signerInfo: signatureAlgorithm not found"))?,
        sig_bytes.ok_or_else(|| anyhow!("signerInfo: signature OCTET STRING not found"))?,
        signed_attrs_raw,
    ))
}

/// Parse the LDSSecurityObject DER structure and return
/// `(hash_algorithm_oid, dg_hashes)`.
///
/// ```asn1
/// LDSSecurityObject ::= SEQUENCE {
///   version             LDSSecurityObjectVersion,  -- INTEGER 0
///   hashAlgorithm       AlgorithmIdentifier,
///   dataGroupHashValues SEQUENCE OF DataGroupHash }
///
/// DataGroupHash ::= SEQUENCE {
///   dataGroupNumber   DataGroupNumber,  -- INTEGER 1..16
///   dataGroupHashValue Hash }           -- OCTET STRING
/// ```
fn parse_lds_security_object(data: &[u8]) -> Result<(String, HashMap<u8, Vec<u8>>)> {
    let outer = parse_tlv(data)?;
    if outer.tag != 0x30 {
        bail!(
            "LDSSecurityObject: expected SEQUENCE (0x30), got 0x{:02X}",
            outer.tag
        );
    }
    let children = parse_children(outer.value)?;
    if children.len() < 3 {
        bail!(
            "LDSSecurityObject: expected ≥3 children, got {}",
            children.len()
        );
    }

    // LDSSecurityObject (ICAO 9303-10):
    //   v0: SEQUENCE { version, hashAlgorithm, dataGroupHashValues }
    //   v1: SEQUENCE { version, hashAlgorithm, dataGroupHashValues, ldsVersionInfo OPTIONAL }
    //
    // ldsVersionInfo is APPENDED after dataGroupHashValues in v1, NOT before it.
    // dataGroupHashValues is always at index 2.
    //
    // children[0] = version INTEGER
    let version =
        if !children.is_empty() && children[0].tag == 0x02 && !children[0].value.is_empty() {
            *children[0].value.last().unwrap_or(&0)
        } else {
            0u8
        };
    let _ = version; // read for diagnostics; dgh is always at index 2

    let dgh_idx: usize = 2;

    if children.len() <= dgh_idx {
        bail!(
            "LDSSecurityObject: dataGroupHashValues not found \
             (version={}, need index {}, have {} children)",
            version,
            dgh_idx,
            children.len()
        );
    }

    // children[1] = hashAlgorithm AlgorithmIdentifier SEQUENCE
    if children[1].tag != 0x30 {
        bail!("LDSSecurityObject: hashAlgorithm is not SEQUENCE");
    }
    let ha_inner = parse_children(children[1].value)?;
    if ha_inner.is_empty() || ha_inner[0].tag != 0x06 {
        bail!("LDSSecurityObject: hashAlgorithm does not start with OID");
    }
    let hash_algorithm_oid = parse_oid(ha_inner[0].value);

    if children[dgh_idx].tag != 0x30 {
        bail!("LDSSecurityObject: dataGroupHashValues is not SEQUENCE");
    }
    let dgh_children = parse_children(children[dgh_idx].value)?;

    let mut dg_hashes = HashMap::new();
    for item in &dgh_children {
        if item.tag != 0x30 {
            continue;
        }
        let pair = parse_children(item.value)?;
        if pair.len() < 2 || pair[0].tag != 0x02 || pair[1].tag != 0x04 {
            continue;
        }
        // dataGroupNumber fits in u8 (1-16)
        let dg_num = pair[0].value.last().copied().unwrap_or(0);
        dg_hashes.insert(dg_num, pair[1].value.to_vec());
    }

    Ok((hash_algorithm_oid, dg_hashes))
}

/// Extract the raw DER bytes of the first Certificate SEQUENCE from the
/// value bytes of the certificates [0] IMPLICIT field.
fn extract_first_cert(certs_value: &[u8]) -> Result<Vec<u8>> {
    let mut pos = 0usize;
    while pos < certs_value.len() {
        if certs_value[pos] == 0x00 {
            pos += 1;
            continue;
        }
        let tlv = parse_tlv(&certs_value[pos..])?;
        if tlv.tag == 0x30 {
            return Ok(certs_value[pos..pos + tlv.total_len].to_vec());
        }
        pos += tlv.total_len;
    }
    bail!("No Certificate SEQUENCE found in certificates [0]")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_extract_first_cert_empty() {
        assert!(extract_first_cert(&[]).is_err());
    }

    // ── Synthetic SOD builder ───────────────────────────────────────────────

    use sha2::{Digest, Sha256};

    const SHA256: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];
    const SHA256_RSA: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B];
    const SIGNED_DATA: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07, 0x02];
    const LDS_SO: &[u8] = &[0x67, 0x81, 0x08, 0x01, 0x01, 0x01];
    const ATTR_CONTENT_TYPE: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x03];
    const ATTR_MESSAGE_DIGEST: &[u8] = &[0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x09, 0x04];

    fn tlv(tag: u8, value: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        match value.len() {
            n if n < 0x80 => out.push(n as u8),
            n if n < 0x100 => out.extend([0x81, n as u8]),
            n => out.extend([0x82, (n >> 8) as u8, n as u8]),
        }
        out.extend_from_slice(value);
        out
    }

    fn seq(parts: &[Vec<u8>]) -> Vec<u8> {
        tlv(0x30, &parts.concat())
    }

    fn alg(oid: &[u8]) -> Vec<u8> {
        seq(&[tlv(0x06, oid), vec![0x05, 0x00]])
    }

    fn attr(oid: &[u8], values: &[Vec<u8>]) -> Vec<u8> {
        seq(&[tlv(0x06, oid), tlv(0x31, &values.concat())])
    }

    /// LDSSecurityObject with SHA-256 hashes of the given DGs.
    fn lds_security_object(dgs: &[(u8, &[u8])]) -> Vec<u8> {
        let hashes: Vec<Vec<u8>> = dgs
            .iter()
            .map(|(n, data)| seq(&[tlv(0x02, &[*n]), tlv(0x04, &Sha256::digest(data))]))
            .collect();
        seq(&[tlv(0x02, &[0]), alg(SHA256), seq(&hashes)])
    }

    /// EF.SOD whose signedAttrs are `attrs` and whose eContent is `econtent`.
    /// The signature is a placeholder: these tests exercise the binding between
    /// signedAttrs and eContent, which holds independently of the signature check.
    fn sod(econtent_type: &[u8], econtent: &[u8], attrs: &[Vec<u8>]) -> Vec<u8> {
        let encap = seq(&[tlv(0x06, econtent_type), tlv(0xA0, &tlv(0x04, econtent))]);
        let dummy_cert = seq(&[seq(&[tlv(0x02, &[1])])]);
        let signer_info = seq(&[
            tlv(0x02, &[1]),
            tlv(0x80, &[0xAA; 20]),
            alg(SHA256),
            tlv(0xA0, &attrs.concat()),
            alg(SHA256_RSA),
            tlv(0x04, &[0x55; 256]),
        ]);
        let signed_data = seq(&[
            tlv(0x02, &[3]),
            tlv(0x31, &alg(SHA256)),
            encap,
            tlv(0xA0, &dummy_cert),
            tlv(0x31, &signer_info),
        ]);
        tlv(
            0x77,
            &seq(&[tlv(0x06, SIGNED_DATA), tlv(0xA0, &signed_data)]),
        )
    }

    fn standard_attrs(econtent: &[u8]) -> Vec<Vec<u8>> {
        vec![
            attr(ATTR_CONTENT_TYPE, &[tlv(0x06, LDS_SO)]),
            attr(ATTR_MESSAGE_DIGEST, &[tlv(0x04, &Sha256::digest(econtent))]),
        ]
    }

    const DG1: &[u8] = b"P<UTOERIKSSON<<ANNA<MARIA";
    const FORGED_DG1: &[u8] = b"P<UTOMALLORY<<EVE";

    #[test]
    fn signed_attributes_accept_matching_econtent() {
        let econtent = lds_security_object(&[(1, DG1)]);
        let parsed = parse_sod(&sod(LDS_SO, &econtent, &standard_attrs(&econtent))).unwrap();
        assert_eq!(parsed.econtent_type_oid, OID_LDS_SECURITY_OBJECT);
        verify_signed_attributes(&parsed).unwrap();
    }

    #[test]
    fn signed_attributes_reject_swapped_hash_list() {
        // Keep the signed attributes (and so the signature) of a genuine SOD,
        // but replace eContent with a hash list for a forged DG1.
        let genuine = lds_security_object(&[(1, DG1)]);
        let forged = lds_security_object(&[(1, FORGED_DG1)]);
        let parsed = parse_sod(&sod(LDS_SO, &forged, &standard_attrs(&genuine))).unwrap();
        assert_eq!(
            parsed.signed_data_bytes,
            parse_sod(&sod(LDS_SO, &genuine, &standard_attrs(&genuine)))
                .unwrap()
                .signed_data_bytes,
            "the signed bytes are unchanged, so the signature alone cannot catch this"
        );
        let err = verify_signed_attributes(&parsed).unwrap_err();
        assert!(err.to_string().contains("messageDigest mismatch"), "{err}");
    }

    #[test]
    fn signed_attributes_require_message_digest() {
        let econtent = lds_security_object(&[(1, DG1)]);
        let attrs = vec![attr(ATTR_CONTENT_TYPE, &[tlv(0x06, LDS_SO)])];
        let parsed = parse_sod(&sod(LDS_SO, &econtent, &attrs)).unwrap();
        assert!(verify_signed_attributes(&parsed).is_err());
    }

    #[test]
    fn signed_attributes_reject_duplicate_message_digest() {
        let econtent = lds_security_object(&[(1, DG1)]);
        let mut attrs = standard_attrs(&econtent);
        attrs.push(attr(
            ATTR_MESSAGE_DIGEST,
            &[tlv(0x04, &Sha256::digest(&econtent))],
        ));
        let parsed = parse_sod(&sod(LDS_SO, &econtent, &attrs)).unwrap();
        assert!(verify_signed_attributes(&parsed).is_err());
    }

    #[test]
    fn signed_attributes_reject_multiple_values() {
        let econtent = lds_security_object(&[(1, DG1)]);
        let digest = tlv(0x04, &Sha256::digest(&econtent));
        let attrs = vec![
            attr(ATTR_CONTENT_TYPE, &[tlv(0x06, LDS_SO)]),
            attr(ATTR_MESSAGE_DIGEST, &[digest.clone(), digest]),
        ];
        let parsed = parse_sod(&sod(LDS_SO, &econtent, &attrs)).unwrap();
        assert!(verify_signed_attributes(&parsed).is_err());
    }

    #[test]
    fn signed_attributes_require_lds_content_type() {
        let econtent = lds_security_object(&[(1, DG1)]);
        let attrs = vec![
            attr(ATTR_CONTENT_TYPE, &[tlv(0x06, SIGNED_DATA)]),
            attr(ATTR_MESSAGE_DIGEST, &[tlv(0x04, &Sha256::digest(&econtent))]),
        ];
        let parsed = parse_sod(&sod(LDS_SO, &econtent, &attrs)).unwrap();
        assert!(verify_signed_attributes(&parsed).is_err());

        let parsed = parse_sod(&sod(SIGNED_DATA, &econtent, &attrs)).unwrap();
        assert!(verify_signed_attributes(&parsed).is_err());
    }
}
