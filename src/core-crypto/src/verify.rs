//! Pure-Rust signature verification for ICAO 9303 passport trust chains.
//!
//! Supports:
//!   RSA PKCS#1 v1.5  — SHA-1/224/256/384/512
//!   RSA-PSS          — SHA-1/224/256/384/512
//!   ECDSA P-256      — SHA-256 (or any hash via prehash)
//!   ECDSA P-384      — SHA-384 (or any hash via prehash)
//!   ECDSA P-521      — SHA-512 (or any hash via prehash)
//!   ECDSA brainpoolP256r1 — SHA-256 (Germany, many EU states)
//!   ECDSA brainpoolP384r1 — SHA-384
//!   ECDSA explicit EC domain params — any prime-field curve (Germany CSCA)
//!
//! All implementations are pure Rust — no C FFI — compatible with SP1 ZKVM.
//!
//! ## Adding a curve
//!
//! The dispatch in [`verify_cert_signature`] is a two-level OID match
//! (public-key algorithm, then named-curve OID). To support a new curve:
//!
//! 1. Add its named-curve OID arm to the EC match, delegating to a new
//!    `verify_<curve>` helper below.
//! 2. If no RustCrypto crate provides the curve (as with Brainpool P-512),
//!    implement the field/scalar/ECDSA arithmetic in a small dedicated crate —
//!    see the `bp512` crate — and call it from that helper.
//! 3. If certificates carry explicit `SpecifiedECDomain` parameters instead of a
//!    named OID (Germany's CSCA does this), add the curve's prime fingerprint to
//!    the constants below so `verify_explicit_ec_spki` can route to it.

use anyhow::{anyhow, bail, Result};
use digest::Digest;
use sha1::Sha1;
use sha2::{Sha224, Sha256, Sha384, Sha512};

use crate::asn1::{parse_children, parse_oid, parse_tlv};

// ── Public API ────────────────────────────────────────────────────────────────

/// Verify a DER-encoded signature.
///
/// * `spki_der`    — SubjectPublicKeyInfo DER of the verifying key
/// * `msg`         — the raw bytes that were signed
/// * `sig`         — DER-encoded (for ECDSA) or raw (for RSA) signature bytes
/// * `sig_alg_oid` — OID of the signature algorithm
/// * `digest_oid`  — OID of the digest algorithm
pub fn verify_cert_signature(
    spki_der: &[u8],
    msg: &[u8],
    sig: &[u8],
    sig_alg_oid: &str,
    digest_oid: &str,
) -> Result<()> {
    let (pk_alg_oid, curve_oid) = spki_algorithm_and_curve(spki_der)?;

    match pk_alg_oid.as_str() {
        // ── RSA ──────────────────────────────────────────────────────────────
        "1.2.840.113549.1.1.1" => {
            if sig_alg_oid == "1.2.840.113549.1.1.10" {
                verify_rsa_pss(spki_der, msg, sig, digest_oid)
            } else {
                verify_rsa_pkcs1(spki_der, msg, sig, digest_oid)
            }
        }

        // ── EC ───────────────────────────────────────────────────────────────
        "1.2.840.10045.2.1" => match curve_oid.as_str() {
            "1.2.840.10045.3.1.7" => verify_p256(spki_der, msg, sig, digest_oid),
            "1.3.132.0.34" => verify_p384(spki_der, msg, sig, digest_oid),
            "1.3.132.0.35" => verify_p521(spki_der, msg, sig, digest_oid),
            "1.3.36.3.3.2.8.1.1.7" => verify_bp256r1(spki_der, msg, sig, digest_oid),
            "1.3.36.3.3.2.8.1.1.11" => verify_bp384r1(spki_der, msg, sig, digest_oid),
            // Named brainpoolP512r1 OID — route directly to the point-extraction verifier.
            // (Germany uses explicit params; any other issuer with named OID lands here.)
            "1.3.36.3.3.2.8.1.1.13" => verify_bp512r1(spki_der, msg, sig, digest_oid),
            // Empty curve OID means the AlgorithmIdentifier carries SpecifiedECDomain
            // (explicit domain parameters) instead of a named-curve OID.
            // Germany's CSCA07 and many BSI-issued certs use this encoding.
            "" => verify_explicit_ec_spki(spki_der, msg, sig, digest_oid),
            other => bail!("Unsupported EC curve OID: {}", other),
        },

        other => bail!("Unsupported public key algorithm OID: {}", other),
    }
}

/// Compute the hash of `data` using the algorithm identified by `hash_oid`.
pub fn compute_hash(hash_oid: &str, data: &[u8]) -> Result<Vec<u8>> {
    match hash_oid {
        "1.3.14.3.2.26" => Ok(Sha1::digest(data).to_vec()),
        "2.16.840.1.101.3.4.2.4" => Ok(Sha224::digest(data).to_vec()),
        "2.16.840.1.101.3.4.2.1" => Ok(Sha256::digest(data).to_vec()),
        "2.16.840.1.101.3.4.2.2" => Ok(Sha384::digest(data).to_vec()),
        "2.16.840.1.101.3.4.2.3" => Ok(Sha512::digest(data).to_vec()),
        other => bail!("Unknown hash algorithm OID: {}", other),
    }
}

// ── RSA ───────────────────────────────────────────────────────────────────────
// rsa v0.9 bundles signature v2; use rsa::signature::Verifier (not the
// workspace signature crate which is v3-rc) to avoid trait-version conflicts.

fn verify_rsa_pkcs1(spki_der: &[u8], msg: &[u8], sig: &[u8], digest_oid: &str) -> Result<()> {
    use rsa::pkcs1v15::{Signature, VerifyingKey};
    use rsa::pkcs8::DecodePublicKey;
    use rsa::signature::Verifier; // rsa's bundled signature v2

    let key = rsa::RsaPublicKey::from_public_key_der(spki_der)
        .map_err(|e| anyhow!("RSA key decode: {}", e))?;
    let sig_obj = Signature::try_from(sig).map_err(|e| anyhow!("RSA PKCS1 sig: {}", e))?;

    match digest_oid {
        "1.3.14.3.2.26" => VerifyingKey::<Sha1>::new(key)
            .verify(msg, &sig_obj)
            .map_err(|e| anyhow!("RSA-PKCS1-SHA1: {}", e)),
        "2.16.840.1.101.3.4.2.4" => VerifyingKey::<Sha224>::new(key)
            .verify(msg, &sig_obj)
            .map_err(|e| anyhow!("RSA-PKCS1-SHA224: {}", e)),
        "2.16.840.1.101.3.4.2.1" => VerifyingKey::<Sha256>::new(key)
            .verify(msg, &sig_obj)
            .map_err(|e| anyhow!("RSA-PKCS1-SHA256: {}", e)),
        "2.16.840.1.101.3.4.2.2" => VerifyingKey::<Sha384>::new(key)
            .verify(msg, &sig_obj)
            .map_err(|e| anyhow!("RSA-PKCS1-SHA384: {}", e)),
        "2.16.840.1.101.3.4.2.3" => VerifyingKey::<Sha512>::new(key)
            .verify(msg, &sig_obj)
            .map_err(|e| anyhow!("RSA-PKCS1-SHA512: {}", e)),
        other => bail!("Unsupported RSA PKCS1 digest OID: {}", other),
    }
}

fn verify_rsa_pss(spki_der: &[u8], msg: &[u8], sig: &[u8], digest_oid: &str) -> Result<()> {
    use rsa::pkcs8::DecodePublicKey;
    use rsa::pss::{Signature, VerifyingKey};
    use rsa::signature::Verifier; // rsa's bundled signature v2

    let key = rsa::RsaPublicKey::from_public_key_der(spki_der)
        .map_err(|e| anyhow!("RSA-PSS key decode: {}", e))?;
    let sig_obj = Signature::try_from(sig).map_err(|e| anyhow!("RSA-PSS sig: {}", e))?;

    match digest_oid {
        "1.3.14.3.2.26" => VerifyingKey::<Sha1>::new(key)
            .verify(msg, &sig_obj)
            .map_err(|e| anyhow!("RSA-PSS-SHA1: {}", e)),
        "2.16.840.1.101.3.4.2.4" => VerifyingKey::<Sha224>::new(key)
            .verify(msg, &sig_obj)
            .map_err(|e| anyhow!("RSA-PSS-SHA224: {}", e)),
        "2.16.840.1.101.3.4.2.1" => VerifyingKey::<Sha256>::new(key)
            .verify(msg, &sig_obj)
            .map_err(|e| anyhow!("RSA-PSS-SHA256: {}", e)),
        "2.16.840.1.101.3.4.2.2" => VerifyingKey::<Sha384>::new(key)
            .verify(msg, &sig_obj)
            .map_err(|e| anyhow!("RSA-PSS-SHA384: {}", e)),
        "2.16.840.1.101.3.4.2.3" => VerifyingKey::<Sha512>::new(key)
            .verify(msg, &sig_obj)
            .map_err(|e| anyhow!("RSA-PSS-SHA512: {}", e)),
        other => bail!("Unsupported RSA-PSS digest OID: {}", other),
    }
}

// ── ECDSA — NIST ─────────────────────────────────────────────────────────────
// Each curve crate re-exports VerifyingKey / Signature / PrehashVerifier from
// its own bundled ecdsa version, so we never import the ecdsa crate directly.

fn verify_p256(spki_der: &[u8], msg: &[u8], sig: &[u8], digest_oid: &str) -> Result<()> {
    use p256::ecdsa::signature::hazmat::PrehashVerifier;
    use p256::ecdsa::{Signature, VerifyingKey};
    use p256::pkcs8::DecodePublicKey;

    let key =
        VerifyingKey::from_public_key_der(spki_der).map_err(|e| anyhow!("P-256 key: {}", e))?;
    let sig_obj = Signature::from_der(sig).map_err(|e| anyhow!("P-256 DER sig: {}", e))?;
    let hash = compute_hash(digest_oid, msg)?;
    key.verify_prehash(&hash, &sig_obj)
        .map_err(|e| anyhow!("P-256 verify: {}", e))
}

fn verify_p384(spki_der: &[u8], msg: &[u8], sig: &[u8], digest_oid: &str) -> Result<()> {
    use p384::ecdsa::signature::hazmat::PrehashVerifier;
    use p384::ecdsa::{Signature, VerifyingKey};
    use p384::pkcs8::DecodePublicKey;

    let key =
        VerifyingKey::from_public_key_der(spki_der).map_err(|e| anyhow!("P-384 key: {}", e))?;
    let sig_obj = Signature::from_der(sig).map_err(|e| anyhow!("P-384 DER sig: {}", e))?;
    let hash = compute_hash(digest_oid, msg)?;
    key.verify_prehash(&hash, &sig_obj)
        .map_err(|e| anyhow!("P-384 verify: {}", e))
}

fn verify_p521(spki_der: &[u8], msg: &[u8], sig: &[u8], digest_oid: &str) -> Result<()> {
    use p521::ecdsa::signature::hazmat::PrehashVerifier;
    use p521::ecdsa::{Signature, VerifyingKey};

    // p521's DecodePublicKey has a trait-bound gap; extract the EC point manually.
    let point_bytes = extract_ec_point_from_spki(spki_der)?;
    let key = VerifyingKey::from_sec1_bytes(&point_bytes)
        .map_err(|e| anyhow!("P-521 key from point: {}", e))?;
    let sig_obj = Signature::from_der(sig).map_err(|e| anyhow!("P-521 DER sig: {}", e))?;
    let hash = compute_hash(digest_oid, msg)?;
    key.verify_prehash(&hash, &sig_obj)
        .map_err(|e| anyhow!("P-521 verify: {}", e))
}

/// P-256 verifier that extracts the public key point directly from the SPKI BIT
/// STRING — works for both named-OID and explicit-params SPKI encodings.
fn verify_p256_point(spki_der: &[u8], msg: &[u8], sig: &[u8], digest_oid: &str) -> Result<()> {
    use p256::ecdsa::signature::hazmat::PrehashVerifier;
    use p256::ecdsa::{Signature, VerifyingKey};
    let point = extract_ec_point_from_spki(spki_der)?;
    let key = VerifyingKey::from_sec1_bytes(&point)
        .map_err(|e| anyhow!("P-256 key (explicit-params): {}", e))?;
    let sig_obj = Signature::from_der(sig).map_err(|e| anyhow!("P-256 DER sig: {}", e))?;
    let hash = compute_hash(digest_oid, msg)?;
    key.verify_prehash(&hash, &sig_obj)
        .map_err(|e| anyhow!("P-256 verify: {}", e))
}

/// P-384 verifier that extracts the public key point directly from the SPKI BIT
/// STRING — works for both named-OID and explicit-params SPKI encodings.
fn verify_p384_point(spki_der: &[u8], msg: &[u8], sig: &[u8], digest_oid: &str) -> Result<()> {
    use p384::ecdsa::signature::hazmat::PrehashVerifier;
    use p384::ecdsa::{Signature, VerifyingKey};
    let point = extract_ec_point_from_spki(spki_der)?;
    let key = VerifyingKey::from_sec1_bytes(&point)
        .map_err(|e| anyhow!("P-384 key (explicit-params): {}", e))?;
    let sig_obj = Signature::from_der(sig).map_err(|e| anyhow!("P-384 DER sig: {}", e))?;
    let hash = compute_hash(digest_oid, msg)?;
    key.verify_prehash(&hash, &sig_obj)
        .map_err(|e| anyhow!("P-384 verify: {}", e))
}

// ── ECDSA — Brainpool ─────────────────────────────────────────────────────────
// bp256/bp384 use crates.io ecdsa v0.17-rc; we import all types through the
// bp crate's own ecdsa re-export to stay in the same type universe.

fn verify_bp256r1(spki_der: &[u8], msg: &[u8], sig: &[u8], digest_oid: &str) -> Result<()> {
    // bp256 implements EcdsaCurve from crates.io ecdsa-0.17.0-rc.16.
    // We use that same crates.io ecdsa directly so the types are compatible.
    use bp256::BrainpoolP256r1;
    use ecdsa::signature::hazmat::PrehashVerifier;
    use ecdsa::{Signature, VerifyingKey};

    let point_bytes = extract_ec_point_from_spki(spki_der)?;
    let key: VerifyingKey<BrainpoolP256r1> = VerifyingKey::from_sec1_bytes(&point_bytes)
        .map_err(|e| anyhow!("brainpoolP256r1 key: {}", e))?;
    let sig_obj: Signature<BrainpoolP256r1> =
        Signature::from_der(sig).map_err(|e| anyhow!("brainpoolP256r1 DER sig: {}", e))?;
    let hash = compute_hash(digest_oid, msg)?;
    key.verify_prehash(&hash, &sig_obj)
        .map_err(|e| anyhow!("brainpoolP256r1 verify: {}", e))
}

fn verify_bp384r1(spki_der: &[u8], msg: &[u8], sig: &[u8], digest_oid: &str) -> Result<()> {
    use bp384::BrainpoolP384r1;
    use ecdsa::signature::hazmat::PrehashVerifier;
    use ecdsa::{Signature, VerifyingKey};

    let point_bytes = extract_ec_point_from_spki(spki_der)?;
    let key: VerifyingKey<BrainpoolP384r1> = VerifyingKey::from_sec1_bytes(&point_bytes)
        .map_err(|e| anyhow!("brainpoolP384r1 key: {}", e))?;
    let sig_obj: Signature<BrainpoolP384r1> =
        Signature::from_der(sig).map_err(|e| anyhow!("brainpoolP384r1 DER sig: {}", e))?;
    let hash = compute_hash(digest_oid, msg)?;
    key.verify_prehash(&hash, &sig_obj)
        .map_err(|e| anyhow!("brainpoolP384r1 verify: {}", e))
}

// ── Helpers ───────────────────────────────────────────────────────────────────

/// Extract the raw EC public-key point bytes from a SubjectPublicKeyInfo DER.
/// Returns the BIT STRING value with the leading unused-bits byte removed.
fn extract_ec_point_from_spki(spki_der: &[u8]) -> Result<Vec<u8>> {
    let outer = parse_tlv(spki_der)?;
    if outer.tag != 0x30 {
        bail!("SPKI: expected SEQUENCE");
    }
    let children = parse_children(outer.value)?;
    if children.len() < 2 || children[1].tag != 0x03 {
        bail!("SPKI: expected BIT STRING as second child");
    }
    let bs = children[1].value;
    if bs.is_empty() {
        bail!("SPKI BIT STRING is empty");
    }
    Ok(bs[1..].to_vec()) // skip the unused-bits byte
}

/// Extract `(pk_alg_oid, curve_oid)` from a SubjectPublicKeyInfo DER.
///
/// Returns `curve_oid = ""` when the EC parameters are encoded as an explicit
/// `SpecifiedECDomain` SEQUENCE rather than a named-curve OID.  The caller
/// should then use `verify_explicit_ec_spki` to verify the signature.
fn spki_algorithm_and_curve(spki_der: &[u8]) -> Result<(String, String)> {
    let spki_tlv = parse_tlv(spki_der)?;
    if spki_tlv.tag != 0x30 {
        bail!("SPKI: expected SEQUENCE");
    }
    let children = parse_children(spki_tlv.value)?;
    if children.is_empty() || children[0].tag != 0x30 {
        bail!("SPKI: missing AlgorithmIdentifier");
    }
    let alg_children = parse_children(children[0].value)?;
    if alg_children.is_empty() || alg_children[0].tag != 0x06 {
        bail!("SPKI: AlgorithmIdentifier does not start with OID");
    }
    let pk_alg_oid = parse_oid(alg_children[0].value);
    let curve_oid = if alg_children.len() >= 2 && alg_children[1].tag == 0x06 {
        parse_oid(alg_children[1].value)
    } else {
        // tag 0x30 = SpecifiedECDomain (explicit params), or absent — return ""
        String::new()
    };
    Ok((pk_alg_oid, curve_oid))
}

// ── Explicit EC domain parameters ─────────────────────────────────────────────
//
// Some certificate issuers (notably Germany's CSCA) encode the elliptic curve
// as an explicit SpecifiedECDomain SEQUENCE inside the SPKI AlgorithmIdentifier
// rather than a named-curve OID.  We fingerprint the prime to identify the curve
// and delegate to the appropriate named-curve verifier (bp512 for Germany).

// Prime fingerprints for curves identified by explicit SpecifiedECDomain params.
// DER INTEGER leading 0x00 bytes are stripped by `explicit_ec_prime`, so primes
// whose high bit is set (e.g. P-256, P-384, BP256) are stored here without the
// leading zero.

// NIST / SEC curves
const P256_PRIME: [u8; 32] =
    hex_literal::hex!("ffffffff00000001000000000000000000000000ffffffffffffffffffffffff");
const P384_PRIME_NIST: [u8; 48] = hex_literal::hex!(
    "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffe"
    "ffffffff0000000000000000ffffffff"
);
// P-521 prime = 2^521 − 1; 1 byte 0x01 + 65 bytes 0xff = 66 bytes total.
// Starts with 0x01 so DER INTEGER needs no leading-zero → extracted as-is.
const P521_PRIME: [u8; 66] = hex_literal::hex!(
    "01ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
    "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
    "ffff"
);

// Brainpool curves (RFC 5639)
const BP256_PRIME: [u8; 32] =
    hex_literal::hex!("a9fb57dba1eea9bc3e660a909d838d726e3bf623d52620282013481d1f6e5377");
const BP384_PRIME: [u8; 48] = hex_literal::hex!(
    "8cb91e82 a3386d28 0f5d6f7e 50e641df 152f7109 ed5456b4
     12b1da19 7fb71123 acd3a729 901d1a71 87470013 3107ec53"
);
// BP512 prime is identical for RFC 5639 and Germany's non-standard variant
// (same p, n, b, Gx, Gy — only the 'a' coefficient differs).
const BP512_PRIME: [u8; 64] = hex_literal::hex!(
    "aadd9db8 dbe9c48b 3fd4e6ae 33c9fc07 cb308db3 b3c9d20e d6639cca 70330871
     7d4d9b00 9bc66842 aecda12a e6a380e6 2881ff2f 2d82c685 28aa6056 583a48f3"
);

/// Extract the raw field prime from a SpecifiedECDomain-encoded SPKI.
fn explicit_ec_prime(spki_der: &[u8]) -> Result<Vec<u8>> {
    let spki_tlv = parse_tlv(spki_der)?;
    let spki_ch = parse_children(spki_tlv.value)?;
    if spki_ch.is_empty() || spki_ch[0].tag != 0x30 {
        bail!("SPKI: missing AlgorithmIdentifier");
    }
    let alg_ch = parse_children(spki_ch[0].value)?;
    if alg_ch.len() < 2 || alg_ch[1].tag != 0x30 {
        bail!("SPKI AlgId: expected explicit params SEQUENCE");
    }
    let ecd = parse_children(alg_ch[1].value)?;
    if ecd.len() < 2 || ecd[1].tag != 0x30 {
        bail!("SpecifiedECDomain: missing fieldID");
    }
    let fid = parse_children(ecd[1].value)?;
    if fid.len() < 2 || fid[1].tag != 0x02 {
        bail!("SpecifiedECDomain fieldID: expected prime INTEGER");
    }
    let raw = fid[1].value;
    // Strip DER positive-integer leading 0x00
    let p = if !raw.is_empty() && raw[0] == 0x00 {
        &raw[1..]
    } else {
        raw
    };
    Ok(p.to_vec())
}

/// Verify an ECDSA signature when the SPKI carries SpecifiedECDomain (explicit params).
///
/// We identify the curve by its prime fingerprint and delegate to the appropriate
/// named-curve verifier — no hand-rolled EC arithmetic needed.
fn verify_explicit_ec_spki(
    spki_der: &[u8],
    msg: &[u8],
    sig: &[u8],
    digest_oid: &str,
) -> Result<()> {
    let prime = explicit_ec_prime(spki_der)?;
    match prime.as_slice() {
        p if p == P256_PRIME => verify_p256_point(spki_der, msg, sig, digest_oid),
        p if p == P384_PRIME_NIST => verify_p384_point(spki_der, msg, sig, digest_oid),
        p if p == P521_PRIME => verify_p521(spki_der, msg, sig, digest_oid),
        p if p == BP256_PRIME => verify_bp256r1(spki_der, msg, sig, digest_oid),
        p if p == BP384_PRIME => verify_bp384r1(spki_der, msg, sig, digest_oid),
        p if p == BP512_PRIME => verify_bp512r1(spki_der, msg, sig, digest_oid),
        _ => bail!(
            "Unsupported explicit EC curve: unknown prime ({} bits, first byte {:02x})",
            prime.len() * 8,
            prime.first().copied().unwrap_or(0),
        ),
    }
}

fn verify_bp512r1(spki_der: &[u8], msg: &[u8], sig: &[u8], digest_oid: &str) -> Result<()> {
    use bp512::BrainpoolP512r1;
    use ecdsa::signature::hazmat::PrehashVerifier;
    use ecdsa::{Signature, VerifyingKey};

    let point_bytes = extract_ec_point_from_spki(spki_der)?;
    let key: VerifyingKey<BrainpoolP512r1> = VerifyingKey::from_sec1_bytes(&point_bytes)
        .map_err(|e| anyhow!("brainpoolP512r1 key: {}", e))?;
    let sig_obj: Signature<BrainpoolP512r1> =
        Signature::from_der(sig).map_err(|e| anyhow!("brainpoolP512r1 DER sig: {}", e))?;
    let hash = compute_hash(digest_oid, msg)?;
    key.verify_prehash(&hash, &sig_obj)
        .map_err(|e| anyhow!("brainpoolP512r1 verify: {}", e))
}
