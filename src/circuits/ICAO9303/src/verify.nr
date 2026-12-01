//! Signature verification and hashing for ICAO 9303 passport trust chains.
//! Mirrors `core-crypto/src/verify.rs`.
//!
//! In the SP1 circuit `verify_cert_signature` dispatched on the OIDs at
//! runtime. A Noir circuit has a fixed shape, so the dispatch happens when the
//! per-algorithm circuit is generated (`src/circuits/variants.py`); each
//! variant calls exactly one of the functions below.
//!
//! Supports:
//!   RSA PKCS#1 v1.5 / RSA-PSS — 2048/3072/4096 bit, e = 65537
//!   ECDSA P-256 / P-384 / P-521, brainpoolP256r1 / P384r1 / P512r1
//!   SHA-1 / SHA-224 / SHA-256 / SHA-384 / SHA-512

use bignum::{params::BigNumParams, RuntimeBigNum};
use rsa::rsa::{
    verify_sha1_pkcs1v15, verify_sha1_pss, verify_sha256_pkcs1v15, verify_sha256_pss,
    verify_sha384_pkcs1v15, verify_sha384_pss, verify_sha512_pkcs1v15, verify_sha512_pss,
};
use sha256::{sha224_var, sha256_var};
use utils::check_zero_padding;

pub use sig_check_ecdsa::{
    verify_brainpool_256r1, verify_brainpool_384r1, verify_brainpool_512r1, verify_nist_p256,
    verify_nist_p256_blackbox, verify_nist_p384, verify_nist_p521,
};

/// Compute the hash of `data[..len]`; the algorithm is picked by the digest size `H`.
/// Bytes past `len` must be zero.
pub fn compute_hash<let N: u32, let H: u32>(data: [u8; N], len: u32) -> [u8; H] {
    check_zero_padding(data, len);
    if H == 20 {
        resize(sha1::sha1::sha1_var(BoundedVec::from_parts(data, len)))
    } else if H == 28 {
        resize(sha224_var(data, len))
    } else if H == 32 {
        resize(sha256_var(data, len))
    } else if H == 48 {
        resize(sha512::sha384::sha384_var(BoundedVec::from_parts(data, len)))
    } else if H == 64 {
        resize(sha512::sha512::sha512_var(BoundedVec::from_parts(data, len)))
    } else {
        assert(false, "Unknown hash algorithm");
        [0; H]
    }
}

/// Hash with the algorithm whose digest size is the runtime value `h`
/// (result zero-padded to 64 bytes). Every algorithm is computed; for the
/// <= 95-byte DG1 this costs a few blocks each.
pub fn compute_hash_by_len<let N: u32>(data: [u8; N], len: u32, h: u32) -> [u8; 64] {
    let h1: [u8; 20] = compute_hash(data, len);
    let h224: [u8; 28] = compute_hash(data, len);
    let h256: [u8; 32] = compute_hash(data, len);
    let h384: [u8; 48] = compute_hash(data, len);
    let h512: [u8; 64] = compute_hash(data, len);
    if h == 20 {
        resize(h1)
    } else if h == 28 {
        resize(h224)
    } else if h == 32 {
        resize(h256)
    } else if h == 48 {
        resize(h384)
    } else {
        assert(h == 64, "Unknown hash algorithm");
        h512
    }
}

/// Type-level cast between digest arrays (M == H in every branch that runs).
pub fn resize<let M: u32, let H: u32>(h: [u8; M]) -> [u8; H] {
    let mut out = [0; H];
    for i in 0..H {
        if i < M {
            out[i] = h[i];
        }
    }
    out
}

/// RSA PKCS#1 v1.5 (`IS_PSS == 0`) or RSA-PSS (`IS_PSS == 1`) over a digest.
/// `redc_param` = floor(2^(2 * bits + 6) / modulus), computed by the prover.
pub fn verify_rsa<let SIG_BYTES: u32, let IS_PSS: u32, let H: u32>(
    modulus: [u8; SIG_BYTES],
    redc_param: [u8; SIG_BYTES + 1],
    signature: [u8; (((SIG_BYTES * 8) + 7) / 8)],
    exponent: u32,
    msg_hash: [u8; H],
    pss_salt_len: u32,
) -> bool {
    // A free exponent would let the prover pick e = 1; the DSC key hash only
    // commits to the modulus, so pin e to the value every issuer uses.
    assert(exponent == 65537, "Only RSA exponent 65537 is supported");

    let pubkey = utils::pack_be_bytes_into_u128s::<SIG_BYTES, (SIG_BYTES + 14) / 15, 15>(modulus);
    let redc = utils::pack_be_bytes_into_u128s::<SIG_BYTES + 1, _, 15>(redc_param);
    let params = BigNumParams::new(false, pubkey, redc);
    let sig = RuntimeBigNum::from_be_bytes(params, signature);

    if IS_PSS == 1 {
        if H == 20 {
            verify_sha1_pss::<_, SIG_BYTES * 8>(resize(msg_hash), sig, exponent, pss_salt_len)
        } else if H == 32 {
            verify_sha256_pss::<_, SIG_BYTES * 8>(resize(msg_hash), sig, exponent, pss_salt_len)
        } else if H == 48 {
            verify_sha384_pss::<_, SIG_BYTES * 8>(resize(msg_hash), sig, exponent, pss_salt_len)
        } else if H == 64 {
            verify_sha512_pss::<_, SIG_BYTES * 8>(resize(msg_hash), sig, exponent, pss_salt_len)
        } else {
            false
        }
    } else {
        if H == 20 {
            verify_sha1_pkcs1v15::<_, SIG_BYTES * 8>(resize(msg_hash), sig, exponent)
        } else if H == 32 {
            verify_sha256_pkcs1v15::<_, SIG_BYTES * 8>(resize(msg_hash), sig, exponent)
        } else if H == 48 {
            verify_sha384_pkcs1v15::<_, SIG_BYTES * 8>(resize(msg_hash), sig, exponent)
        } else if H == 64 {
            verify_sha512_pkcs1v15::<_, SIG_BYTES * 8>(resize(msg_hash), sig, exponent)
        } else {
            false
        }
    }
}
