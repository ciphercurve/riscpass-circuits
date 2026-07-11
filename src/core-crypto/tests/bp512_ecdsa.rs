//! bp512 ECDSA sign/verify roundtrip — native sanity check that the
//! brainpoolP512r1 point arithmetic is sound.

use bp512::BrainpoolP512r1;
use ecdsa::signature::hazmat::{PrehashSigner, PrehashVerifier};
use ecdsa::{Signature, SigningKey, VerifyingKey};
use sha2::{Digest, Sha512};

#[test]
fn bp512_ecdsa_sign_verify_roundtrip() {
    let sk_bytes = [0x42u8; 64]; // arbitrary scalar below the curve order
    let sk = SigningKey::<BrainpoolP512r1>::from_slice(&sk_bytes).expect("valid secret scalar");
    let vk = VerifyingKey::from(&sk);

    let hash = Sha512::digest(b"ICAO 9303 test message");
    let sig: Signature<BrainpoolP512r1> = sk.sign_prehash(&hash).expect("signing");
    vk.verify_prehash(&hash, &sig).expect("valid signature must verify");

    let tampered = Sha512::digest(b"tampered message");
    assert!(vk.verify_prehash(&tampered, &sig).is_err());
}
