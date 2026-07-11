//! Pure-Rust ICAO 9303 passport verification core.
//!
//! Parsing (ASN.1 / certificates / SOD / MRZ) and signature verification for
//! passport trust chains, plus the shared host <-> guest protocol types in
//! [`common`]. All implementations are pure Rust — no C FFI — compatible with
//! zkVM targets.

pub mod asn1;
pub mod cert;
pub mod common;
pub mod mrz;
pub mod sod;
pub mod types;
pub mod verify;
