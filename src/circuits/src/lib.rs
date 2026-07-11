//! RiscPass zkVM circuits.
//!
//! Each circuit is a nested crate exposing its logic as a library so it can
//! be tested natively; the SP1 guest binary lives in the circuit crate itself.

#![allow(non_snake_case)]

/// ICAO 9303 passport-verification circuit.
pub use ICAO9303 as icao9303;
