//! SP1 guest entrypoint for the ICAO 9303 passport-verification circuit.
//!
//! Reads a [`PassportInput`] witness, runs [`ICAO9303::prove`], and commits
//! the resulting [`PassportProof`] journal.

#![no_main]
#![allow(non_snake_case)]

sp1_zkvm::entrypoint!(main);

use ICAO9303::{prove, PassportInput};

pub fn main() {
    let input: PassportInput = sp1_zkvm::io::read();

    match prove(&input) {
        Ok(proof) => sp1_zkvm::io::commit(&proof),
        Err(e) => panic!("Passport verification failed: {:#}", e),
    }
}
