# Noir circuits

The ICAO 9303 circuit, ported from the SP1 guest (`ICAO9303/src/lib.rs`)
to Noir so it can be proven on the phone (UltraHonk, barretenberg 5.0.0,
Noir 1.0.0-beta.22).

| SP1 (Rust)                                   | Noir                                  |
|----------------------------------------------|---------------------------------------|
| `ICAO9303/src/lib.rs` `prove()`              | `ICAO9303/src/lib.nr` `prove()`       |
| `ICAO9303/src/main.rs` (guest entrypoint)    | `ICAO9303/src/main.nr.tmpl` + `variants.py` |
| `core-crypto/src/common.rs` (types)          | `ICAO9303/src/common.nr`              |
| `core-crypto/src/mrz.rs`                     | `ICAO9303/src/mrz.nr`                 |
| `core-crypto/src/sod.rs` `verify_signed_attributes` | `ICAO9303/src/sod.nr`          |
| `core-crypto/src/verify.rs`                  | `ICAO9303/src/verify.nr`              |
| `core-crypto` `parse_sod` / ASN.1            | outside the circuit (app; reference: `test/prepare_inputs.py`) |
| CSCA -> DSC + CSCA Merkle proof              | outside the circuit (server, `core-crypto` unchanged) |

What moved out of the circuit and why:

* **ASN.1 parsing.** The prover passes eContent, signedAttrs and the offsets
  of the DG1 hash / contentType / messageDigest; the circuit checks the DER
  bytes at those offsets.
* **CSCA -> DSC.** It uses no private data, and RSA-4096 / brainpoolP512r1
  CSCA signatures are too heavy for a phone. The circuit outputs
  `dsc_key_hash` (SHA-256 of the RSA modulus or EC x || y); the server checks
  the DSC the app sends hashes to it and is signed by a CSCA in its tree.
* **Runtime algorithm dispatch.** A Noir circuit has a fixed shape, so there
  is one circuit per DSC signature algorithm x signature hash (`variants.py`,
  62 of them: RSA PKCS#1 / PSS 1024-4096, ECDSA P-256/384/521 and
  brainpoolP256r1/384r1/512r1; SHA-1/224/256/384/512). The DG (LDS) hash
  algorithm is read from eContent at runtime, so it may differ from the
  signature hash, as before. DSC keys with explicit EC parameters are routed
  by their prime, like `verify_explicit_ec_spki`.
* Only DG1 is hashed in-circuit (the journal only uses DG1). The app checks
  the other provided DGs against the SOD before proving (so a corrupted DG is
  still rejected), but the journal's `verified_dgs` is `[1]` instead of e.g.
  `[1, 2, 11]` -- the one remaining difference from the SP1 journal.
* ECDSA signatures are normalized to low-s before proving (Noir's P-256 black
  box requires it; `(r, n - s)` is the same signature).

## Build

```bash
python3 src/circuits/variants.py --compile        # -> artifacts/noir/<name>.json
# verification keys (passport-mono): passport-verify vk artifacts/noir artifacts/noir
(cd artifacts/noir && sha256sum -c SHA256SUMS)     # reproducible build check
```

The compiled circuits (~330 MB) are not committed; their hashes are in
`artifacts/noir/SHA256SUMS`, the verification keys are committed.

## Review

The port, function by function, against the SP1 code:

```bash
git diff --no-index <(git show main:src/circuits/ICAO9303/src/lib.rs) src/circuits/ICAO9303/src/lib.nr
git diff --no-index <(git show main:src/core-crypto/src/mrz.rs) src/circuits/ICAO9303/src/mrz.nr
```

## Tests: old vs new, directly

All test passports are synthetic (`test/fake_passport.py`, openssl-signed;
CSCA -> DSC -> SOD -> DG1/DG2/DG11, TD3 and TD1). The reference for "old" is
the SP1 circuit's `prove()` copied verbatim into
`core-crypto/examples/sp1_reference.rs` and run natively.

```bash
cargo build --release --example sp1_reference -p core-crypto
# passport-verify comes from passport-mono (src/host)
python3 src/circuits/test/differential.py       # 655 cases, ~1 h; --quick ~5 min
python3 src/circuits/test/e2e_server.py         # real proofs + real server
```

* `differential.py` runs every case through the SP1 reference and through
  the new system (app input prep + Noir circuit + the server's checks) and
  requires the same accept/reject decision and the same journal (uid,
  issuing country, disclosed fields, age check): all 62 circuits, explicit
  curves and mixed DG/signature hashes, an MRZ x birth date x reference date x
  minimum age sweep (TD1 + TD3, century boundary, leap day, non-digit dates),
  a disclosure sweep, tampered passports (MRZ, DG2, eContent, signedAttrs,
  signature, DSC, untrusted CSCA, DG1 swapped) and malicious-prover attacks
  (forged offsets / lengths / padding / hash algorithm, RSA exponent 1 and 3,
  wrong Barrett parameter, PSS salt, forged DSC key, own DSC, request and
  public-key swaps).
* `e2e_server.py` proves with the same noir_rs as the phone, posts to a
  local `passport-verify-server`, and compares the stored record with
  `extract_public_values` of the SP1 journal; tampered proofs, public inputs,
  replays, other DSCs / circuits / disclosure requests must fail. Every
  stored record must also pass `passport-verify verify-record` (independent
  verification from public data: CSCA Merkle proof -> CSCA signs DSC -> DSC
  key == proof's key -> proof -> public values), and tampered records (public
  values, key, DSC, CSCA, root, circuit, proof bytes) must fail it.
* The app's Dart port of `prepare_inputs.py` is checked against it in
  riscpass-mobile `test/noir_inputs_test.dart` (fixtures:
  `test/make_app_fixtures.py`).

Signature libraries (RSA, ECDSA incl. brainpool) are zkPassport's
Apache-2.0 Noir libraries (`zkpassport/circuits`, `noir_rsa`, `noir-ecdsa`).
