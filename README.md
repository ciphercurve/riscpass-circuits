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

## Data layouts

Everything the circuit reads is at a fixed position or at an offset the
prover supplies and the circuit checks. The same tables are in the source,
next to the code that reads them.

### Private inputs (`PassportInput`, `common.nr`)

Arrays are zero-padded to their maximum size; `*_len` is the real length
(the hash functions check the padding is zero).

| field                   | type       | what it is                                             |
|-------------------------|------------|--------------------------------------------------------|
| `dg1`, `dg1_len`        | [u8; 95]   | raw EF.DG1                                             |
| `e_content`, `e_content_len` | [u8; 700] | SOD eContent (LDSSecurityObject, holds the DG hashes) |
| `dg1_hash_offset`       | u32        | where DG1's hash starts in `e_content`                 |
| `dg_hash_len`           | u32        | LDS digest size 20/28/32/48/64, checked against the OID |
| `signed_attrs`, `signed_attrs_len` | [u8; 256] | SOD signedAttrs re-tagged as SET (the signed bytes) |
| `content_type_offset`   | u32        | where the contentType attribute starts in `signed_attrs` |
| `message_digest_offset` | u32        | where the messageDigest attribute starts in `signed_attrs` |

Plus per variant: the DSC key (RSA modulus + Barrett parameter + exponent,
or EC x || y) and the SOD signature.

### What the circuit checks, in order (`lib.nr` `prove`)

| step | check                                                         | file       |
|------|---------------------------------------------------------------|------------|
| 1    | DSC signature over hash(signedAttrs)                          | `verify.nr` |
| 2    | signedAttrs: contentType = LDS, messageDigest = hash(eContent) | `sod.nr`   |
| 3    | eContent: hash algorithm OID; DG1 entry = hash(DG1)           | `sod.nr`   |
| 4    | DG1 is `61 L 5F1F L' <MRZ>`, MRZ 88 or 90 chars               | `mrz.nr`   |
| 5    | outputs: uid = sha256(DG1), country, dsc_key_hash, disclosed MRZ, age check | `lib.nr` |

### signedAttrs (`sod.nr`)

contentType attribute, at `content_type_offset`, matched byte for byte:

| bytes  | value                              | meaning                          |
|--------|------------------------------------|----------------------------------|
| 0..11  | `06 09 2A 86 48 86 F7 0D 01 09 03` | OID 1.2.840.113549.1.9.3 contentType |
| 11..13 | `31 08`                            | SET, 8 bytes                     |
| 13..21 | `06 06 67 81 08 01 01 01`          | OID 2.23.136.1.1.1 LDS Security Object |

messageDigest attribute, at `message_digest_offset` (H = signature digest size):

| bytes     | value                              | meaning                        |
|-----------|------------------------------------|--------------------------------|
| 0..11     | `06 09 2A 86 48 86 F7 0D 01 09 04` | OID 1.2.840.113549.1.9.4 messageDigest |
| 11        | `31`                               | SET                            |
| 12        | H + 2                              | exactly one value              |
| 13        | `04`                               | OCTET STRING                   |
| 14        | H                                  | digest length                  |
| 15..15+H  | digest                             | must equal hash(eContent)      |

### eContent / LDSSecurityObject (`sod.nr`)

L = length of the outer SEQUENCE header (2, 3 or 4 bytes):

| bytes   | value        | meaning                                   |
|---------|--------------|-------------------------------------------|
| 0       | `30`         | SEQUENCE                                  |
| 1..L    | length       | `ll`, `81 ll` or `82 ll ll`               |
| L..L+3  | `02 01 vv`   | version INTEGER                           |
| L+3     | `30`         | hashAlgorithm SEQUENCE                    |
| L+5..   | `06 ...`     | hash OID, must match `dg_hash_len`        |

DG1's entry, `dg1_hash_offset` pointing at the hash (h = LDS digest size):

| byte (relative) | value  | meaning              |
|-----------------|--------|----------------------|
| -7              | `30`   | SEQUENCE             |
| -6              | h + 5  | SEQUENCE length      |
| -5, -4          | `02 01`| INTEGER, 1 byte      |
| -3              | `01`   | data group number 1  |
| -2, -1          | `04` h | OCTET STRING, h bytes |
| 0..h            | hash   | must equal hash(DG1) |

The prover picks the offsets, but every byte checked is under the DSC
signature, so it can only point at what the issuer signed. Each pattern is
an OID plus tags and lengths, and the messageDigest and DG1 entries must
also be followed by a matching hash, so pointing anywhere else would need a
hash preimage.

### DG1 and the MRZ (`mrz.nr`)

| bytes      | value    | meaning                               |
|------------|----------|---------------------------------------|
| 0          | `61`     | APPLICATION 1                         |
| 1          | len + 3  | outer length                          |
| 2..4       | `5F 1F`  | MRZ tag                               |
| 4          | len      | 88 (TD3 passport) or 90 (TD1 ID card) |
| 5..5+len   | MRZ      |                                       |

MRZ character ranges per revealable field (end exclusive); characters
outside these (check digits, optional data) are never revealed:

| field           | TD3 (2 x 44) | TD1 (3 x 30) |
|-----------------|--------------|--------------|
| document_type   | 0..2         | 0..2         |
| country         | 2..5         | 2..5         |
| name            | 5..44        | 60..90       |
| document_number | 44..53       | 5..14        |
| nationality     | 54..57       | 45..48       |
| date_of_birth   | 57..63       | 30..36       |
| sex             | 64..65       | 37..38       |
| date_of_expiry  | 65..71       | 38..44       |

### Public inputs (218 field elements, one byte or bool each)

This is what the server and `passport-verify verify-record` decode
(`noir.rs` `NoirJournal::from_proof`). A proof is
`[u32 BE count][count x 32-byte fields][proof]`.

| index    | count | field                                   | set by   |
|----------|-------|-----------------------------------------|----------|
| 0        | 8     | request.reveal_fields                   | server   |
| 8        | 1     | request.age_check                       | server   |
| 9        | 1     | request.minimum_age                     | server   |
| 10       | 8     | request.reference_date (YYYYMMDD)       | server   |
| 18       | 32    | public_key (the user's key)             | user     |
| 50       | 1     | verified (always 1)                     | circuit  |
| 51       | 32    | uid = sha256(DG1)                       | circuit  |
| 83       | 3     | issuing_country                         | circuit  |
| 86       | 32    | dsc_key_hash                            | circuit  |
| 118      | 90    | disclosed MRZ (`<` where not revealed)  | circuit  |
| 208      | 1     | age_check_result.minimum_age            | circuit  |
| 209      | 8     | age_check_result.reference_date         | circuit  |
| 217      | 1     | age_check_result.is_over_age            | circuit  |

`dsc_key_hash` is sha256 of the RSA modulus or the EC point x || y. The
verifier also checks the DSC's key type and size match the circuit (a
brainpoolP512r1 x || y is as long as an RSA-1024 modulus).

## Build

```bash
python3 src/circuits/variants.py --compile --check  # -> artifacts/noir/<name>.json (~1 h)
# verification keys (passport-mono): passport-verify vk artifacts/noir artifacts/noir
```

The compiled circuits (`artifacts/noir/<name>.json`, ~330 MB) and their
verification keys (`<name>.vk`) are committed. Two hash lists in `artifacts/noir`:

| file                  | hashes                     | changes when                       |
|-----------------------|----------------------------|------------------------------------|
| `BYTECODE_SHA256SUMS` | bytecode + ABI             | the circuit changes                |
| `SHA256SUMS`          | the whole compiled JSON    | also on comment-only edits (the JSON embeds the source) |

`--check` compares a fresh build with `BYTECODE_SHA256SUMS`: that is the
reproducibility check. `SHA256SUMS` is the full `nargo compile` output as of
commit 1bfadee. The app does not use either list directly: riscpass-mobile
`tool/sync_circuits.sh` strips each circuit to `noir_version`, `abi` and
`bytecode`, serves those at `riscpass.com/circuits/`, and pins their SHA-256
in `assets/noir/manifest.json`. Comment-only changes here therefore don't
affect the app.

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
