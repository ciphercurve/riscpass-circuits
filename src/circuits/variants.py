#!/usr/bin/env python3
"""Generate one Noir circuit per DSC signature algorithm from
ICAO9303/src/main.nr.tmpl, then (with --compile) build them all and copy the
artifacts to ../../artifacts/noir/<name>.json.

--check (after --compile, or on its own after `nargo compile` in variants/)
compares each circuit's bytecode + ABI with artifacts/noir/BYTECODE_SHA256SUMS.
That is the check that matters: a compiled JSON also embeds the source text
(file_map), so editing a comment changes the JSON's SHA-256 (SHA256SUMS, what
the app pins) without changing the circuit.

The Rust/SP1 circuit dispatched on the signature OID at runtime
(core-crypto `verify_cert_signature`); a Noir circuit has a fixed shape, so
the same dispatch happens here at generation time, and the app picks the
circuit by name (see `name()` below -- the app and server use the same
naming).
"""
import hashlib, json, pathlib, shutil, subprocess, sys

HERE = pathlib.Path(__file__).resolve().parent
OUT = HERE / "variants"
ARTIFACTS = HERE.parent.parent / "artifacts" / "noir"
TEMPLATE = (HERE / "ICAO9303" / "src" / "main.nr.tmpl").read_text()

# signerInfo digest (signature hash). The DG hash algorithm is read from
# eContent at runtime, so it is not part of the variant.
HASHES = {"sha1": 20, "sha224": 28, "sha256": 32, "sha384": 48, "sha512": 64}
RSA_BITS = [1024, 2048, 3072, 4096]
# curve name -> (field bytes, verify function in ICAO9303::verify)
CURVES = {
    "p256": (32, "verify_nist_p256"),
    "p384": (48, "verify_nist_p384"),
    "p521": (66, "verify_nist_p521"),
    "brainpoolP256r1": (32, "verify_brainpool_256r1"),
    "brainpoolP384r1": (48, "verify_brainpool_384r1"),
    "brainpoolP512r1": (64, "verify_brainpool_512r1"),
}


def name(alg: str, hash_: str) -> str:
    return f"{alg}_{hash_}"


def variants():
    for hash_, h in HASHES.items():
        for pss in (0, 1):
            if hash_ == "sha224":
                break  # noir_rsa has no SHA-224 RSA verifier
            for bits in RSA_BITS:
                n = bits // 8
                alg = f"rsa_{'pss' if pss else 'pkcs1'}_{bits}"
                yield name(alg, hash_), h, {
                    "VERIFY_FN": "verify_rsa",
                    "KEY_PARAMS": (
                        f"dsc_modulus: [u8; {n}],\n    dsc_redc_param: [u8; {n + 1}],\n"
                        f"    dsc_exponent: u32,\n    signature: [u8; {n}],\n    pss_salt_len: u32,"
                    ),
                    "DSC_KEY": "dsc_modulus",
                    "VERIFY_CALL": (
                        f"verify_rsa::<{n}, {pss}, {h}>(dsc_modulus, dsc_redc_param, signature, "
                        "dsc_exponent, hash, pss_salt_len)"
                    ),
                }
        for curve, (c, fn) in CURVES.items():
            if curve == "p256" and hash_ == "sha256":
                fn = "verify_nist_p256_blackbox"  # native black box, much cheaper
                generic = ""
            else:
                generic = f"::<{h}>"
            yield name(f"ecdsa_{curve}", hash_), h, {
                "VERIFY_FN": fn,
                "KEY_PARAMS": (
                    f"dsc_key: [u8; {2 * c}], // x || y\n"
                    f"    signature_r: [u8; {c}],\n    signature_s: [u8; {c}],"
                ),
                "DSC_KEY": "dsc_key",
                "VERIFY_CALL": (
                    f"{fn}{generic}(get_array_slice(dsc_key, 0), get_array_slice(dsc_key, {c}), "
                    "signature_r, signature_s, hash)"
                ),
            }


def generate(only=None):
    if OUT.exists():
        shutil.rmtree(OUT)
    members = []
    for nm, h, subst in variants():
        if only and nm not in only:
            continue
        src = TEMPLATE
        for k, v in {"NAME": nm, "H_SA": str(h), **subst}.items():
            src = src.replace("{{" + k + "}}", v)
        d = OUT / nm
        (d / "src").mkdir(parents=True)
        (d / "src" / "main.nr").write_text(src)
        (d / "Nargo.toml").write_text(
            f'[package]\nname = "{nm}"\ntype = "bin"\ncompiler_version = ">=1.0.0"\n\n'
            '[dependencies]\nICAO9303 = { path = "../../ICAO9303" }\n'
            'utils = { tag = "noir-v1.0.0-beta.22", git = "https://github.com/zkpassport/circuits", '
            'directory = "src/noir/lib/utils" }\n'
        )
        members.append(nm)
    (OUT / "Nargo.toml").write_text(
        "[workspace]\nmembers = [\n" + "".join(f'    "{m}",\n' for m in members) + "]\n"
    )
    return members


def bytecode_hash(path):
    """SHA-256 of the circuit itself: bytecode + ABI, without debug info/source."""
    j = json.loads(pathlib.Path(path).read_text())
    return hashlib.sha256((j["bytecode"] + json.dumps(j["abi"], sort_keys=True)).encode()).hexdigest()


def check(members):
    want = dict(l.split()[::-1] for l in (ARTIFACTS / "BYTECODE_SHA256SUMS").read_text().splitlines())
    bad = [m for m in members if bytecode_hash(OUT / "target" / f"{m}.json") != want.get(m)]
    print(f"bytecode check: {len(members) - len(bad)}/{len(members)} identical" + (f", differ: {bad}" if bad else ""))
    return not bad


if __name__ == "__main__":
    args = [a for a in sys.argv[1:] if not a.startswith("--")]
    members = generate(set(args) or None)
    print(f"generated {len(members)} circuits in {OUT}")
    if "--compile" in sys.argv:
        subprocess.run(["nargo", "compile", "--workspace", "--silence-warnings"], cwd=OUT, check=True)
        ARTIFACTS.mkdir(parents=True, exist_ok=True)
        for m in members:
            shutil.copy(OUT / "target" / f"{m}.json", ARTIFACTS / f"{m}.json")
        print(f"copied {len(members)} artifacts to {ARTIFACTS}")
    if "--check" in sys.argv and not check(members):
        sys.exit(1)
