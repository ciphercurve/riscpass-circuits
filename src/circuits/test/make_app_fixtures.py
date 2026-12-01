#!/usr/bin/env python3
"""Fixtures for the app's Dart port of prepare_inputs.py
(riscpass-mobile test/noir_inputs_test.dart): synthetic passports and the
inputs this reference produces for them.

usage: make_app_fixtures.py OUT_JSON
"""
import json, sys, tempfile, pathlib
sys.path.insert(0, str(pathlib.Path(__file__).parent))
from fake_passport import main as make_passport, make_mrz
from prepare_inputs import prepare

CASES = [  # (ALG, HASH, DG_HASH, td1)
    ("rsa_pkcs1_2048", "sha256", None, False), ("rsa_pss_2048", "sha256", None, False),
    ("rsa_pkcs1_1024", "sha1", "sha256", False), ("ecdsa_brainpoolP256r1", "sha256", None, True),
    ("ecdsa_brainpoolP256r1_explicit", "sha256", "sha1", False), ("ecdsa_p384", "sha384", "sha512", False),
] + [("ecdsa_p256", "sha256", None, False)] * 6  # several, so some have high-s signatures

out = []
with tempfile.TemporaryDirectory() as tmp:
    for i, (alg, h, dh, td1) in enumerate(CASES):
        d = pathlib.Path(tmp) / str(i)
        make_passport(d, alg, h, dh, make_mrz(td1=td1))
        p = json.load(open(d / "passport.json"))
        reveal = [1, 1, 1, 0, 1, 0, 0, 1]
        pk = bytes(range(32))
        variant, w, dsc, kh = prepare(p, reveal, (18, "20261201"), pk)
        out.append({"passport": p, "request": {"reveal_fields": [bool(x) for x in reveal],
                    "age_check": True, "minimum_age": 18, "reference_date": "20261201"},
                    "public_key": pk.hex(), "circuit": variant, "inputs": w,
                    "dsc": dsc.hex(), "dsc_key_hash": kh})
        print(variant)
json.dump(out, open(sys.argv[1], "w"))
