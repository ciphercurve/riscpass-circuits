#!/usr/bin/env python3
"""Build a synthetic ICAO 9303 passport (CSCA, DSC, EF.SOD, DG1) with openssl,
for testing the Noir circuits without real passport data.

usage: fake_passport.py OUT_DIR ALG HASH [DG_HASH]
  ALG:  rsa_pkcs1_2048 | rsa_pss_3072 | ecdsa_p256 | ecdsa_brainpoolP256r1 | ...
        (ecdsa_*_explicit: DSC key with explicit curve parameters)
  HASH: signature digest, sha1 | sha224 | sha256 | sha384 | sha512
  DG_HASH: LDS (data group) digest, defaults to HASH
Writes OUT_DIR/{csca.pem, dsc.pem, sod.der, dg1.der, passport.json}.
"""
import json, pathlib, subprocess, sys

MRZ = ("P<UTOERIKSSON<<ANNA<MARIA<<<<<<<<<<<<<<<<<<<"
       "L898902C36UTO7408122F1204159ZE184226B<<<<<10")


def check_digit(s):
    v = lambda c: int(c) if c.isdigit() else (0 if c == "<" else ord(c) - 55)
    return str(sum(v(c) * w for c, w in zip(s, [7, 3, 1] * 20)) % 10)


def make_mrz(td1=False, country="UTO", surname="ERIKSSON", given="ANNA<MARIA",
             doc="L898902C3", nat="UTO", dob="740812", sex="F", expiry="120415"):
    """A TD3 (passport, 2x44) or TD1 (ID card, 3x30) MRZ."""
    name = f"{surname}<<{given}"
    if td1:
        l1 = f"ID{country}{doc:<<9}{check_digit(doc)}".ljust(30, "<")
        l2 = f"{dob}{check_digit(dob)}{sex}{expiry}{check_digit(expiry)}{nat}".ljust(29, "<") + "0"
        l3 = name.ljust(30, "<")[:30]
        return l1 + l2 + l3
    l1 = f"P<{country}{name}".ljust(44, "<")[:44]
    l2 = (f"{doc:<<9}{check_digit(doc)}{nat}{dob}{check_digit(dob)}{sex}{expiry}"
          f"{check_digit(expiry)}").ljust(42, "<") + "00"
    return l1 + l2
HASH_OIDS = {"sha1": "1.3.14.3.2.26", "sha224": "2.16.840.1.101.3.4.2.4",
             "sha256": "2.16.840.1.101.3.4.2.1",
             "sha384": "2.16.840.1.101.3.4.2.2", "sha512": "2.16.840.1.101.3.4.2.3"}
CURVES = {"p256": "prime256v1", "p384": "secp384r1", "p521": "secp521r1",
          "brainpoolP256r1": "brainpoolP256r1", "brainpoolP384r1": "brainpoolP384r1",
          "brainpoolP512r1": "brainpoolP512r1"}


def tlv(tag, body):
    n = len(body)
    if n < 0x80:
        ln = bytes([n])
    else:
        b = n.to_bytes((n.bit_length() + 7) // 8, "big")
        ln = bytes([0x80 | len(b)]) + b
    return bytes([tag]) + ln + body


def oid(s):
    a = [int(x) for x in s.split(".")]
    out = bytes([40 * a[0] + a[1]])
    for v in a[2:]:
        enc = [v & 0x7F]
        v >>= 7
        while v:
            enc.append(0x80 | (v & 0x7F))
            v >>= 7
        out += bytes(reversed(enc))
    return tlv(0x06, out)


def run(*args, **kw):
    subprocess.run(args, check=True, capture_output=True, **kw)


def keygen(path, alg):
    if alg.startswith("rsa"):
        bits = alg.split("_")[-1]
        run("openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", f"rsa_keygen_bits:{bits}", "-out", path)
    else:
        explicit = alg.endswith("_explicit")
        curve = CURVES[alg.split("_")[1]]
        run("openssl", "genpkey", "-algorithm", "EC", "-pkeyopt", f"ec_paramgen_curve:{curve}",
            "-pkeyopt", f"ec_param_enc:{'explicit' if explicit else 'named_curve'}", "-out", path)


def main(out, alg, hash_, dg_hash=None, mrz=MRZ, extra_dgs=True):
    dg_hash = dg_hash or hash_
    out = pathlib.Path(out)
    out.mkdir(parents=True, exist_ok=True)
    o = lambda f: str(out / f)
    # CSCA (RSA-4096, self-signed) -> DSC (ALG) signed by CSCA
    keygen(o("csca.key"), "rsa_4096")
    run("openssl", "req", "-x509", "-new", "-key", o("csca.key"), "-subj", "/C=UT/O=Utopia/CN=CSCA Utopia",
        "-days", "3650", "-sha256", "-out", o("csca.pem"))
    keygen(o("dsc.key"), alg)
    run("openssl", "req", "-new", "-key", o("dsc.key"), "-subj", "/C=UT/O=Utopia/CN=DS Utopia",
        "-out", o("dsc.csr"))
    run("openssl", "x509", "-req", "-in", o("dsc.csr"), "-CA", o("csca.pem"), "-CAkey", o("csca.key"),
        "-CAcreateserial", "-days", "1825", "-sha256", "-out", o("dsc.pem"))

    dg1 = tlv(0x61, b"\x5f\x1f" + bytes([len(mrz)]) + mrz.encode())
    dgs = {1: dg1}
    if extra_dgs:  # a photo-sized DG2 and a DG11, like real passports
        dgs[2] = tlv(0x75, bytes(range(256)) * 60)
        dgs[11] = tlv(0x6B, b"\x5c\x02\x5f\x0e")
    (out / "dg1.der").write_bytes(dg1)

    import hashlib
    h = lambda b: hashlib.new(dg_hash, b).digest()
    lds = tlv(0x30, tlv(0x02, b"\x00")
              + tlv(0x30, oid(HASH_OIDS[dg_hash]))
              + tlv(0x30, b"".join(tlv(0x30, tlv(0x02, bytes([n])) + tlv(0x04, h(b)))
                                   for n, b in sorted(dgs.items()))))
    (out / "lds.der").write_bytes(lds)

    cms = ["openssl", "cms", "-sign", "-binary", "-nodetach", "-nosmimecap", "-econtent_type",
           "2.23.136.1.1.1", "-in", o("lds.der"), "-signer", o("dsc.pem"), "-inkey", o("dsc.key"),
           "-md", hash_, "-outform", "DER", "-out", o("cms.der")]
    if "_pss_" in alg:
        hlen = hashlib.new(hash_, b"").digest_size
        em_len = int(alg.split("_")[-1]) // 8
        salt = min(hlen, em_len - hlen - 2)  # e.g. PSS-1024 with SHA-512
        cms += ["-keyopt", "rsa_padding_mode:pss", "-keyopt", f"rsa_pss_saltlen:{salt}"]
    run(*cms)
    sod = tlv(0x77, (out / "cms.der").read_bytes())
    (out / "sod.der").write_bytes(sod)
    (out / "passport.json").write_text(json.dumps(
        {"sod": sod.hex(), "dgs": {str(n): b.hex() for n, b in dgs.items()}}, indent=1))


if __name__ == "__main__":
    main(*sys.argv[1:5])
