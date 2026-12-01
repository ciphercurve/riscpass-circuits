#!/usr/bin/env python3
"""Reference implementation of the prover-side input preparation (the app
does the same in Dart, lib/services/noir_inputs.dart): parse EF.SOD outside
the circuit, pick the circuit variant and write its Prover.toml.

usage: prepare_inputs.py passport.json OUT_PROVER_TOML [reveal flags 0/1 x8] [min_age ref_date]
Prints the chosen variant name.
"""
import hashlib, json, sys

SIG_ALG_HASH = {  # signatureAlgorithm OIDs that imply the hash
    "1.2.840.113549.1.1.5": "sha1", "1.2.840.113549.1.1.11": "sha256",
    "1.2.840.113549.1.1.12": "sha384", "1.2.840.113549.1.1.13": "sha512",
}
HASH_OIDS = {"1.3.14.3.2.26": "sha1", "2.16.840.1.101.3.4.2.1": "sha256",
             "2.16.840.1.101.3.4.2.2": "sha384", "2.16.840.1.101.3.4.2.3": "sha512"}
HASH_OIDS["2.16.840.1.101.3.4.2.4"] = "sha224"
HASH_LEN = {"sha1": 20, "sha224": 28, "sha256": 32, "sha384": 48, "sha512": 64}
# Explicit (SpecifiedECDomain) curve parameters are routed by their prime,
# exactly like core-crypto verify_explicit_ec_spki.
CURVE_PRIMES = {
    "ffffffff00000001000000000000000000000000ffffffffffffffffffffffff": ("p256", 32),
    "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff": ("p384", 48),
    "01" + "ff" * 65: ("p521", 66),
    "a9fb57dba1eea9bc3e660a909d838d726e3bf623d52620282013481d1f6e5377": ("brainpoolP256r1", 32),
    "8cb91e82a3386d280f5d6f7e50e641df152f7109ed5456b412b1da197fb71123acd3a729901d1a7187470013310"
    "7ec53": ("brainpoolP384r1", 48),
    "aadd9db8dbe9c48b3fd4e6ae33c9fc07cb308db3b3c9d20ed6639cca703308717d4d9b009bc66842aecda12ae6a380e6"
    "2881ff2f2d82c68528aa6056583a48f3": ("brainpoolP512r1", 64),
}
LDS_OID = "2.23.136.1.1.1"
# Curve orders, for low-s normalization: Noir's P-256 black box (like
# BIP-62) only accepts s <= n/2, while the SP1 circuit accepted any s.
# (r, n - s) is the same signature in the other form, so normalize.
CURVE_ORDERS = {
    "p256": 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551,
    "p384": 0xffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf581a0db248b0a77aecec196accc52973,
    "p521": 0x01fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffa51868783bf2f966b7fcc0148f709a5d03bb5c9b8899c47aebb6fb71e91386409,
    "brainpoolP256r1": 0xa9fb57dba1eea9bc3e660a909d838d718c397aa3b561a6f7901e0e82974856a7,
    "brainpoolP384r1": 0x8cb91e82a3386d280f5d6f7e50e641df152f7109ed5456b31f166e6cac0425a7cf3ab6af6b7fc3103b883202e9046565,
    "brainpoolP512r1": 0xaadd9db8dbe9c48b3fd4e6ae33c9fc07cb308db3b3c9d20ed6639cca70330870553e5c414ca92619418661197fac10471db1d381085ddaddb58796829ca90069,
}


class Unsupported(Exception):
    """The new system cannot prove this passport (the app shows an error)."""


class Invalid(Exception):
    """The SP1 circuit would also have rejected this passport."""
CURVE_OIDS = {"1.2.840.10045.3.1.7": ("p256", 32), "1.3.132.0.34": ("p384", 48),
              "1.3.132.0.35": ("p521", 66), "1.3.36.3.3.2.8.1.1.7": ("brainpoolP256r1", 32),
              "1.3.36.3.3.2.8.1.1.11": ("brainpoolP384r1", 48),
              "1.3.36.3.3.2.8.1.1.13": ("brainpoolP512r1", 64)}
EC, SA = 700, 256
CONTENT_TYPE_ATTR = bytes.fromhex("06092a864886f70d010903310806066781080101" + "01")
MESSAGE_DIGEST_OID = bytes.fromhex("06092a864886f70d010904")


def parse(b, i=0):
    """-> (tag, header_len, value_start, end)"""
    tag = b[i]
    ln = b[i + 1]
    hl = 2
    if ln & 0x80:
        k = ln & 0x7F
        ln = int.from_bytes(b[i + 2:i + 2 + k], "big")
        hl += k
    return tag, i + hl, i + hl + ln


def children(b, start, end):
    out = []
    while start < end:
        t, v, e = parse(b, start)
        out.append((t, start, v, e))
        start = e
    return out


def oid_str(b):
    a = [b[0] // 40, b[0] % 40]
    v = 0
    for x in b[1:]:
        v = (v << 7) | (x & 0x7F)
        if not x & 0x80:
            a.append(v)
            v = 0
    return ".".join(map(str, a))


def parse_sod(sod):
    _, v, e = parse(sod)                      # 0x77
    _, v, e = parse(sod, v)                   # ContentInfo
    ci = children(sod, v, e)
    _, v, e = parse(sod, ci[1][2])            # [0] -> SignedData
    sd = children(sod, v, e)
    eci = children(sod, sd[2][2], sd[2][3])   # encapContentInfo
    if oid_str(sod[eci[0][2]:eci[0][3]]) != LDS_OID:
        raise Invalid("eContentType is not the LDS Security Object")
    _, ov, oe = parse(sod, eci[1][2])         # [0] -> OCTET STRING
    e_content = sod[ov:oe]
    certs = [c for c in sd if c[0] == 0xA0][0]
    dsc = sod[certs[2]:certs[3]]
    sinfos = [c for c in sd if c[0] == 0x31][-1]
    si = children(sod, sinfos[2], sinfos[3])[0]
    si = children(sod, si[2], si[3])
    digest_alg = oid_str(sod[children(sod, si[2][2], si[2][3])[0][2]:children(sod, si[2][2], si[2][3])[0][3]])
    sas = [c for c in si if c[0] == 0xA0]
    if not sas:
        raise Unsupported("SOD without signedAttrs")
    sa = sas[0]
    signed_attrs = b"\x31" + sod[sa[1] + 1:sa[3]]
    sig_alg_seq = [c for c in si if c[0] == 0x30][-1]
    sig_alg_kids = children(sod, sig_alg_seq[2], sig_alg_seq[3])
    sig_alg = oid_str(sod[sig_alg_kids[0][2]:sig_alg_kids[0][3]])
    sig_params = sod[sig_alg_kids[1][1]:sig_alg_kids[1][3]] if len(sig_alg_kids) > 1 else b""
    sig = [c for c in si if c[0] == 0x04][-1]
    return e_content, dsc, HASH_OIDS[digest_alg], signed_attrs, sig_alg, sig_params, sod[sig[2]:sig[3]]


def spki_of(cert):
    _, v, e = parse(cert)
    tbs = children(cert, v, e)[0]
    kids = children(cert, tbs[2], tbs[3])
    off = 1 if kids[0][0] == 0xA0 else 0
    s = kids[5 + off]
    return cert[s[1]:s[3]]


def dsc_key(spki):
    kids = children(spki, *parse(spki)[1:])
    alg = children(spki, kids[0][2], kids[0][3])
    key_oid = oid_str(spki[alg[0][2]:alg[0][3]])
    bits = spki[kids[1][2] + 1:kids[1][3]]  # BIT STRING, skip unused-bits byte
    if key_oid == "1.2.840.113549.1.1.1":
        rsa = children(bits, *parse(bits)[1:])
        n = int.from_bytes(bits[rsa[0][2]:rsa[0][3]], "big")
        e = int.from_bytes(bits[rsa[1][2]:rsa[1][3]], "big")
        return "rsa", n, e
    if alg[1][0] == 0x30:  # SpecifiedECDomain: route by the field prime
        ecd = children(spki, alg[1][2], alg[1][3])
        fid = children(spki, ecd[1][2], ecd[1][3])
        prime = spki[fid[1][2]:fid[1][3]].lstrip(b"\0").hex()
        if prime not in CURVE_PRIMES:
            raise Unsupported("unknown explicit EC curve")
        curve, c = CURVE_PRIMES[prime]
    else:
        oid = oid_str(spki[alg[1][2]:alg[1][3]])
        if oid not in CURVE_OIDS:
            raise Unsupported(f"curve {oid}")
        curve, c = CURVE_OIDS[oid]
    assert bits[0] == 4, "compressed EC points not supported"
    return "ecdsa", curve, bits[1:]


def der_sig_rs(sig, c, n):
    kids = children(sig, *parse(sig)[1:])
    r = int.from_bytes(sig[kids[0][2]:kids[0][3]], "big")
    s = int.from_bytes(sig[kids[1][2]:kids[1][3]], "big")
    if s > n // 2:
        s = n - s
    return list(r.to_bytes(c, "big")), list(s.to_bytes(c, "big"))


def pad(b, n):
    assert len(b) <= n, f"{len(b)} > {n}"
    return list(b) + [0] * (n - len(b))


def prepare(passport, reveal=(0,) * 8, age=None, public_key=bytes(32)):
    sod = bytes.fromhex(passport["sod"])
    dg1 = bytes.fromhex(passport["dgs"]["1"])
    e_content, dsc, sa_hash, signed_attrs, sig_alg, sig_params, sig = parse_sod(sod)
    lds = children(e_content, *parse(e_content)[1:])
    lds_alg = children(e_content, lds[1][2], lds[1][3])
    dg_hash = HASH_OIDS[oid_str(e_content[lds_alg[0][2]:lds_alg[0][3]])]
    H = HASH_LEN[sa_hash]
    HD = HASH_LEN[dg_hash]

    # Same DG checks as the SP1 circuit: every provided DG listed in the SOD
    # must match its hash, and DG1 must be listed. (Only DG1 is re-hashed
    # inside the Noir circuit; the others are checked here, before proving.)
    stored = {}
    for t, s0, v, e in children(e_content, lds[2][2], lds[2][3]):
        k = children(e_content, v, e)
        stored[e_content[k[0][2]]] = e_content[k[1][2]:k[1][3]]
    for n, b in passport["dgs"].items():
        if int(n) in stored and hashlib.new(dg_hash, bytes.fromhex(b)).digest() != stored[int(n)]:
            raise Invalid(f"DG{n} hash mismatch")
    if 1 not in stored:
        raise Invalid("DG1 is not covered by the SOD hash list")

    # signedAttrs: exactly one contentType and messageDigest attribute
    for needle in (CONTENT_TYPE_ATTR[:11], MESSAGE_DIGEST_OID):
        if signed_attrs.count(needle) != 1:
            raise Invalid("signedAttrs must contain exactly one contentType / messageDigest")
    if CONTENT_TYPE_ATTR not in signed_attrs:
        raise Invalid("contentType attribute is not the LDS Security Object")

    pattern = bytes([0x30, HD + 5, 0x02, 0x01, 0x01, 0x04, HD])
    if pattern not in e_content:
        raise Invalid("DG1 hash not found")
    w = {
        "input": {
            "dg1": pad(dg1, 95), "dg1_len": len(dg1),
            "e_content": pad(e_content, EC), "e_content_len": len(e_content),
            "dg1_hash_offset": e_content.index(pattern) + len(pattern),
            "dg_hash_len": HD,
            "signed_attrs": pad(signed_attrs, SA), "signed_attrs_len": len(signed_attrs),
            "content_type_offset": signed_attrs.index(CONTENT_TYPE_ATTR),
            "message_digest_offset": signed_attrs.index(MESSAGE_DIGEST_OID),
        },
        "request": {
            "reveal_fields": [bool(x) for x in reveal],
            "age_check": age is not None,
            "minimum_age": age[0] if age else 0,
            "reference_date": list(age[1].encode()) if age else [0] * 8,
        },
        "public_key": list(public_key),
    }
    kind = dsc_key(spki_of(dsc))
    if kind[0] == "rsa":
        _, n, e = kind
        nb = (n.bit_length() + 7) // 8
        if nb * 8 not in (1024, 2048, 3072, 4096):
            raise Unsupported(f"RSA-{n.bit_length()}")
        if e != 65537:
            raise Unsupported(f"RSA exponent {e}")
        if sa_hash == "sha224":
            raise Unsupported("RSA with SHA-224")
        pss = sig_alg == "1.2.840.113549.1.1.10"
        salt = H
        if pss and sig_params:  # RSASSA-PSS-params: [2] saltLength
            for t, s, v, end in children(sig_params, *parse(sig_params)[1:]):
                if t == 0xA2:
                    _, iv, ie = parse(sig_params, v)
                    salt = int.from_bytes(sig_params[iv:ie], "big")
        variant = f"rsa_{'pss' if pss else 'pkcs1'}_{nb * 8}_{sa_hash}"
        w.update({
            "dsc_modulus": list(n.to_bytes(nb, "big")),
            "dsc_redc_param": list(((1 << (2 * nb * 8 + 6)) // n).to_bytes(nb + 1, "big")),
            "dsc_exponent": e, "signature": pad(sig, nb), "pss_salt_len": salt,
        })
        key_bytes = n.to_bytes(nb, "big")
    else:
        _, curve, point = kind
        c = len(point) // 2
        r, s = der_sig_rs(sig, c, CURVE_ORDERS[curve])
        variant = f"ecdsa_{curve}_{sa_hash}"
        w.update({"dsc_key": list(point), "signature_r": r, "signature_s": s})
        key_bytes = point
    return variant, w, dsc, hashlib.sha256(key_bytes).hexdigest()


def toml(w):
    def val(v):
        if isinstance(v, bool):
            return "true" if v else "false"
        if isinstance(v, list):
            return "[" + ", ".join(val(x) for x in v) + "]"
        return f'"{v}"'
    top = [f"{k} = {val(v)}" for k, v in w.items() if not isinstance(v, dict)]
    tables = [f"\n[{k}]\n" + "\n".join(f"{kk} = {val(vv)}" for kk, vv in v.items())
              for k, v in w.items() if isinstance(v, dict)]
    return "\n".join(top) + "\n" + "\n".join(tables) + "\n"


if __name__ == "__main__":
    p = json.load(open(sys.argv[1]))
    reveal = [int(x) for x in sys.argv[3:11]] or [0] * 8
    age = (int(sys.argv[11]), sys.argv[12]) if len(sys.argv) > 12 else None
    variant, w, _, key_hash = prepare(p, reveal, age)
    open(sys.argv[2], "w").write(toml(w))
    print(variant, key_hash)
