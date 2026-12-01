#!/usr/bin/env python3
"""Differential tests: the Noir system vs the SP1 circuit, on the same inputs.

  OLD = the SP1 circuit's prove(), verbatim (core-crypto example sp1_reference)
  NEW = prover-side input prep (prepare_inputs.py, = the app)
        + the Noir circuit (executed by `passport-verify execute`)
        + the server's checks (dsc key hash, CSCA -> DSC, request policy,
          disclosed-MRZ decoding; same functions as passport-mono's noir.rs)

For every case both systems must make the same accept/reject decision and,
when they accept, produce the same journal (uid, issuing_country, disclosed
fields, age check). Malicious-prover cases (forged witnesses) must be
rejected by NEW. All passports are synthetic (fake_passport.py).

usage: differential.py [--quick] [--only SUBSTRING]
env:   PASSPORT_VERIFY  path to passport-mono's `passport-verify` binary
       SP1_REFERENCE    path to the sp1_reference example binary
"""
import concurrent.futures as cf
import copy, hashlib, itertools, json, os, pathlib, random, subprocess, sys, tempfile, threading

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent.parent.parent
sys.path.insert(0, str(HERE))
from fake_passport import main as make_passport, make_mrz  # noqa: E402
from prepare_inputs import Invalid, Unsupported, prepare, parse, children  # noqa: E402

HOST = os.environ.get("PASSPORT_VERIFY", "/root/passport-mono/target/release/passport-verify")
REF = os.environ.get("SP1_REFERENCE", str(ROOT / "target/release/examples/sp1_reference"))
CIRCUITS = pathlib.Path(os.environ.get("CIRCUITS_DIR", ROOT / "artifacts" / "noir"))
FIELDS = ["document_type", "country", "name", "document_number", "nationality",
          "date_of_birth", "date_of_expiry", "sex"]
TMP = pathlib.Path(tempfile.mkdtemp(prefix="riscpass-diff-"))
_abi_cache, _lock = {}, threading.Lock()


# ── OLD ──────────────────────────────────────────────────────────────────────

def ref(mode, payload):
    r = subprocess.run([REF, mode], input=json.dumps(payload), capture_output=True, text=True)
    if r.returncode:
        raise RuntimeError(r.stderr)
    return json.loads(r.stdout)


def run_old(passport, csca_der, reveal_names, age):
    leaf = list(hashlib.sha256(csca_der).digest())
    inp = {
        "sod_bytes": list(bytes.fromhex(passport["sod"])),
        "dg_bytes": {k: list(bytes.fromhex(v)) for k, v in passport["dgs"].items()},
        "csca_der": list(csca_der),
        "csca_merkle_root": leaf,  # single-leaf tree
        "csca_merkle_proof": {"path": []},
        "request": {"reveal_fields": reveal_names,
                    "age_check": {"minimum_age": age[0], "reference_date": age[1]} if age else None},
    }
    out = ref("prove", inp)
    if "error" in out:
        return {"reject": out["error"]}
    return {"uid": out["uid"], "issuing_country": out["issuing_country"],
            "disclosed": out["disclosed"], "age_check_result": out["age_check_result"],
            "verified_dgs": out["verified_dgs"]}


# ── NEW ──────────────────────────────────────────────────────────────────────

def flatten(params, inputs):
    """Initial witness in ABI order (same as the app's witnessMap)."""
    out = []

    def push(t, v):
        k = t["kind"]
        if k == "struct":
            for f in t["fields"]:
                push(f["type"], v[f["name"]])
        elif k == "array":
            assert len(v) == t["length"], (len(v), t["length"])
            for x in v:
                push(t["type"], x)
        elif k == "boolean":
            out.append("0x1" if v else "0x0")
        else:
            out.append(hex(int(v)))
    for p in params:
        push(p["type"], inputs[p["name"]])
    return {str(i): v for i, v in enumerate(out)}


def execute(circuit, w):
    """-> list of public input values, or an error string."""
    with _lock:
        if circuit not in _abi_cache:
            _abi_cache[circuit] = json.load(open(CIRCUITS / f"{circuit}.json"))["abi"]["parameters"]
    wf = TMP / f"w-{threading.get_ident()}.json"
    wf.write_text(json.dumps(flatten(_abi_cache[circuit], w)))
    r = subprocess.run([HOST, "execute", str(CIRCUITS / f"{circuit}.json"), str(wf)],
                       capture_output=True, text=True)
    if r.returncode:
        return f"execute failed: {r.stderr[-300:]}"
    out = json.loads(r.stdout)
    return out.get("error") or [int(x, 16) for x in out["public_inputs"]]


def decode(pub):
    """Same layout as passport-mono src/server/src/noir.rs NoirJournal."""
    assert len(pub) == 218, len(pub)
    assert all(x < 256 for x in pub)
    it = iter(pub)
    take = lambda n: [next(it) for _ in range(n)]
    j = {"reveal": [bool(x) for x in take(8)], "age_check": bool(take(1)[0]),
         "minimum_age": take(1)[0], "reference_date": bytes(take(8)),
         "public_key": bytes(take(32)), "verified": take(1)[0], "uid": bytes(take(32)),
         "issuing_country": bytes(take(3)).decode(), "dsc_key_hash": bytes(take(32)),
         "disclosed": bytes(x for x in take(90) if x).decode(),
         "out_minimum_age": take(1)[0], "out_reference_date": bytes(take(8)),
         "is_over_age": take(1)[0]}
    return j


def server_dsc_key_hash(dsc_der):
    """passport-mono noir.rs dsc_key_hash, re-stated."""
    from prepare_inputs import spki_of, dsc_key
    k = dsc_key(spki_of(dsc_der))
    if k[0] == "rsa":
        n = k[1]
        return hashlib.sha256(n.to_bytes((n.bit_length() + 7) // 8, "big")).digest()
    return hashlib.sha256(k[2]).digest()


def run_new(passport, csca_der, reveal_names, age, public_key=bytes(range(32)),
            witness_attack=None, policy=None):
    """The whole new system: app prep -> circuit -> server checks."""
    reveal = [f in reveal_names for f in FIELDS]
    try:
        circuit, w, dsc_der, _ = prepare(passport, reveal, age, public_key)
    except Invalid as e:
        return {"reject": f"app: {e}"}
    except Unsupported as e:
        return {"unsupported": str(e)}
    if witness_attack:
        w, dsc_der = witness_attack(copy.deepcopy(w), dsc_der)
    pub = execute(circuit, w)
    if isinstance(pub, str):
        return {"reject": f"circuit: {pub[:200]}"}
    j = decode(pub)
    # server: request policy and key binding
    pol_reveal, pol_age = policy or (reveal_names, age)
    want = {"reveal": [f in pol_reveal for f in FIELDS], "age_check": pol_age is not None,
            "minimum_age": pol_age[0] if pol_age else 0,
            "reference_date": pol_age[1].encode() if pol_age else bytes(8)}
    if any(j[k] != v for k, v in want.items()):
        return {"reject": "server: request does not match policy"}
    if j["public_key"] != public_key:
        return {"reject": "server: proof bound to a different key"}
    # server: DSC key == proof's key, DSC signed by trusted CSCA
    if server_dsc_key_hash(dsc_der) != j["dsc_key_hash"]:
        return {"reject": "server: DSC does not match proof"}
    if "error" in ref("dsc", {"csca_der": csca_der.hex(), "dsc_der": dsc_der.hex()}):
        return {"reject": "server: DSC not signed by trusted CSCA"}
    if not j["verified"]:
        return {"reject": "server: not verified"}
    disclosed = ref("decode", {"mrz": j["disclosed"], "reveal_fields": reveal_names})
    return {"uid": j["uid"].hex(), "issuing_country": j["issuing_country"],
            "disclosed": disclosed,
            "age_check_result": {"minimum_age": j["minimum_age"],
                                 "reference_date": j["reference_date"].decode(),
                                 "is_over_age": bool(j["is_over_age"])} if j["age_check"] else None,
            "verified_dgs": [1]}


# ── Cases ────────────────────────────────────────────────────────────────────

_pp_cache = {}


_gen_locks = {}


def passport(alg, hash_, dg_hash=None, mrz=None, extra_dgs=True):
    key = (alg, hash_, dg_hash, mrz, extra_dgs)
    with _lock:
        gen_lock = _gen_locks.setdefault(key, threading.Lock())
    with gen_lock:  # one generation per passport, even with parallel cases
        if key not in _pp_cache:
            d = TMP / f"pp{abs(hash(key))}"
            make_passport(d, alg, hash_, dg_hash, mrz or make_mrz(), extra_dgs)
            p = json.load(open(d / "passport.json"))
            _pp_cache[key] = (p, pem_to_der(d / "csca.pem"), d)
        return _pp_cache[key]


def pem_to_der(path):
    r = subprocess.run(["openssl", "x509", "-in", str(path), "-outform", "DER"], capture_output=True)
    return r.stdout


def variant_to_alg(v):
    """circuit name -> (fake_passport ALG, HASH)"""
    *alg, hash_ = v.split("_")
    return "_".join(alg), hash_


ALL_FIELDS = FIELDS
# Algorithm for the MRZ / age / disclosure sweeps (the cheapest circuit).
SWEEP = tuple(os.environ.get("SWEEP", "ecdsa_p256:sha256").split(":"))
DEFAULT_AGE = (18, "20261201")


def cases(quick):
    variants = sorted(p.stem for p in CIRCUITS.glob("*.json"))
    if quick:
        variants = [v for v in variants if v in ("rsa_pkcs1_2048_sha256", "rsa_pss_2048_sha256",
                                                 "ecdsa_p256_sha256", "ecdsa_brainpoolP256r1_sha256")]
    # 1. every circuit variant, valid passport
    for v in variants:
        alg, h = variant_to_alg(v)
        yield f"valid/{v}", "same", lambda alg=alg, h=h: (passport(alg, h), ALL_FIELDS, DEFAULT_AGE, {})
    # 2. explicit EC parameters, different DG / signature hash
    for alg, h, dh in [("ecdsa_brainpoolP256r1_explicit", "sha256", "sha256"),
                       ("ecdsa_p256_explicit", "sha256", "sha1"),
                       ("ecdsa_brainpoolP384r1_explicit", "sha384", "sha512"),
                       ("rsa_pkcs1_2048", "sha256", "sha1"), ("rsa_pkcs1_2048", "sha1", "sha256"),
                       ("rsa_pss_2048", "sha512", "sha224"), ("ecdsa_p384", "sha384", "sha256"),
                       ("ecdsa_p256", "sha512", "sha384")][: 3 if quick else None]:
        yield f"mixed/{alg}/{h}/dg-{dh}", "same", \
            lambda alg=alg, h=h, dh=dh: (passport(alg, h, dh), ALL_FIELDS, DEFAULT_AGE, {})
    # 3. MRZ / age sweep (TD1 + TD3), cheapest circuit
    dobs = ["000101", "291231", "300101", "740812", "991231", "081201", "081202", "<<<<<<", "0A0101"]
    refs = ["20261201", "20000101", "19991231", "20290229", "20261130"]
    ages = [0, 18, 21, 99]
    rng = random.Random(1)
    combos = list(itertools.product([False, True], dobs, refs, ages))
    for td1, dob, rdate, age in (rng.sample(combos, 24) if quick else combos):
        mrz = make_mrz(td1=td1, dob=dob)
        yield f"age/{'td1' if td1 else 'td3'}/dob={dob}/ref={rdate}/min={age}", "same", \
            lambda mrz=mrz, rdate=rdate, age=age: (passport(*SWEEP, mrz=mrz),
                                                   ALL_FIELDS, (age, rdate), {})
    # 4. disclosure sweep
    names = [("ERIKSSON", "ANNA<MARIA"), ("SMITH", ""), ("O<BRIEN", "SEAN"),
             ("VERYLONGSURNAMEWITHMANYCHARACTERSABC", "X")]
    masks = [m for m in itertools.product([0, 1], repeat=8)]
    for td1 in (False, True):
        for (sn, gn) in names:
            mrz = make_mrz(td1=td1, surname=sn, given=gn, sex="<" if gn == "X" else "M")
            for m in (rng.sample(masks, 3 if quick else 12) + [(0,) * 8, (1,) * 8]):
                reveal = [f for f, b in zip(FIELDS, m) if b]
                yield f"disclose/{'td1' if td1 else 'td3'}/{sn}/{''.join(map(str, m))}", "same", \
                    lambda mrz=mrz, reveal=reveal: (passport(*SWEEP, mrz=mrz),
                                                    reveal, None, {})
    # 5. tampered passports: both must reject
    for alg, h in [("rsa_pkcs1_2048", "sha256"), ("rsa_pss_2048", "sha256"),
                   ("ecdsa_p256", "sha256"), ("ecdsa_brainpoolP256r1_explicit", "sha256")][: 2 if quick else None]:
        for name, fn in TAMPER.items():
            yield f"tamper/{alg}/{name}", "both-reject", \
                lambda alg=alg, h=h, fn=fn: tampered(alg, h, fn)
    # 6. malicious prover (forged witness / server-side attacks): NEW must reject
    for alg, h in [("rsa_pkcs1_2048", "sha256"), ("ecdsa_p256", "sha256"),
                   ("ecdsa_brainpoolP256r1", "sha256"), ("rsa_pss_2048", "sha256")][: 2 if quick else None]:
        for name, attack in ATTACKS.items():
            if name.startswith("rsa") and not alg.startswith("rsa"):
                continue
            if name.startswith("ec") and not alg.startswith("ecdsa"):
                continue
            if name == "rsa-pss-salt" and "_pss_" not in alg:
                continue
            if name.startswith("forged"):
                attack = (lambda a, own: lambda w, d: a(w, d, own))(attack, (alg, h))
            yield f"attack/{alg}/{name}", "new-rejects", \
                lambda alg=alg, h=h, attack=attack: (passport(alg, h), ALL_FIELDS, DEFAULT_AGE, attack)


# Passport-level tampering (what a bad scan / forged document looks like)
def _flip_in(p, region, delta=1):
    sod = bytearray(bytes.fromhex(p["sod"]))
    i = bytes(sod).index(region) + len(region) // 2
    sod[i] ^= delta
    return {**p, "sod": sod.hex()}


def _sod_parts(p):
    from prepare_inputs import parse_sod
    return parse_sod(bytes.fromhex(p["sod"]))


TAMPER = {
    "dg1-mrz-char": lambda p, c, d: ({**p, "dgs": {**p["dgs"], "1": _flip_hex(p["dgs"]["1"], 30)}}, c),
    "dg2-byte": lambda p, c, d: ({**p, "dgs": {**p["dgs"], "2": _flip_hex(p["dgs"]["2"], 500)}}, c),
    "econtent-dg2-hash": lambda p, c, d: (_flip_in(p, _sod_parts(p)[0][-10:]), c),
    "signed-attrs": lambda p, c, d: (_flip_in(p, _sod_parts(p)[3][-8:]), c),
    "signature": lambda p, c, d: (_flip_in(p, _sod_parts(p)[6]), c),
    "dsc-cert-key": lambda p, c, d: (_flip_in(p, _sod_parts(p)[1][-40:-20]), c),
    "untrusted-csca": lambda p, c, d: (p, _other_csca()),
    "dg1-not-in-sod": lambda p, c, d: ({**p, "dgs": {**p["dgs"], "1": _swap_dg1(p)}}, c),
}


def _flip_hex(h, i):
    b = bytearray(bytes.fromhex(h))
    b[i] ^= 1
    return b.hex()


def _swap_dg1(p):
    other = passport("ecdsa_p256", "sha256", mrz=make_mrz(surname="MALLORY"))[0]
    return other["dgs"]["1"]


def _other_csca():
    return passport("rsa_pkcs1_2048", "sha256", mrz=make_mrz(surname="OTHERCSCA"))[1]


def tampered(alg, h, fn):
    p, csca, d = passport(alg, h)
    p2, csca2 = fn(p, csca, d)
    return (p2, csca2, d), ALL_FIELDS, DEFAULT_AGE, {}


# Malicious-prover attacks on the NEW system: the witness / request is forged.
def _w(path, f):
    def attack(w, dsc):
        x = w
        for k in path[:-1]:
            x = x[k]
        x[path[-1]] = f(x[path[-1]])
        return w, dsc
    return attack


def _forge_dsc_key(w, dsc, own_alg):
    """Prover swaps in its own DSC key + signature: the circuit is satisfied,
    the server must reject (key hash != trusted DSC's key)."""
    own, _, d = passport(*own_alg, mrz=make_mrz(surname="FORGER"))
    _, w2, dsc2, _ = prepare(own, [True] * 8, DEFAULT_AGE, bytes(range(32)))
    for k in ("dsc_modulus", "dsc_redc_param", "dsc_exponent", "signature", "pss_salt_len",
              "dsc_key", "signature_r", "signature_s"):
        if k in w2:
            w[k] = w2[k]
    w["input"] = w2["input"]
    return w, dsc  # presents the genuine (trusted) DSC


def _forge_with_own_dsc(w, dsc, own_alg):
    """... and presents its own (untrusted) DSC certificate."""
    own, _, d = passport(*own_alg, mrz=make_mrz(surname="FORGER"))
    _, w2, dsc2, _ = prepare(own, [True] * 8, DEFAULT_AGE, bytes(range(32)))
    return w2, dsc2



def _pad_nonzero(field):
    def f(w, dsc):
        w["input"][field][-1] = 7
        return w, dsc
    return f


ATTACKS = {
    "dg1-offset+1": _w(["input", "dg1_hash_offset"], lambda x: x + 1),
    "dg1-offset-to-dg2-hash": lambda w, d: (_point_dg1_at_dg(w, 2), d),
    "dg-hash-len-wrong": _w(["input", "dg_hash_len"], lambda x: 20 if x != 20 else 32),
    "content-type-offset": _w(["input", "content_type_offset"], lambda x: x + 2),
    "message-digest-offset": _w(["input", "message_digest_offset"], lambda x: x + 1),
    "econtent-len-short": _w(["input", "e_content_len"], lambda x: x - 1),
    "signed-attrs-len-short": _w(["input", "signed_attrs_len"], lambda x: x - 1),
    "dg1-len": _w(["input", "dg1_len"], lambda x: x - 1),
    "econtent-padding": _pad_nonzero("e_content"),
    "signed-attrs-padding": _pad_nonzero("signed_attrs"),
    "dg1-padding": lambda w, d: (_dg1_pad(w), d),
    "mrz-edit": _w(["input", "dg1"], lambda x: x[:10] + [x[10] ^ 1] + x[11:]),
    "request-reveal-less": lambda w, d: (_set(w, ["request", "reveal_fields"], [False] * 8), d),
    "request-age-lower": lambda w, d: (_set(w, ["request", "minimum_age"], 0), d),
    "request-ref-date": lambda w, d: (_set(w, ["request", "reference_date"], list(b"20500101")), d),
    "public-key-other": lambda w, d: (_set(w, ["public_key"], [9] * 32), d),
    "forged-dsc-key": _forge_dsc_key,
    "forged-own-dsc": _forge_with_own_dsc,
    "rsa-exponent-1": _w(["dsc_exponent"], lambda x: 1),
    "rsa-exponent-3": _w(["dsc_exponent"], lambda x: 3),
    "rsa-sig-flip": _w(["signature"], lambda x: [x[0] ^ 1] + x[1:]),
    # redc is only a hint: a wrong one must not make a bad signature pass
    "rsa-redc-wrong+bad-sig": lambda w, d: _w(["signature"], lambda x: [x[0] ^ 1] + x[1:])(
        _w(["dsc_redc_param"], lambda x: x[:-1] + [x[-1] ^ 1])(w, d)[0], d),
    "rsa-pss-salt": _w(["pss_salt_len"], lambda x: x + 1),  # PSS only
    "ec-s-flip": _w(["signature_s"], lambda x: x[:-1] + [x[-1] ^ 1]),
    "ec-key-flip": _w(["dsc_key"], lambda x: x[:-1] + [x[-1] ^ 1]),
}


def _set(w, path, v):
    x = w
    for k in path[:-1]:
        x = x[k]
    x[path[-1]] = v
    return w


def _dg1_pad(w):
    n = w["input"]["dg1_len"]
    if n < 95:
        w["input"]["dg1"][n] = 0x3C
    else:
        w["input"]["dg1_len"] = 94
    return w


def _point_dg1_at_dg(w, n):
    e = bytes(w["input"]["e_content"])
    h = w["input"]["dg_hash_len"]
    pat = bytes([0x30, h + 5, 0x02, 0x01, n, 0x04, h])
    if pat in e:
        w["input"]["dg1_hash_offset"] = e.index(pat) + len(pat)
    return w


# ── Runner ───────────────────────────────────────────────────────────────────

def run_case(name, expect, make):
    (p, csca, _), reveal, age, attack = make()
    old = run_old(p, csca, reveal, age)
    if attack:
        new = run_new(p, csca, reveal, age, witness_attack=attack,
                      policy=(ALL_FIELDS, DEFAULT_AGE))
        ok = "reject" in new
        return ok, name, f"new: {new.get('reject', 'ACCEPTED')}"
    new = run_new(p, csca, reveal, age)
    if "unsupported" in new:
        return False, name, f"UNSUPPORTED by new: {new['unsupported']} (old: {old.get('reject', 'accepts')})"
    if expect == "both-reject":
        ok = "reject" in old and "reject" in new
        return ok, name, f"old: {old.get('reject', 'ACCEPTED')} | new: {new.get('reject', 'ACCEPTED')}"
    if ("reject" in old) != ("reject" in new):
        return False, name, f"decision differs: old={old.get('reject', 'accept')} new={new.get('reject', 'accept')}"
    if "reject" in old:
        return True, name, f"both reject (old: {old['reject'][:60]} | new: {new['reject'][:60]})"
    diffs = {k: (old[k], new[k]) for k in ("uid", "issuing_country", "disclosed", "age_check_result")
             if old[k] != new[k]}
    note = "" if old["verified_dgs"] == new["verified_dgs"] else \
        f" [verified_dgs old={old['verified_dgs']} new={new['verified_dgs']}]"
    return not diffs, name, (f"journal differs: {diffs}" if diffs else "identical journal" + note)


def main():
    quick = "--quick" in sys.argv
    only = sys.argv[sys.argv.index("--only") + 1] if "--only" in sys.argv else ""
    todo = [c for c in cases(quick) if only in c[0]]
    print(f"{len(todo)} cases (tmp {TMP})", flush=True)
    results = []
    with cf.ThreadPoolExecutor(int(os.environ.get("JOBS", "3"))) as ex:
        futs = {ex.submit(run_case, *c): c[0] for c in todo}
        for f in cf.as_completed(futs):
            try:
                ok, name, msg = f.result()
            except Exception as e:  # harness error = failure
                ok, name, msg = False, futs[f], f"harness error: {e!r}"[:300]
            results.append((ok, name, msg))
            print(f"{'PASS' if ok else 'FAIL'} {name}: {msg}", flush=True)
    failed = [r for r in results if not r[0]]
    print(f"\n{len(results) - len(failed)}/{len(results)} passed")
    for _, name, msg in sorted(failed):
        print(f"  FAIL {name}: {msg}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
