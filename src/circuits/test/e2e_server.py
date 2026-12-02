#!/usr/bin/env python3
"""System test with real proofs and the real server (passport-mono):

  fake passport -> app input prep -> real UltraHonk proof (`passport-verify
  prove`, same noir_rs as the phone) -> POST /prove to a local
  passport-verify-server -> stored record.

The stored public values are compared directly with what the SP1 circuit's
journal gave for the same passport (`extract_public_values` of the
sp1_reference output). Tampered proofs / requests must end up "failed".

usage: e2e_server.py [ALG_HASH ...]
env:   PASSPORT_VERIFY, PASSPORT_VERIFY_SERVER, SP1_REFERENCE
"""
import json, os, pathlib, subprocess, sys, tempfile, time, urllib.request
from datetime import datetime, timezone

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from differential import (CIRCUITS, FIELDS, HOST, flatten, passport, run_old,  # noqa: E402
                          _abi_cache)
from fake_passport import make_mrz  # noqa: E402
from prepare_inputs import prepare  # noqa: E402

SERVER = os.environ.get("PASSPORT_VERIFY_SERVER",
                        "/root/passport-mono/target/release/passport-verify-server")
POLICY = "name,nationality,country,sex,document_type,age:18"
REVEAL = ["name", "nationality", "country", "sex", "document_type"]
PORT = 39731
DEFAULT = ["rsa_pkcs1_2048_sha256", "rsa_pss_2048_sha256", "rsa_pkcs1_4096_sha256",
           "ecdsa_p256_sha256", "ecdsa_p384_sha384", "ecdsa_brainpoolP256r1_sha256",
           "ecdsa_brainpoolP384r1_sha384"]
_ip = [0]


def http(method, path, body=None):
    _ip[0] += 1  # the server rate-limits per client IP (X-Real-IP from loopback)
    req = urllib.request.Request(f"http://127.0.0.1:{PORT}{path}", method=method,
                                 data=json.dumps(body).encode() if body else None,
                                 headers={"Content-Type": "application/json",
                                          "X-Real-IP": f"10.0.{_ip[0] // 250}.{_ip[0] % 250 + 1}"})
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"{}")


def prove(circuit, w, tmp):
    with_abi = json.load(open(CIRCUITS / f"{circuit}.json"))["abi"]["parameters"]
    wf, pf = tmp / f"{circuit}.w.json", tmp / f"{circuit}.proof"
    wf.write_text(json.dumps(flatten(with_abi, w)))
    t = time.time()
    subprocess.run([HOST, "prove", str(CIRCUITS / f"{circuit}.json"), str(wf), str(pf)],
                   check=True, capture_output=True)
    return pf.read_text().strip(), time.time() - t


def submit(circuit, proof, dsc, pk):
    code, body = http("POST", "/prove", {"circuit": circuit, "proof": proof, "dsc": dsc, "public_key": pk})
    if code != 200:
        return {"status": "failed", "error": body.get("error")}
    for _ in range(120):
        code, rec = http("GET", f"/users/{pk}")
        if rec.get("status") in ("done", "failed"):
            return rec
        time.sleep(0.5)
    return {"status": "timeout"}


def expected_public_values(old, csca_subject_ok=True):
    """passport-mono models.rs extract_public_values, applied to the SP1 journal."""
    d = old["disclosed"]
    return {"verified": True, "passport_uid": old["uid"], "issuing_country": old["issuing_country"],
            "name": d.get("name"), "nationality": d.get("nationality"), "country": d.get("country"),
            "sex": d.get("sex"), "date_of_birth": d.get("date_of_birth"),
            "date_of_expiry": d.get("date_of_expiry"), "document_number": d.get("document_number"),
            "document_type": d.get("document_type"),
            "age_check": {"minimum_age": old["age_check_result"]["minimum_age"],
                          "is_over_age": old["age_check_result"]["is_over_age"],
                          "reference_date": old["age_check_result"]["reference_date"]}}


def main(variants):
    tmp = pathlib.Path(tempfile.mkdtemp(prefix="riscpass-e2e-"))
    (tmp / "csca").mkdir()
    today = datetime.now(timezone.utc).strftime("%Y%m%d")
    cases = []
    for i, v in enumerate(variants):
        *alg, h = v.split("_")
        p, csca, d = passport("_".join(alg), h, mrz=make_mrz(surname=f"TEST{chr(65 + i)}"))
        (tmp / "csca" / f"u{i}.pem").write_bytes((d / "csca.pem").read_bytes())
        cases.append((v, p, csca))
    srv = subprocess.Popen([SERVER, "-H", "127.0.0.1", "-p", str(PORT), "-c", str(tmp / "csca"),
                            "-d", str(tmp / "db.sqlite"), "--privacy", POLICY],
                           stdout=open(tmp / "server.log", "w"), stderr=subprocess.STDOUT)
    failures = 0
    try:
        for _ in range(60):
            try:
                code, req = http("GET", "/prove/request")
                break
            except Exception:
                time.sleep(0.5)
        print("server request:", req)
        assert req["reference_date"] == today and req["minimum_age"] == 18

        def check(name, ok, msg=""):
            nonlocal failures
            failures += not ok
            print(f"{'PASS' if ok else 'FAIL'} {name} {msg}", flush=True)

        for n, (v, p, csca) in enumerate(cases):
            pk = bytes([n + 1] * 32)
            reveal = [f in REVEAL for f in FIELDS]
            circuit, w, dsc, _ = prepare(p, reveal, (18, today), pk)
            assert circuit == v, (circuit, v)
            proof, secs = prove(circuit, w, tmp)
            rec = submit(circuit, proof, dsc.hex(), pk.hex())
            old = run_old(p, csca, REVEAL, (18, today))
            want = expected_public_values(old)
            got = {k: rec.get("public_values", {}).get(k) for k in want}
            check(f"{v}: valid proof accepted, record == SP1 journal",
                  rec["status"] == "done" and got == want,
                  f"(proved in {secs:.1f}s, {len(proof) // 2} bytes)"
                  + ("" if got == want else f"\n   got  {got}\n   want {want}\n   {rec.get('error')}"))
            if rec["status"] == "done":
                pv = rec["public_values"]
                check(f"{v}: csca/dsc subjects, verified_dgs",
                      pv["csca"] and pv["dsc"] and pv["verified_dgs"] == [1],
                      f"verified_dgs new={pv['verified_dgs']} old={old['verified_dgs']}")
                # Independent verification of the stored record, as anyone
                # would: GET /users/{key} -> passport-verify verify-record
                ok, out = verify_record(rec, tmp)
                check(f"{v}: stored record verifies independently", ok, out.splitlines()[0] if out else "")
                for name, bad in tampered_records(rec, cases, n).items():
                    ok, out = verify_record(bad, tmp)
                    check(f"{v}: verify-record rejects record with {name}", not ok,
                          (out.strip().splitlines() or [""])[-1][:120])

            if n > 1:
                continue  # attacks on two algorithms are enough at system level

            # Each attack gets its own key (the server allows one proof per key
            # per hour), and a proof made for that key, so the server can only
            # reject it for the reason under test.
            def fresh(tag):
                k = bytes([tag] * 32)
                _, wk, _, _ = prepare(p, reveal, (18, today), k)
                return bytes.fromhex(prove(circuit, wk, tmp)[0]), k.hex()

            def expect(name, rec, reason):
                err = rec.get("error") or ""
                reasons = reason if isinstance(reason, tuple) else (reason,)
                hit = any(r in err for r in reasons) or (reason == "INVALID" and "Proof verification failed" in err)
                check(f"{v}: rejects {name}", rec["status"] == "failed" and hit,
                      f"-> {rec.get('error')}")

            raw, k = fresh(0x80 + n)
            npub = int.from_bytes(raw[:4], "big")
            tampered = {
                "proof body byte": (raw[:-100] + bytes([raw[-100] ^ 1]) + raw[-99:], "INVALID"),
                "public input is_over_age": (_set_pub(raw, npub - 1, 0), "INVALID"),
                "public input disclosed char": (_set_pub(raw, 18 + 32 + 1 + 32 + 3 + 32 + 7, ord("X")), "INVALID"),
                "public input uid": (_set_pub(raw, 18 + 32 + 1 + 5, 0x42), "INVALID"),
                "public input reveal flag": (_set_pub(raw, 3, 1), "different disclosure request"),
                "dropped public input": ((npub - 1).to_bytes(4, "big") + raw[4:4 + 32 * (npub - 1)]
                                         + raw[4 + 32 * npub:], "expected 218 public inputs"),
            }
            for i, (name, (bad, reason)) in enumerate(tampered.items()):
                # same key as the proof; a new client IP each time (rate limit is per key+IP)
                if i:
                    raw_i, k = fresh(0x90 + 10 * n + i)
                    bad = _retarget(bad, raw, raw_i)
                expect(f"tampered {name}", submit(circuit, bad.hex(), dsc.hex(), k), reason)
            raw, _ = fresh(0xA0 + n)
            expect("proof replayed for another public key",
                   submit(circuit, raw.hex(), dsc.hex(), bytes([0xF0 + n] * 32).hex()), "different public key")
            raw, k = fresh(0xB0 + n)
            other = cases[(n + 1) % len(cases)]
            _, _, other_dsc, _ = prepare(other[1], reveal, (18, today), bytes(32))
            expect("proof with another DSC", submit(circuit, raw.hex(), other_dsc.hex(), k),
                   ("does not match the key", "DSC key is"))  # other size: rejected earlier
            raw, k = fresh(0xC0 + n)
            # same key type and size, other hash: only the vk can tell
            base, h = v.rsplit("_", 1)
            wrong = f"{base}_{'sha384' if h != 'sha384' else 'sha256'}"
            expect("proof under another circuit's vk", submit(wrong, raw.hex(), dsc.hex(), k), "INVALID")
            # a circuit for another kind of key (a brainpoolP512r1 x || y is
            # as long as an RSA-1024 modulus), or another key size
            raw, k = fresh(0xE0 + n)
            if v.startswith("rsa"):
                other_type = "ecdsa_brainpoolP512r1_sha256"
                other_size = "rsa_pkcs1_4096_sha256" if "4096" not in v else "rsa_pkcs1_2048_sha256"
            else:
                other_type = "rsa_pkcs1_1024_sha256"
                other_size = "ecdsa_p521_sha256" if "521" not in v else "ecdsa_p256_sha256"
            expect("DSC key used as another key type", submit(other_type, raw.hex(), dsc.hex(), k), "DSC key")
            raw, k = fresh(0xF0 - 8 + n)
            expect("DSC key used as another key size", submit(other_size, raw.hex(), dsc.hex(), k), "DSC key is")
            k = bytes([0xD0 + n] * 32)
            _, w2, _, _ = prepare(p, [False] * 8, (18, today), k)
            proof2, _ = prove(circuit, w2, tmp)
            expect("proof for another disclosure request", submit(circuit, proof2, dsc.hex(), k.hex()),
                   "different disclosure request")
    finally:
        srv.terminate()
    print(f"\n{'all passed' if not failures else f'{failures} FAILED'} (server log: {tmp}/server.log)")
    return failures


def verify_record(rec, tmp):
    f = tmp / "record.json"
    f.write_text(json.dumps(rec))
    r = subprocess.run([HOST, "verify-record", str(f)], capture_output=True, text=True)
    return r.returncode == 0 and r.stdout.startswith("VALID"), r.stdout + r.stderr


def tampered_records(rec, cases, n):
    import base64, copy
    other_p = cases[(n + 1) % len(cases)][1]
    _, _, other_dsc, _ = prepare(other_p, [False] * 8, None, bytes(32))
    other_csca = cases[(n + 1) % len(cases)][2]
    out = {}

    def t(name, f):
        r = copy.deepcopy(rec)
        f(r)
        out[name] = r
    t("name changed", lambda r: r["public_values"].__setitem__("name", "MALLORY X"))
    t("nationality changed", lambda r: r["public_values"].__setitem__("nationality", "XXX"))
    t("uid changed", lambda r: r["public_values"].__setitem__("passport_uid", "00" * 32))
    t("age result flipped", lambda r: r["public_values"]["age_check"].__setitem__("is_over_age", False))
    t("extra disclosed field", lambda r: r["public_values"].__setitem__("date_of_birth", "740812"))
    t("other public key", lambda r: r.__setitem__("public_key", "ab" * 32))
    t("other DSC", lambda r: r["attestation"].__setitem__("dsc", other_dsc.hex()))
    t("untrusted CSCA", lambda r: r["attestation"].__setitem__("csca", other_csca.hex()))
    t("other Merkle root", lambda r: r["attestation"].__setitem__("csca_merkle_root", "11" * 32))
    t("other circuit", lambda r: r["attestation"].__setitem__(
        "circuit", "ecdsa_p256_sha256" if "rsa" in r["attestation"]["circuit"] else "rsa_pkcs1_2048_sha256"))

    def flip_proof(r):
        b = bytearray(base64.b64decode(r["proof_bytes"]))
        b[-100] ^= 1
        r["proof_bytes"] = base64.b64encode(bytes(b)).decode()
    t("proof byte flipped", flip_proof)
    return out


def _retarget(bad, old, new):
    """Apply the same byte change that turned `old` into `bad` to `new`."""
    if len(bad) != len(old):  # dropped public input: rebuild from `new`
        npub = int.from_bytes(new[:4], "big")
        return (npub - 1).to_bytes(4, "big") + new[4:4 + 32 * (npub - 1)] + new[4 + 32 * npub:]
    out = bytearray(new)
    for i, (a, b) in enumerate(zip(old, bad)):
        if a != b:
            out[i] = b
    return bytes(out)


def _set_pub(raw, i, v):
    off = 4 + 32 * i
    return raw[:off] + v.to_bytes(32, "big") + raw[off + 32:]


if __name__ == "__main__":
    sys.exit(1 if main(sys.argv[1:] or DEFAULT) else 0)
