#!/usr/bin/env python3
"""Standalone verifier for the ACS #687 negative-vector envelopes.

No dependencies beyond the Python standard library. Checks, for every
vector in vectors.json:
  1. the vector id equals SHA-256 of the JCS-canonicalized `input`;
  2. each embedded section-10 envelope's HMAC-SHA256 signature verifies
     under the spec's published test secret (bytes 0x00..0x1f) with the
     per-session key derived exactly as section 10 specifies
     (HKDF-SHA256, no salt, info = UTF-8 session_id, 32 bytes).

A negative vector is SUPPOSED to verify at this layer: section 10
accepts the bytes; section 9.3 is what refuses the replayed authority.
That split is the point of the suite. This script proves the envelopes
are real signed messages, not placeholders.

Run: python3 verify_envelopes.py
"""

import hashlib
import hmac
import json
import sys

TEST_SECRET = bytes(range(32))  # the spec's published worked-example secret


def jcs(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def hkdf_sha256(ikm: bytes, info: bytes, length: int = 32) -> bytes:
    prk = hmac.new(b"\x00" * 32, ikm, hashlib.sha256).digest()
    out, t, i = b"", b"", 1
    while len(out) < length:
        t = hmac.new(prk, t + info + bytes([i]), hashlib.sha256).digest()
        out += t
        i += 1
    return out[:length]


def envelope_sig_ok(env: dict) -> bool:
    import base64
    params = dict(env["params"])
    sig = params.pop("signature")
    unsigned = dict(env)
    unsigned["params"] = params
    session = params["metadata"]["session_id"]
    key = hkdf_sha256(TEST_SECRET, session.encode())
    expect = hmac.new(key, jcs(unsigned), hashlib.sha256).digest()
    return hmac.compare_digest(expect, base64.b64decode(sig["value"]))


def walk_envelopes(node):
    if isinstance(node, dict):
        if "jsonrpc" in node and "params" in node and isinstance(node.get("params"), dict) \
                and "signature" in node["params"]:
            yield node
        for v in node.values():
            yield from walk_envelopes(v)
    elif isinstance(node, list):
        for v in node:
            yield from walk_envelopes(v)


def main() -> int:
    data = json.load(open("vectors.json"))
    vectors = data["vectors"] if isinstance(data, dict) and "vectors" in data else data
    failures = 0
    for v in vectors:
        vid_ok = hashlib.sha256(jcs(v["input"])).hexdigest() == v["id"]
        envs = list(walk_envelopes(v["input"]))
        sigs_ok = all(envelope_sig_ok(e) for e in envs)
        status = "ok" if (vid_ok and sigs_ok) else "FAIL"
        if status == "FAIL":
            failures += 1
        print(f"[{status}] {v['id'][:12]}  envelopes={len(envs)}  id_match={vid_ok}  sigs={sigs_ok}  :: {v['description'][:60]}")
    print(f"\n{len(vectors)} vectors checked, {failures} failures")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
