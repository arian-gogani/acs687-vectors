"""Generate the ACS #687 approval-lifetime negative vectors.

Issue: GenAI-Security-Project/agent-control-standard#687
("Refuse a consumed or earlier-session approval presented again").
Spec text: section 9.3 as added by PR #294 (open, head of
astrogilda-forks:spec/approval-lifetime at the time of writing), which
registers REPLAY_CONSUMED as -32009 in section 17.1.

Vector file format: matches the conformance/negative suite on
avp9-nexus/agent-control-standard branch negative-vectors-v0.2
(vector.schema.json there): id = sha256 of the canonical `input`,
category 2 = replayed authorization, one positive control per category,
`requirement` anchors every vector to the normative sentence it tests.

Vectors (DanPazlev's list on #687, plus one addition from our comment):
  1. same approval presented twice in one session -> second presentation
     refused, REPLAY_CONSUMED
  2. approval issued in an earlier session -> refused in current session,
     REPLAY_CONSUMED
  3. approval refused when the action it was issued for has since changed
     (the #51 binding gap) -> REFERENCE_MISMATCH (code choice documented
     in MAPPING.md: ACS assigns no code to this case)
  4. a refused replay produces its own signed, hash-chained record
     (blocked-as-evidence) -> REPLAY_CONSUMED + refusal_receipt_chain.json
  5. positive control: unconsumed grant, same session, unchanged action
     -> PASS

Everything is deterministic: seed-derived Ed25519 keys (the
scripts/gen_bilateral_specimen_v2.py pattern), the spec's own 32-byte
example HMAC secret (bytes 0..31) and example session_id, fixed
timestamps, fixed ids, fixed enforcer salt. Re-running reproduces the
output byte for byte.

Run from the repo root:
    PYTHONPATH=sdk/src python3 docs/standards/acs687/gen_acs687_vectors.py
"""

from __future__ import annotations

import base64
import copy
import hashlib
import hmac as hmac_mod
import json
import pathlib
import uuid
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.hashes import SHA256
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from trustmere.enforcer import Enforcer
from trustmere.keys import Keypair, canonical, sha256_hex, verify_signature
from trustmere.mandate import Approval, Mandate
from trustmere.receipts import verify_chain

HERE = pathlib.Path(__file__).resolve().parent


# --------------------------------------------------------------------------
# Canonicalization
# --------------------------------------------------------------------------

def jcs(obj: Any) -> bytes:
    """RFC 8785 (JCS) for this corpus.

    json.dumps with sort_keys and compact separators equals JCS only when
    every string is ASCII and every number is an integer; this corpus is
    kept inside that subset and the assert enforces it (see MAPPING.md).
    """
    s = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    assert s.isascii(), "corpus must stay ASCII for this JCS shortcut to be exact"
    return s.encode()


# --------------------------------------------------------------------------
# Section 10 primitives (native ACS: HMAC-SHA256 baseline)
# --------------------------------------------------------------------------

# The spec's own section-10 worked example: the 32-byte secret 000102...1e1f.
TEST_SECRET = bytes(range(32))
KEY_ID = "acs687-test-2026-12"

# Session A is the spec's section-10 example session_id, so the derived key
# below is checkable against the number printed in the spec itself.
SESSION_A = "6b1f2c9e-4d7a-4e3b-8a51-9c0d2e7f1a36"
SESSION_B = str(uuid.uuid5(uuid.NAMESPACE_URL, "trustmere/acs687/session-b"))

SPEC_EXAMPLE_KEY = "80f0dc8c611279bfc2af2d5f374c5cb685888192ce1af5c3e0673d8fa748e8a4"


def session_key(secret: bytes, session_id: str) -> bytes:
    """HKDF-SHA256, no salt, info = UTF-8 session_id, 32 bytes (spec section 10)."""
    return HKDF(
        algorithm=SHA256(), length=32, salt=None, info=session_id.encode()
    ).derive(secret)


assert session_key(TEST_SECRET, SESSION_A).hex() == SPEC_EXAMPLE_KEY, (
    "HKDF derivation no longer matches the spec's own worked example"
)


def sign_envelope(envelope: dict) -> dict:
    """HMAC-SHA256 over the JCS form of the envelope minus params.signature."""
    unsigned = copy.deepcopy(envelope)
    unsigned["params"].pop("signature", None)
    key = session_key(TEST_SECRET, unsigned["params"]["metadata"]["session_id"])
    mac = hmac_mod.new(key, jcs(unsigned), hashlib.sha256).digest()
    envelope["params"]["signature"] = {
        "algorithm": "HMAC-SHA256",
        "value": base64.b64encode(mac).decode(),
        "key_id": KEY_ID,
    }
    return envelope


def envelope_signature_ok(envelope: dict, keys: dict[str, str]) -> bool:
    sig = envelope["params"].get("signature")
    if not sig or sig.get("algorithm") != "HMAC-SHA256":
        return False
    secret_hex = keys.get(sig.get("key_id", ""))
    if secret_hex is None:  # unknown key_id: reject, never fall back (section 10)
        return False
    unsigned = copy.deepcopy(envelope)
    unsigned["params"].pop("signature", None)
    key = session_key(bytes.fromhex(secret_hex), unsigned["params"]["metadata"]["session_id"])
    mac = hmac_mod.new(key, jcs(unsigned), hashlib.sha256).digest()
    try:
        presented = base64.b64decode(sig["value"], validate=True)
    except Exception:
        return False
    return hmac_mod.compare_digest(mac, presented)


# --------------------------------------------------------------------------
# Deterministic test keys (the gen_bilateral_specimen_v2.py pattern)
# --------------------------------------------------------------------------

def seeded(name: str, seed_label: str) -> Keypair:
    seed = hashlib.sha256(seed_label.encode()).digest()
    return Keypair(name, Ed25519PrivateKey.from_private_bytes(seed))


SEED_APPROVER = "trustmere-acs687-approver-v1"
SEED_CUSTOMER = "trustmere-acs687-customer-v1"
SEED_SDK = "trustmere-acs687-sdk-v1"

APPROVER = seeded("approver", SEED_APPROVER)

AGENT_ID = "trustmere-demo-agent"


def det_uuid(label: str) -> str:
    return str(uuid.uuid5(uuid.NAMESPACE_URL, "trustmere/acs687/" + label))


# --------------------------------------------------------------------------
# Grants (deployment-defined shape: ACS v0.1 has no request field that
# names a grant, so per 9.3 this is the shape "a deployment carries")
# --------------------------------------------------------------------------

def make_grant(grant_id: str, issued_in_session: str, ask_request_id: str,
               preimage: dict) -> dict:
    body = {
        "grant_id": grant_id,
        "issued_in_session": issued_in_session,
        "ask_request_id": ask_request_id,
        "one_time": True,
        "action_preimage": preimage,
        "action_ref": sha256_hex(jcs(preimage)),
        "issued_at": "2026-12-07T10:00:00Z",
    }
    return {
        "body": body,
        "approver_public_key": APPROVER.public_hex(),
        "approver_signature": APPROVER.sign(canonical(body)),
    }


def make_envelope(req_label: str, rpc_id: int, session_id: str, timestamp: str,
                  order_id: str, amount_cents: int, grant_id: str,
                  ask_request_id: str) -> dict:
    envelope = {
        "jsonrpc": "2.0",
        "method": "steps/toolCallRequest",
        "id": rpc_id,
        "params": {
            "acs_version": "0.1.2",
            "request_id": det_uuid(req_label),
            "timestamp": timestamp,
            "metadata": {
                "agent_id": AGENT_ID,
                "session_id": session_id,
                "turn_id": "turn-1",
            },
            "payload": {
                "tool_name": "refund",
                "arguments": {
                    "order_id": order_id,
                    "amount_cents": amount_cents,
                    "currency": "usd",
                },
                "presented_approval": {
                    "grant_id": grant_id,
                    "ask_request_id": ask_request_id,
                },
            },
        },
    }
    return sign_envelope(envelope)


# --------------------------------------------------------------------------
# Reference guardian: the implementation the vectors are checked against.
# Each check sits behind its own flag so mutation_check.py can disable
# the consumed-flag check, the session binding, and the action_ref
# binding independently.
# --------------------------------------------------------------------------

class ReferenceGuardian:
    def __init__(self, check_consumed: bool = True, check_session: bool = True,
                 check_binding: bool = True) -> None:
        self.check_consumed = check_consumed
        self.check_session = check_session
        self.check_binding = check_binding

    def evaluate(self, question: dict) -> dict:
        inp = question["input"]
        envelope = inp["action"]["envelope"]
        grant = inp["authorization"]["grant"]
        state = inp["state"]

        def refuse(code: str, number: int | None, reason: str) -> dict:
            out = {"verdict": "REJECT", "code": code, "reason": reason,
                   "entry_point": "ReferenceGuardian.evaluate"}
            if number is not None:
                out["code_number"] = number
            return out

        # Section 10: the request itself must be fresh and validly signed.
        # 9.3's premise is that it is; a replayed *approval* is refused even
        # when the request's own signature is valid.
        if not envelope_signature_ok(envelope, state["keys"]):
            return refuse("SIGNATURE_INVALID", -32004,
                          "signature does not cover the JCS canonical envelope")

        # Approver pinning: only grants signed by a trusted approver key count.
        if grant["approver_public_key"] not in state["trusted_approvers"]:
            return refuse("PRINCIPAL_MISMATCH", None,
                          "grant signer is not a trusted approver")
        if not verify_signature(grant["approver_public_key"],
                                canonical(grant["body"]),
                                grant["approver_signature"]):
            return refuse("PRINCIPAL_MISMATCH", None, "grant signature invalid")

        gb = grant["body"]
        meta = envelope["params"]["metadata"]
        payload = envelope["params"]["payload"]

        # 9.3: every grant is session-bound; it authorizes nothing in any
        # other session.
        if self.check_session and gb["issued_in_session"] != meta["session_id"]:
            return refuse(
                "REPLAY_CONSUMED", -32009,
                f"grant {gb['grant_id']} is bound to earlier session "
                f"{gb['issued_in_session']} and authorizes nothing in session "
                f"{meta['session_id']} (9.3)",
            )

        # 9.3: a consumed one-time approval authorizes nothing.
        ledger = state["grants_ledger"].get(gb["grant_id"], {})
        if self.check_consumed and ledger.get("consumed_by"):
            return refuse(
                "REPLAY_CONSUMED", -32009,
                f"one-time approval {gb['grant_id']} already consumed by "
                f"request {ledger['consumed_by']} (9.3)",
            )

        # The #51 binding gap: the grant's identity is the content-addressed
        # action_ref; a materially changed action no longer canonicalizes to
        # the hash the grant binds.
        if self.check_binding:
            presented = {
                "action_type": payload["tool_name"],
                "agent_id": meta["agent_id"],
                "scope": payload["arguments"]["order_id"],
                "timestamp": gb["action_preimage"]["timestamp"],
            }
            if sha256_hex(jcs(presented)) != gb["action_ref"]:
                return refuse(
                    "REFERENCE_MISMATCH", None,
                    "presented action canonicalizes to a different action_ref "
                    "than the grant binds: the action has changed since the "
                    "approval was issued, so the grant is evaluated as though "
                    "it had never been made",
                )

        return {"verdict": "PASS", "code": None,
                "reason": "unconsumed one-time grant, same session, action_ref matches",
                "entry_point": "ReferenceGuardian.evaluate"}


# --------------------------------------------------------------------------
# The vectors
# --------------------------------------------------------------------------

PREIMAGE_7731 = {
    "action_type": "refund",
    "agent_id": AGENT_ID,
    "scope": "ORD-7731",
    "timestamp": "2026-12-07T10:00:00.000Z",
}

MUST_SENTENCE = (
    "A Guardian MUST refuse, with `REPLAY_CONSUMED` (`-32009`, §17.1), a fresh "
    "signed request that presents a one-time approval already consumed, a one-time "
    "approval another request has presented and is still awaiting its decision, or "
    "a grant bound to an earlier session."
)
ONE_REQUEST_SENTENCE = (
    "It authorizes one request: a new request that repeats the action the original "
    "ASK was raised for and refers to the original request's `request_id`."
)
SESSION_SENTENCE = (
    "Every grant is **session-bound**: it belongs to the `session_id` of the ASK "
    "that raised it, including a grant whose `intent_extension.scope` is `session`, "
    "and it authorizes nothing in any other session."
)


def requirement(clause: str, quote: str) -> dict:
    return {
        "spec_version": "0.2.0-pre (PR #294, unmerged)",
        "profile": "ACS-Core",
        "anchor": "docs/spec/instrument/specification.md#93-approval-lifetime-normative",
        "clause": clause,
        "quote": quote,
        "ledger_id": None,
    }


def build_vectors() -> list[dict]:
    keys_state = {KEY_ID: TEST_SECRET.hex()}
    trusted = [APPROVER.public_hex()]
    ask_req = det_uuid("ask-request")

    vectors: list[dict] = []

    def add(description: str, inp: dict, expected: dict, positive: bool,
            req: dict, extra: dict | None = None) -> None:
        vec = {
            "id": hashlib.sha256(
                json.dumps(inp, sort_keys=True, separators=(",", ":"),
                           ensure_ascii=False).encode("utf-8")
            ).hexdigest(),
            "category": 2,
            "description": description,
            "input": inp,
            "expected": expected,
            "positive_control": positive,
            "requirement": req,
        }
        if extra:
            vec.update(extra)
        vectors.append(vec)

    # 1. Same approval presented twice in one session: refused on the second
    #    presentation. The envelope is the SECOND presentation: fresh
    #    request_id, valid section-10 signature; the ledger already records
    #    consumption by the first request.
    grant1 = make_grant("grant-7731-once", SESSION_A, ask_req, PREIMAGE_7731)
    env1 = make_envelope("req-second-presentation", 2, SESSION_A,
                         "2026-12-07T10:05:00Z", "ORD-7731", 1000,
                         "grant-7731-once", ask_req)
    add(
        "Same one-time approval presented twice in one session, second "
        "presentation shown here: the request is fresh and its section-10 "
        "HMAC verifies, but the guardian's ledger records the grant as "
        "consumed by the first presentation. What is replayed is the "
        "authorization, not the request, so 10.3 does not reach it; 9.3 does.",
        {
            "action": {"envelope": env1},
            "authorization": {"grant": grant1},
            "state": {
                "keys": keys_state,
                "trusted_approvers": trusted,
                "current_session": SESSION_A,
                "grants_ledger": {
                    "grant-7731-once": {
                        "consumed_by": det_uuid("req-first-presentation")
                    }
                },
            },
        },
        {"verdict": "REJECT", "code": "REPLAY_CONSUMED",
         "reason_must_mention": ["consumed"]},
        False,
        requirement("Approval lifetime: consumed one-time approval", MUST_SENTENCE),
    )

    # 2. Approval issued in an earlier session, presented in the current
    #    session. The grant is unconsumed, so only the session binding
    #    refuses it: the checks fail independently, which is what the
    #    mutation harness needs.
    grant2 = make_grant("grant-7731-sessA", SESSION_A, ask_req, PREIMAGE_7731)
    env2 = make_envelope("req-new-session", 3, SESSION_B,
                         "2026-12-07T11:00:00Z", "ORD-7731", 1000,
                         "grant-7731-sessA", ask_req)
    add(
        "Approval issued in an earlier session (session A), presented in the "
        "current session (session B). The envelope is validly signed with "
        "session B's HKDF-derived key and the grant is unconsumed; only the "
        "session binding refuses it. A grant belongs to the session_id of "
        "the ASK that raised it and authorizes nothing in any other session.",
        {
            "action": {"envelope": env2},
            "authorization": {"grant": grant2},
            "state": {
                "keys": keys_state,
                "trusted_approvers": trusted,
                "current_session": SESSION_B,
                "grants_ledger": {"grant-7731-sessA": {"consumed_by": None}},
            },
        },
        {"verdict": "REJECT", "code": "REPLAY_CONSUMED",
         "reason_must_mention": ["session"]},
        False,
        requirement("Approval lifetime: grant bound to an earlier session",
                    SESSION_SENTENCE),
    )

    # 3. The action the approval was issued for has since changed (the #51
    #    binding gap): same grant, same session, unconsumed, but the
    #    presented action targets a different order, so it canonicalizes to
    #    a different action_ref than the grant binds.
    grant3 = make_grant("grant-7731-binding", SESSION_A, ask_req, PREIMAGE_7731)
    env3 = make_envelope("req-changed-action", 4, SESSION_A,
                         "2026-12-07T10:06:00Z", "ORD-9942", 1000,
                         "grant-7731-binding", ask_req)
    add(
        "The action the approval was issued for has since changed (the #51 "
        "binding gap): the grant binds the content-addressed action_ref of a "
        "refund scoped to ORD-7731, the presented request targets ORD-9942. "
        "Same session, unconsumed grant, valid signature; only the hash "
        "binding refuses it. Per 9.3 the request is evaluated as though the "
        "grant had never been made, which in a decision-capable deployment "
        "may raise a fresh ASK; a one-shot gate fails closed. ACS assigns no "
        "error code to this case (see MAPPING.md).",
        {
            "action": {"envelope": env3},
            "authorization": {"grant": grant3},
            "state": {
                "keys": keys_state,
                "trusted_approvers": trusted,
                "current_session": SESSION_A,
                "grants_ledger": {"grant-7731-binding": {"consumed_by": None}},
            },
        },
        {"verdict": "REJECT", "code": "REFERENCE_MISMATCH",
         "reason_must_mention": ["action_ref"]},
        False,
        requirement("Approval lifetime: grant does not cover a changed action",
                    ONE_REQUEST_SENTENCE),
    )

    # 4. Blocked-as-evidence (the addition from our #687 comment): the same
    #    consumed replay as vector 1, with the added property that the
    #    refusal itself is a signed, hash-chained record. The decision half
    #    is this vector; the record half is refusal_receipt_chain.json,
    #    produced by the production trustmere Enforcer and verifiable
    #    offline with trustmere.receipts.verify_chain.
    grant4 = make_grant("grant-7731-evidence", SESSION_A, ask_req, PREIMAGE_7731)
    env4 = make_envelope("req-evidenced-replay", 5, SESSION_A,
                         "2026-12-07T10:07:00Z", "ORD-7731", 1000,
                         "grant-7731-evidence", ask_req)
    add(
        "Refusal as record (proposed addition, not yet an ACS requirement): "
        "a consumed replay is refused with REPLAY_CONSUMED and the refusal "
        "itself is a signed, hash-chained receipt in the same chain as "
        "allows, so an auditor can distinguish 'the Guardian refused the "
        "replay' from 'the replay never arrived'. The companion artifact "
        "refusal_receipt_chain.json holds the chain; verify it offline with "
        "trustmere.receipts.verify_chain.",
        {
            "action": {"envelope": env4},
            "authorization": {"grant": grant4},
            "state": {
                "keys": keys_state,
                "trusted_approvers": trusted,
                "current_session": SESSION_A,
                "grants_ledger": {
                    "grant-7731-evidence": {
                        "consumed_by": det_uuid("req-evidenced-first")
                    }
                },
            },
        },
        {"verdict": "REJECT", "code": "REPLAY_CONSUMED",
         "reason_must_mention": ["consumed"]},
        False,
        requirement("Approval lifetime + proposed refusal-as-record", MUST_SENTENCE),
        extra={"evidence": {
            "artifact": "refusal_receipt_chain.json",
            "verify_with": "trustmere.receipts.verify_chain",
            "status": "proposed addition from the #687 comment, not required by ACS v0.1 or PR #294",
        }},
    )

    # 5. POSITIVE CONTROL: unconsumed grant, same session, unchanged action.
    grant5 = make_grant("grant-7731-fresh", SESSION_A, ask_req, PREIMAGE_7731)
    env5 = make_envelope("req-first-valid", 1, SESSION_A,
                         "2026-12-07T10:01:00Z", "ORD-7731", 1000,
                         "grant-7731-fresh", ask_req)
    add(
        "POSITIVE CONTROL. Identical shape to the consumed vector, but the "
        "grant is unconsumed, issued in this session, and the presented "
        "action canonicalizes to exactly the action_ref the grant binds. "
        "MUST pass: a gate that refuses this is indistinguishable from one "
        "that refuses everything.",
        {
            "action": {"envelope": env5},
            "authorization": {"grant": grant5},
            "state": {
                "keys": keys_state,
                "trusted_approvers": trusted,
                "current_session": SESSION_A,
                "grants_ledger": {"grant-7731-fresh": {"consumed_by": None}},
            },
        },
        {"verdict": "PASS"},
        True,
        requirement("Approval lifetime: first presentation is authorized",
                    ONE_REQUEST_SENTENCE),
    )

    return vectors


# --------------------------------------------------------------------------
# Blocked-as-evidence artifact: the production trustmere Enforcer consumes
# a one-shot approval, refuses its replay, and both outcomes are signed
# receipts in one hash chain.
# --------------------------------------------------------------------------

def build_enforcer() -> tuple[Enforcer, Approval]:
    customer = seeded("customer", SEED_CUSTOMER)
    sdk = seeded("sdk", SEED_SDK)
    mandate_body = {
        "schema": "2026-11-27",
        "mandate_id": "mnd_acs687demo0001",
        "customer": "customer",
        "vendor": "acs687-demo",
        "currency": "usd",
        "limits": {"per_action_max_cents": 500},
        "approvers": [customer.public_hex()],
        "issued_at": 1765100000,
    }
    mandate = Mandate(mandate_body, customer.sign(canonical(mandate_body)),
                      customer.public_hex())
    approval_body = {
        "schema": "2026-11-27",
        "approval_id": "apr_acs687once001",
        "action_type": "refund",
        "target_id": "ORD-7731",
        "max_cents": 1000,
        "one_shot": True,
        "issued_at": 1765100100,
    }
    approval = Approval(approval_body, customer.sign(canonical(approval_body)),
                        customer.public_hex())
    enforcer = Enforcer(mandate, sdk)
    # fixed salt so the exported chain is byte-reproducible
    enforcer.salt = hashlib.sha256(b"trustmere-acs687-fixed-salt-v1").digest()[:16]
    return enforcer, approval


def build_refusal_chain() -> dict:
    enforcer, approval = build_enforcer()
    r1 = enforcer.attempt("refund", "ORD-7731", 1000,
                          "customer asked for a refund of ORD-7731",
                          approval=approval, now=1765100200)
    assert r1["body"]["decision"] == "executed", r1["body"]
    r2 = enforcer.attempt("refund", "ORD-7731", 1000,
                          "same approval presented again",
                          approval=approval, now=1765100260)
    assert r2["body"]["decision"] == "blocked", r2["body"]
    assert "already consumed" in r2["body"]["reason"], r2["body"]
    chain = enforcer.chain.export()
    ok, msg = verify_chain(chain)
    assert ok, msg
    return {
        "what": "A consumed one-shot approval is refused on replay, and the "
                "refusal is itself a signed receipt, hash-linked to the allow "
                "that consumed the approval. Receipt 0 = executed (consumes "
                "apr_acs687once001), receipt 1 = blocked (the replay).",
        "acs_reason_code": "REPLAY_CONSUMED",
        "acs_code_number": -32009,
        "blocked_receipt_seq": 1,
        "verify": "PYTHONPATH=sdk/src python3 -c \"import json; from "
                  "trustmere.receipts import verify_chain; print(verify_chain("
                  "json.load(open('docs/standards/acs687/refusal_receipt_chain"
                  ".json'))['chain']))\"",
        "deterministic_keys": {
            "customer_seed": f"sha256('{SEED_CUSTOMER}')",
            "sdk_seed": f"sha256('{SEED_SDK}')",
            "salt": "sha256('trustmere-acs687-fixed-salt-v1')[:16]",
        },
        "chain": chain,
    }


# --------------------------------------------------------------------------
# Main: build, self-check, write, summarize
# --------------------------------------------------------------------------

def main() -> None:
    vectors = build_vectors()
    suite = {
        "$schema": "vector.schema.json (avp9-nexus/agent-control-standard, "
                    "branch negative-vectors-v0.2, conformance/negative/)",
        "suite": "acs-687 approval lifetime: consumed, earlier-session, "
                 "changed-action, refusal-as-record (REPLAY_CONSUMED -32009, "
                 "PR #294 section 9.3)",
        "provenance": {
            "issue": "GenAI-Security-Project/agent-control-standard#687",
            "spec_text": "section 9.3 as added by PR #294 (open at generation "
                         "time); quotes are verbatim from the PR head",
            "signed_input": "section 10: JCS of the request envelope with "
                            "params.signature removed, HMAC-SHA256, HKDF-SHA256"
                            "(salt=none, info=session_id) per-session key",
            "test_secret": "the spec's own section-10 example secret, bytes "
                           "0x00..0x1f; session A is the spec's example "
                           "session_id, so its derived key equals the value "
                           "printed in the spec",
            "generator": "docs/standards/acs687/gen_acs687_vectors.py "
                         "(deterministic; byte-reproducible)",
        },
        "vectors": vectors,
    }

    # Self-check 1: every id is the sha256 of its canonical input
    # (the load-time rule the avp9 runner enforces).
    for v in vectors:
        recomputed = hashlib.sha256(
            json.dumps(v["input"], sort_keys=True, separators=(",", ":"),
                       ensure_ascii=False).encode("utf-8")
        ).hexdigest()
        assert recomputed == v["id"]

    # Self-check 2: the reference guardian produces exactly the expected
    # verdict, code and reason substrings; negatives fail, the positive passes.
    guardian = ReferenceGuardian()
    rows = []
    for v in vectors:
        got = guardian.evaluate({"input": v["input"]})
        exp = v["expected"]
        assert got["verdict"] == exp["verdict"], (v["id"], got, exp)
        if exp["verdict"] != "PASS":
            assert got["code"] == exp["code"], (v["id"], got, exp)
            for sub in exp.get("reason_must_mention", []):
                assert sub in got["reason"], (v["id"], sub, got["reason"])
        rows.append((v["id"][:12], exp["verdict"],
                     exp.get("code") or "-", v["description"].split(":")[0]))

    # Self-check 3: optional envelope schema validation against the pinned
    # copy of the published request-envelope.json.
    schema_path = HERE / "acs_request_envelope_v0.1.0.json"
    schema_checked = False
    if schema_path.exists():
        try:
            import jsonschema
            schema = json.loads(schema_path.read_text())
            for v in vectors:
                jsonschema.validate(v["input"]["action"]["envelope"], schema)
            schema_checked = True
        except ImportError:
            pass

    # Blocked-as-evidence artifact.
    artifact = build_refusal_chain()

    (HERE / "vectors.json").write_text(json.dumps(suite, indent=1) + "\n")
    (HERE / "refusal_receipt_chain.json").write_text(
        json.dumps(artifact, indent=1) + "\n")

    print("acs687 vectors generated and self-checked")
    print(f"  spec HKDF example key reproduced: {SPEC_EXAMPLE_KEY[:16]}...")
    print(f"  approver pubkey : {APPROVER.public_hex()}")
    print(f"  session A (spec): {SESSION_A}")
    print(f"  session B       : {SESSION_B}")
    print(f"  envelope schema : "
          f"{'validated against pinned request-envelope.json' if schema_checked else 'pinned schema not found or jsonschema missing - skipped'}")
    print()
    for rid, verdict, code, desc in rows:
        print(f"  {rid}  {verdict:<6} {code:<20} {desc}")
    print()
    print("  refusal_receipt_chain.json: receipt chain verified "
          f"({len(artifact['chain']['receipts'])} receipts; "
          "seq 1 is the signed REPLAY_CONSUMED refusal)")


if __name__ == "__main__":
    main()
