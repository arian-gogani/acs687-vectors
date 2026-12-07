# MAPPING: ACS shapes vs trustmere shapes in the #687 vectors

What in these vectors is native ACS, what is a trustmere adaptation, and
where the two genuinely differ. Nothing here pretends the shapes are
identical.

## Native ACS, followed precisely

**Request envelope.** Every vector's `input.action.envelope` is a full ACS
request envelope per the published schema
(`https://genai-security-project.github.io/agent-control-standard/schema/v0.1.0/request-envelope.json`,
pinned byte-identical here as `acs_request_envelope_v0.1.0.json`): JSON-RPC
2.0 `{jsonrpc, method, id, params}` with `params = {acs_version, request_id
(UUID), timestamp (ISO 8601), metadata {agent_id, session_id, turn_id},
payload, signature {algorithm, value, key_id}}`. The generator validates
every envelope against the pinned schema when `jsonschema` is installed.

**Signed input (section 10).** The HMAC is computed over the RFC 8785 (JCS)
canonicalization of the envelope with `params.signature` removed, encoded
UTF-8, exactly as section 10 fixes it. `signature.value` is base64, per the
schema.

**HMAC-SHA256 baseline + HKDF key derivation (section 10).** Per-session
key = HKDF-SHA256, no salt, `info` = the UTF-8 bytes of
`metadata.session_id`, 32-byte output, applied to the secret `key_id`
names. The test secret is the spec's own worked example (the bytes
`0x00..0x1f`), and session A is the spec's example `session_id`
`6b1f2c9e-4d7a-4e3b-8a51-9c0d2e7f1a36`, so the derived key MUST equal the
value printed in the spec itself
(`80f0dc8c611279bfc2af2d5f374c5cb685888192ce1af5c3e0673d8fa748e8a4`); the
generator asserts this. Unknown `key_id` is rejected with no fallback.

**REPLAY_CONSUMED semantics (section 9.3 / 17.1, per PR #294).** The
consumed and earlier-session vectors expect `REPLAY_CONSUMED` (`-32009`)
exactly as the 9.3 MUST sentence mandates. In both vectors the request's
own `request_id`, `timestamp` and signature are valid: what is replayed is
the authorization, not the request, so section 10.3 does not reach it.
Each vector carries the verbatim 9.3 sentence it tests in
`requirement.quote`.

**Vector file format.** `vectors.json` matches the suite shape on
avp9-nexus/agent-control-standard branch `negative-vectors-v0.2`
(`conformance/negative/vector.schema.json`): `id` = SHA-256 of the
canonical `input` (their exact formula, `json.dumps(input, sort_keys=True,
separators=(",", ":"), ensure_ascii=False)`), category 2 (replayed
authorization), one positive control for the category, `requirement`
anchors with `ledger_id: null` (their precedent: the requirement ledger
does not exist yet). One upgrade over that branch: where its vectors
abstract signatures as `"signature": "VALID"`, these carry real section-10
HMAC envelopes that verify, so "fresh and validly signed" (9.3's premise)
is checkable rather than stipulated.

## Adapted (trustmere), documented rather than disguised

**Grant presentation fields.** ACS v0.1 defines no request field that names
a grant; 9.3 says the rule applies "wherever a deployment or a later
version carries one". The presentation here is deployment-defined:
`payload.presented_approval = {grant_id, ask_request_id}` and the grant
object under `input.authorization.grant`. These field names are ours, not
ACS's.

**`action_ref` binding.** The grant's identity is a content-addressed
reference: SHA-256 over the JCS canonicalization of the preimage
`{action_type, agent_id, scope, timestamp}`. This is trustmere's native
shape (see `docs/standards/vectors/` and
giskard09/action-ref-conformance#1); ACS has no `action_ref`. It is what
makes the changed-action vector (the #51 binding gap) testable: a
materially changed action no longer canonicalizes to the hash the grant
binds. Two honest limits:

- The preimage binds `scope` (here, the order id), not every argument.
  A changed amount alone would not change this `action_ref`; in trustmere
  amounts are enforced by the approval's `max_cents` and the mandate caps,
  outside the preimage. The changed-action vector therefore changes the
  scope (`ORD-7731` -> `ORD-9942`).
- Our current preimage binds a `timestamp`, not a session. For the
  earlier-session vector the grant carries an explicit
  `issued_in_session` field, which is the session binding our #687
  comment proposes making part of the signed preimage.

**Changed-action error code.** Neither 9.3 nor the 17.1 registry assigns a
code to the changed-action refusal: 9.3's consequence is that the request
"is evaluated as though the grant had never been made, which can raise a
new ASK" — not a `-32009` refusal. The avp9 enum has no approval-scope
code either. We chose `REFERENCE_MISMATCH` ("the named reference diverges
from the one already bound to this action's context"), which is the
closest structural fit to a hash-binding failure, and the vector's
description says a decision-capable Guardian may instead raise a fresh
ASK. If maintainers prefer a different code (or a new one), only this one
vector's `expected.code` changes.

**Grant and receipt signatures are Ed25519, which ACS does not register.**
The section 10.1 registry is HMAC-SHA256, ECDSA-P256, RSA-PSS-SHA256,
ML-DSA-*, SLH-DSA-* and hybrids — no Ed25519. Trustmere's approver
signatures (on grants) and SDK signatures (on receipts) are Ed25519 over
hex, from seed-derived keypairs
(`Keypair(name, Ed25519PrivateKey.from_private_bytes(sha256(seed_label)))`,
the `scripts/gen_bilateral_specimen_v2.py` pattern). No ACS-Crypto
conformance is claimed for them. Only the envelope HMACs are
section-10-native. ACS defines no grant wire shape at all in v0.1, so
there is no ACS signature rule for grants to conform to.

**Refusal-as-record (vector 4 + `refusal_receipt_chain.json`).** Not an
ACS requirement. It is the addition our #687 comment proposes: a refused
replay should itself produce a signed, hash-chained record carrying
`REPLAY_CONSUMED`, so an auditor can distinguish "the Guardian refused the
replay" from "the replay never arrived" (the class of gap #568 found, and
what acs-verify needs to flag a deleted decision). The chain artifact is
produced by the production trustmere `Enforcer` (not a mock) and verifies
offline with `trustmere.receipts.verify_chain`. The nearest ACS hooks are
the section 8 ContextEntry chain and ACS-Audit's `request_hash`; the
vector's `evidence.status` field says explicitly that this is proposed,
not mandated.

## JCS caveat

`json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)`
equals RFC 8785 output only for payloads whose strings are ASCII and whose
numbers are integers (JCS serializes non-ASCII unescaped and numbers via
ECMAScript rules). This corpus stays inside that subset and the
generator's `jcs()` asserts ASCII-ness, so the shortcut is exact here. A
consumer with a real JCS library gets identical bytes. Trustmere's own
`canonical()` uses `ensure_ascii=True`, which also coincides on this
corpus; the generator uses its strict `jcs()` for everything
envelope- and preimage-related.

## Spec-status flags (things that could shift under us)

- **PR #294 is open, not merged.** Section 9.3 and the `-32009` registry
  row are quoted from the PR head. If the text changes before merge, the
  `requirement.quote` fields need a refresh (one place: the constants at
  the top of the generator).
- **`spec_version` is stated as `0.2.0-pre (PR #294, unmerged)`** because
  the issue targets `release/0.2` and the integration-branch spec (0.1.x)
  does not yet contain 9.3.
- **`-32008` is skipped** (left to Discussion #257 per the PR body); the
  vectors only use `-32009`.
- **The in-flight case** (a one-time approval another request has
  presented and is still awaiting its decision, also `-32009` per 9.3) is
  in the MUST sentence but not in DanPazlev's three-vector list; it is not
  covered here and would be a natural sixth vector if asked for.
