# ACS #687 negative vectors

Conformance vectors for the consumed / earlier-session / changed-action
approval cases in the OWASP Agent Control Standard
([issue #687](https://github.com/GenAI-Security-Project/agent-control-standard/issues/687)),
built against the standard's own section-10 signed-envelope shape.

Every vector is a real JSON-RPC envelope, JCS-canonicalized and signed
with HMAC-SHA256 under a per-session key derived exactly as the spec
says (HKDF-SHA256, info = session_id). The vector ids are SHA-256 of
the canonical input, so the set is content-addressed and tamper-evident.

## Run it (no dependencies)

```
python3 verify_envelopes.py
```

Confirms, for every vector, that the id matches the canonical input and
that each embedded envelope's section-10 signature verifies under the
spec's published test secret. A negative vector is *supposed* to pass
at this layer: section 10 accepts the bytes; section 9.3 is what refuses
the replayed authority. That split is the point.

## The vectors

| id | case | refuses with |
|---|---|---|
| c125ea9d | same one-time approval presented twice in one session | REPLAY_CONSUMED (-32009) |
| d5413572 | approval from an earlier session replayed in the current one | REPLAY_CONSUMED (-32009) |
| 78b73b13 | the action the approval was issued for has since changed (#51 binding gap) | REFERENCE_MISMATCH |
| 2b32176c | a refused replay produces its own signed record (proposed addition) | evidence, not silence |
| 3ebc7f6e | positive control: fresh approval, same shape, verifies and executes | — |

## What is native vs adapted

`MAPPING.md` documents every point where this suite follows the ACS
section-10 shape exactly and every point where it adapts a
trustmere-native construct (the content-addressed action reference, the
Ed25519 receipt signatures that are not in the ACS crypto registry, the
refusal-as-record vector that is proposed rather than mandated). Nothing
is disguised as native-ACS that is not.

## Regenerate / mutation harness

`gen_acs687_vectors.py` regenerates every vector deterministically and
asserts each negative fails and the positive passes against a reference
guardian. `MUTATION_HARNESS.md` shows the discipline: disable each check
independently and prove exactly one vector catches each mutation,
including neutering the production enforcer's consumed-approval set.

Built by [Arian Gogani](https://github.com/arian-gogani) ·
[Latebind](https://arian-gogani.github.io/trustmere-site/)
