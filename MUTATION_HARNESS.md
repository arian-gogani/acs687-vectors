# Mutation harness for the ACS #687 vectors

DanPazlev's requirement on #687, after astrogilda's point on #33:

> Each vector should also pass the mutation check astrogilda describes on
> #33: disable the consumed-approval check in the reference Guardian and
> confirm at least one vector fails. Without that, the test shows the
> behavior but not that the behavior is enforced.

Our #687 comment committed to the stronger form: disable the
consumed-flag check and the session binding **independently**, and require
at least one vector to fail per mutation. This harness does that, plus the
action-binding check (the #51 gap) and the production enforcer.

## How it works

`gen_acs687_vectors.ReferenceGuardian` takes three independent flags:
`check_consumed`, `check_session`, `check_binding`. `mutation_check.py`
first proves the baseline is fully green (all five vectors conform and the
production `Enforcer` blocks a replayed approval), then applies four
mutations one at a time:

| Mutation | What is disabled | Must be caught by |
|---|---|---|
| M1 | the consumed-flag check in the reference Guardian | consumed-twice vector, refusal-as-record vector |
| M2 | the session binding in the reference Guardian | earlier-session vector |
| M3 | the `action_ref` binding in the reference Guardian | changed-action vector (#51) |
| M4 | consumption in the production trustmere `Enforcer` (its consumed-approvals set is replaced with one whose membership is always false) | the replay that must be blocked executes, so the signed `REPLAY_CONSUMED` refusal receipt is never written |

A mutation is CAUGHT when at least one must-fail vector goes green (or, for
M4, when the refusal disappears). The vectors were built so the three
Guardian checks fail **independently** — the earlier-session grant is
unconsumed and correctly bound, the changed-action grant is unconsumed and
in-session, and so on — so each mutation is caught by exactly the vector
that exists to pin it, and a survived mutation names the exact check the
suite stopped enforcing.

Exit code: 0 only if the baseline is green and all four mutations are
caught; 1 if any mutation survives; 2 if the baseline itself is red.

## Run it

```
PYTHONPATH=sdk/src python3 docs/standards/acs687/mutation_check.py
```

## Captured output (2026-12-07, exit 0)

```
baseline: 5/5 vectors conform -> GREEN
baseline: production Enforcer blocks the replayed approval

M1 disable consumed-flag check: CAUGHT
    vector c125ea9d9391  expected REJECT, got PASS
    vector 2b32176ccd90  expected REJECT, got PASS
M2 disable session binding: CAUGHT
    vector d54135723a5e  expected REJECT, got PASS
M3 disable action_ref binding: CAUGHT
    vector 78b73b135908  expected REJECT, got PASS
M4 disable Enforcer consumption set: CAUGHT
    replayed approval EXECUTED under mutation: the signed REPLAY_CONSUMED refusal receipt is never written, so the refusal-as-record vector's artifact cannot be produced

RESULT: all 4 mutations caught - every check is load-bearing: disabling any one of them turns at least one must-fail vector green
```

Note the one-to-one mapping: M1 flips exactly the two consumed-path
vectors, M2 exactly the session vector, M3 exactly the binding vector.
That is the independence DanPazlev's comment asks for: no vector's verdict
is carried by a check other than the one it claims to test.
