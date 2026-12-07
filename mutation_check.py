"""Mutation check for the ACS #687 vectors.

The discipline DanPazlev asked for on #687 (after astrogilda on #33):
showing the behavior is not showing the behavior is enforced. So each
enforcement check is disabled independently, and the suite must go red
for every mutation: at least one vector that must fail now passes (or a
refusal that must be recorded is no longer made).

Mutations:
  M1  disable the consumed-flag check in the reference Guardian
  M2  disable the session binding in the reference Guardian
  M3  disable the action_ref binding in the reference Guardian
      (the #51 binding gap vector)
  M4  disable consumption in the production trustmere Enforcer
      (its consumed-approvals set is replaced with one that never
      contains anything), and the replay that must be blocked executes:
      the signed refusal record disappears

A mutation is CAUGHT when at least one vector (or the enforcer's
expected refusal) diverges from its expected outcome. Exit 0 only if
the baseline is fully green AND every mutation is caught.

Run from the repo root:
    PYTHONPATH=sdk/src python3 docs/standards/acs687/mutation_check.py
"""

from __future__ import annotations

import json
import pathlib
import sys

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import gen_acs687_vectors as gen  # noqa: E402


def run_suite(guardian: gen.ReferenceGuardian, vectors: list[dict]) -> list[dict]:
    """Returns one row per vector: expected vs got, and whether they diverge."""
    rows = []
    for v in vectors:
        got = guardian.evaluate({"input": v["input"]})
        exp = v["expected"]
        ok = got["verdict"] == exp["verdict"]
        if ok and exp["verdict"] != "PASS":
            ok = got["code"] == exp["code"] and all(
                sub in got["reason"] for sub in exp.get("reason_must_mention", [])
            )
        rows.append({
            "id": v["id"][:12],
            "expected": exp["verdict"],
            "got": got["verdict"],
            "conforms": ok,
        })
    return rows


class NeverConsumed(set):
    """A consumed-approvals set that forgets everything: membership is
    always false, so the Enforcer's consumed check is dead code."""

    def __contains__(self, item: object) -> bool:  # noqa: D105
        return False


def enforcer_replay_blocked(mutate: bool) -> bool:
    """True if the production Enforcer blocks the second presentation."""
    enforcer, approval = gen.build_enforcer()
    if mutate:
        enforcer._consumed_approvals = NeverConsumed()
    r1 = enforcer.attempt("refund", "ORD-7731", 1000, "first use",
                          approval=approval, now=1765100200)
    assert r1["body"]["decision"] == "executed"
    r2 = enforcer.attempt("refund", "ORD-7731", 1000, "replay",
                          approval=approval, now=1765100260)
    return r2["body"]["decision"] == "blocked"


def main() -> int:
    suite = json.loads((HERE / "vectors.json").read_text())
    vectors = suite["vectors"]
    failures = 0

    # Baseline: everything must conform before mutations mean anything.
    baseline = run_suite(gen.ReferenceGuardian(), vectors)
    baseline_green = all(r["conforms"] for r in baseline)
    print(f"baseline: {sum(r['conforms'] for r in baseline)}/{len(baseline)} "
          f"vectors conform -> {'GREEN' if baseline_green else 'RED (abort)'}")
    if not baseline_green:
        return 2
    if not enforcer_replay_blocked(mutate=False):
        print("baseline: production Enforcer did not block the replay (abort)")
        return 2
    print("baseline: production Enforcer blocks the replayed approval\n")

    guardian_mutations = [
        ("M1 disable consumed-flag check", {"check_consumed": False}),
        ("M2 disable session binding", {"check_session": False}),
        ("M3 disable action_ref binding", {"check_binding": False}),
    ]
    for name, flags in guardian_mutations:
        rows = run_suite(gen.ReferenceGuardian(**flags), vectors)
        diverged = [r for r in rows if not r["conforms"]]
        caught = len(diverged) >= 1
        status = "CAUGHT" if caught else "SURVIVED"
        print(f"{name}: {status}")
        for r in diverged:
            print(f"    vector {r['id']}  expected {r['expected']}, got {r['got']}")
        if not caught:
            failures += 1
            print("    no vector diverged: this check is not enforced by the suite")

    blocked = enforcer_replay_blocked(mutate=True)
    caught = not blocked
    print(f"M4 disable Enforcer consumption set: {'CAUGHT' if caught else 'SURVIVED'}")
    if caught:
        print("    replayed approval EXECUTED under mutation: the signed "
              "REPLAY_CONSUMED refusal receipt is never written, so the "
              "refusal-as-record vector's artifact cannot be produced")
    else:
        failures += 1
        print("    replay still blocked: mutation did not bite")

    print()
    if failures:
        print(f"RESULT: {failures} mutation(s) SURVIVED - the suite does not "
              "enforce every check it claims to")
        return 1
    print("RESULT: all 4 mutations caught - every check is load-bearing: "
          "disabling any one of them turns at least one must-fail vector green")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
