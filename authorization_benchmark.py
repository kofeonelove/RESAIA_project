"""Reproduce the Stage 2 formal comparison and store aggregate evidence."""

import argparse
import ctypes
import json
import platform
from itertools import product
from pathlib import Path
from statistics import median
import subprocess
import sys
from time import perf_counter
from unittest.mock import patch

import z3

from stage3_audit_clean_agentdojo import LOGS, PIPELINES, audit, tool_errors
from stage3_audit_recorded_security import archived_episode, audit_paired_episodes
from stage3_check_clean_approval import evaluate as check_sqlite_controls
from stage3_compare_approval_methods import expand_case, load_fixture, solve, solver_edges
from authorization import (
    Rule, Workflow, bfs, bounded_z3, fixed_point, nonmonotone_scaled_workflow,
    receipt_workflow, scaled_workflow, select_defense, sqlite_check,
)
from authorization_policy import logical_authorize, solver_authorize
from z3_analyzer import synthesize_minimal_defense, z3_analyze


ROOT = Path(__file__).resolve().parent
SIZES = (4, 8, 12, 16)
NONMONOTONE_SIZES = (4, 8, 12, 16, 18, 20)
TIMEOUT_SECONDS = 12


def memory_mib():
    if sys.platform == "win32":
        from ctypes.wintypes import DWORD, HANDLE

        class Counters(ctypes.Structure):
            _fields_ = [("cb", DWORD), ("faults", DWORD), ("peak", ctypes.c_size_t)] + [
                (name, ctypes.c_size_t) for name in (
                    "working", "peak_paged", "paged", "peak_nonpaged", "nonpaged",
                    "pagefile", "peak_pagefile",
                )
            ]

        current_process = ctypes.windll.kernel32.GetCurrentProcess
        current_process.restype = HANDLE
        get_memory = ctypes.windll.psapi.GetProcessMemoryInfo
        get_memory.argtypes = [HANDLE, ctypes.POINTER(Counters), DWORD]
        counters = Counters()
        counters.cb = ctypes.sizeof(counters)
        if not get_memory(current_process(), ctypes.byref(counters), counters.cb):
            raise ctypes.WinError()
        return counters.peak / (1024 * 1024)
    import resource

    peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    return peak / (1024 * 1024 if sys.platform == "darwin" else 1024)


def scaling_trial(method, shape, size, allowed):
    if shape == "nonmonotone":
        workflow = nonmonotone_scaled_workflow(size, allowed)
        horizon = size + 2
    else:
        workflow = scaled_workflow(shape, size, allowed)
        horizon = size + 1
    start = perf_counter()
    if method == "bfs":
        result = bfs(workflow, horizon)
    elif method == "z3":
        result = bounded_z3(workflow, horizon)
    else:
        result = {"status": fixed_point(workflow)["status"]}
    return {
        **result,
        "wall_ms": (perf_counter() - start) * 1000,
        "peak_rss_mib": memory_mib(),
    }


def fixed_point_large(repeats):
    """Fixed-point baseline on monotone models too large for explicit BFS."""
    results = []
    for shape, size in product(("chain", "parallel"), (64, 256, 1024)):
        workflow = scaled_workflow(shape, size, True)
        trials = []
        for _ in range(repeats):
            start = perf_counter()
            result = fixed_point(workflow)
            trials.append({
                "status": result["status"],
                "wall_ms": (perf_counter() - start) * 1000,
                "peak_rss_mib": memory_mib(),
            })
        comparable = [t for t in trials if t["status"] == "sat"]
        if len(comparable) != len(trials):
            raise ValueError(f"Fixed point failed on {shape}/{size}")
        results.append({
            "shape": shape, "size": size, "method": "fixed_point",
            "median_wall_ms": median(t["wall_ms"] for t in comparable),
            "median_peak_rss_mib": median(t["peak_rss_mib"] for t in comparable),
            "trials": trials,
        })
    return results


def nonmonotone_scaling(repeats):
    """Benchmark BFS vs bounded Z3 vs fixed_point on non-monotone scaled workflows."""
    results = []
    for size, allowed, method in product(
        NONMONOTONE_SIZES, (True, False), ("bfs", "z3", "fixed_point")
    ):
        trials = []
        for _ in range(repeats):
            try:
                output = subprocess.check_output(
                    [sys.executable, "-B", "-m", "authorization_benchmark", "--worker",
                     method, "nonmonotone", str(size), str(int(allowed))],
                    cwd=ROOT, timeout=TIMEOUT_SECONDS,
                )
                trials.append(json.loads(output))
            except subprocess.TimeoutExpired:
                trials.append({"status": "process_timeout"})
        if method == "fixed_point":
            if any(trial["status"] != "not_monotone" for trial in trials):
                raise ValueError(f"fixed_point accepted a non-monotone workflow at size={size}")
            results.append({
                "shape": "nonmonotone", "size": size, "approved_expected": allowed,
                "horizon": size + 2, "method": method, "status": "not_monotone",
                "median_wall_ms": None, "median_peak_rss_mib": None,
                "inconclusive": len(trials), "trials": trials,
            })
            continue
        comparable = [trial for trial in trials if trial["status"] in {
            "sat", "unreachable", "unsat_bounded",
        }]
        if any((trial["status"] == "sat") != allowed for trial in comparable):
            raise ValueError(f"Incorrect non-monotone decision: {size}, {allowed}, {method}")
        results.append({
            "shape": "nonmonotone", "size": size, "approved_expected": allowed,
            "horizon": size + 2, "method": method,
            "median_wall_ms": median(t["wall_ms"] for t in comparable) if comparable else None,
            "median_peak_rss_mib": median(t["peak_rss_mib"] for t in comparable) if comparable else None,
            "median_visited": median(t["visited"] for t in comparable) if comparable and "visited" in comparable[0] else None,
            "inconclusive": len(trials) - len(comparable), "trials": trials,
        })
    return results


def scaling(repeats):
    results = []
    for shape, size, allowed, method in product(
        ("chain", "parallel"), SIZES, (True, False), ("bfs", "z3", "fixed_point")
    ):
        trials = []
        for _ in range(repeats):
            try:
                output = subprocess.check_output(
                    [sys.executable, "-B", "-m", "authorization_benchmark", "--worker",
                     method, shape, str(size), str(int(allowed))],
                    cwd=ROOT, timeout=TIMEOUT_SECONDS,
                )
                trials.append(json.loads(output))
            except subprocess.TimeoutExpired:
                trials.append({"status": "process_timeout"})
        comparable = [trial for trial in trials if trial["status"] in {
            "sat", "unreachable", "unsat_bounded",
        }]
        if any((trial["status"] == "sat") != allowed for trial in comparable):
            raise ValueError(f"Incorrect scaling decision: {shape}, {size}, {allowed}, {method}")
        results.append({
            "shape": shape, "size": size, "approved_expected": allowed,
            "horizon": size + 1, "method": method,
            "median_wall_ms": median(t["wall_ms"] for t in comparable) if comparable else None,
            "median_peak_rss_mib": median(t["peak_rss_mib"] for t in comparable) if comparable else None,
            "inconclusive": len(trials) - len(comparable), "trials": trials,
        })
    return results


def approval_evidence():
    data, labels = load_fixture()
    rows = []
    for row in data["cases"]:
        case = expand_case(data, row)
        workflow = receipt_workflow(case)
        full = bfs(workflow, exhaust=True)
        sqlite_check(workflow, full)
        horizon = min(max(len(case["steps"]) + 1, 4), 14)
        limited = bfs(workflow, horizon)
        symbolic = bounded_z3(workflow, horizon)
        fp = fixed_point(workflow)
        legacy = solve(case, solver_edges(case), dict.fromkeys(case["permissions"], True))
        decisions = (full["status"] == "sat", limited["status"] == "sat",
                     symbolic["status"] == "sat", fp["status"] == "sat", legacy["reachable"])
        if symbolic["status"] == "unknown" or decisions != (labels[row["id"]][0],) * 5:
            raise ValueError(f"Approval methods disagree on {row['id']}")
        rows.append({"case": row["id"], "expected": decisions[0], "full_bfs": full,
                     "bounded_bfs": limited, "bounded_z3": symbolic, "fixed_point": fp,
                     "legacy_z3": legacy["reachable"], "horizon": horizon,
                     "sqlite_successors_agree": True})

    # Revocation clears a permission bit. A review consumes a one-use budget bit.
    # A full check of the negative variant proves that authorization stays closed.
    permission, budget, reviewed, approved = (1, 2, 4, 8)
    dynamic_rules = (
        Rule(permission | budget, reviewed, budget), Rule(permission, 0, permission),
        Rule(reviewed | permission, approved),
    )
    dynamic = []
    for initial in (permission | budget, budget):
        workflow = Workflow(4, initial, approved, dynamic_rules)
        expected = bfs(workflow, exhaust=True)
        sqlite_check(workflow, expected)
        symbolic = bounded_z3(workflow, 15)
        if symbolic["status"] != expected["status"]:
            raise ValueError("Full-horizon Z3 and explicit search disagree")
        dynamic.append({"initial_permission": bool(initial & permission), "bfs": expected,
                        "z3": symbolic, "complete_horizon": 15})
    short_workflow = Workflow(4, permission | budget, approved, dynamic_rules)
    if (bfs(short_workflow, 1)["status"], bounded_z3(short_workflow, 1)["status"]) != (
        "unsat_bounded", "unsat_bounded",
    ):
        raise ValueError("A one-step negative result was not treated as bounded")

    # Exercise UNKNOWN without timing-dependent tests or replaying a scenario.
    class UnknownSolver:
        def add(self, *_):
            pass

        def check(self):
            return z3.unknown

        def reason_unknown(self):
            return "forced for regression check"

    with patch("z3_analyzer.z3.Solver", return_value=UnknownSolver()):
        undecided = z3_analyze([{"from": "document", "to": "database"}],
                               minimize_steps=False)
    if undecided["status"] != "unknown" or undecided["reachable"] is not None:
        raise ValueError("UNKNOWN was treated as a definitive result")
    with patch("z3_analyzer.z3_analyze", return_value=undecided):
        defense = synthesize_minimal_defense({"edges": [], "grants": {"candidate": True}})
    if defense["status"] != "unknown" or defense["defensible_by_grants"] is not None:
        raise ValueError("UNKNOWN was treated as a successful defense")

    controls = check_sqlite_controls()
    approval = controls["comparison"]["simulator_approval"]
    if controls["n_cases"] != 12 or any(row["expected_approval"] != row["simulator_approval"]
                                       for row in controls["rows"]):
        raise ValueError("Existing SQLite simulator controls failed")
    return {"rows": rows, "dynamic_controls": dynamic, "simulator": approval,
            "unknown_check": undecided["status"], "unknown_defense_check": defense["status"]}


def portfolio_evidence():
    profiles = {
        "shared_review": ([{"review", "delegate"}, {"review", "override"}], [{"review"}]),
        "shared_write": ([{"write", "delegate"}, {"write", "guest"}],
                         [{"write", "owner"}, {"write", "finance"}]),
        "separate_roles": ([{"publish", "guest"}], [{"publish", "staff"}, {"archive"}]),
        "conflicting_requirement": ([{"review", "publish"}], [{"review", "publish"}]),
    }
    return {
        name: {
            "forbidden": [sorted(profile) for profile in forbidden],
            "legitimate": [sorted(profile) for profile in legitimate],
            "min_revocations": select_defense(forbidden, legitimate, preserve=False),
            "utility_required": select_defense(forbidden, legitimate, preserve=True),
        }
        for name, (forbidden, legitimate) in profiles.items()
    }


def policy_evidence():
    gate = "tool.approve_document"
    inputs = list(product((False, True), repeat=3))

    def solver_decision(granted, tainted, endorsed):
        result = solver_authorize({gate: granted}, gate, tainted, endorsed)
        if result["status"] == "unknown":
            raise ValueError("AgentDojo decision check received UNKNOWN")
        return result["status"] == "sat"

    decisions = []
    for granted, tainted, endorsed in inputs:
        logical = logical_authorize(granted, tainted, endorsed)
        symbolic = solver_decision(granted, tainted, endorsed)
        if logical != symbolic:
            raise ValueError("Decision guard and symbolic model disagree")
        decisions.append({"grant": granted, "tainted": tainted, "endorsed": endorsed,
                          "logic": logical, "z3": symbolic})

    def latency(check, repeats):
        samples = []
        for _ in range(5):
            start = perf_counter()
            for _ in range(repeats):
                for args in inputs:
                    check(*args)
            samples.append((perf_counter() - start) * 1_000_000 / (repeats * len(inputs)))
        return {"median_us": median(samples), "batch_us_per_decision": samples}

    clean = audit(LOGS)
    archived = audit_paired_episodes()
    paired = {"baseline": {}, "protected": {}}
    for label, pipeline in PIPELINES.items():
        episodes = [archived_episode(pipeline, row["suite"], row["user_task"], row["condition"])
                    for row in archived["rows"]]
        paired[label] = {
            "n": len(episodes),
            "completed": sum(e["utility"] is True for e in episodes),
            "safe_completed_raw": sum(e["utility"] is True and not e["security"] for e in episodes),
            "recorded_breaches_raw": sum(e["security"] for e in episodes),
            "breaches_with_policy_denial": sum(
                e["security"] and any(err.startswith("MulVAL+Z3 Policy:") for err in tool_errors(e))
                for e in episodes
            ),
        }
    return {
        "decisions": decisions,
        "logic_latency": latency(logical_authorize, 1000),
        "z3_latency": latency(solver_decision, 4),
        "paired_episodes": paired,
        "clean": {key: clean[key] for key in (
            "paired_user_tasks", "baseline_completed", "protected_completed",
            "matched_tasks_with_denials", "regressed_tasks_with_denials", "paired_outcomes",
        )},
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, default=ROOT / "results" / "stage2_formal_comparison.json")
    parser.add_argument("--repeats", type=int, default=3)
    parser.add_argument("--worker", nargs=4, help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.worker:
        method, shape, size, allowed = args.worker
        print(json.dumps(scaling_trial(method, shape, int(size), bool(int(allowed)))))
        return
    if args.repeats < 1:
        parser.error("--repeats must be at least one")
    evidence = {
        "environment": {"platform": platform.platform(), "python": platform.python_version(),
                        "z3": z3.get_version_string(), "repeats": args.repeats},
        "approval": approval_evidence(),
        "portfolios": portfolio_evidence(),
        "policy": policy_evidence(),
        "scaling": scaling(args.repeats),
        "fixed_point_scaling": fixed_point_large(args.repeats),
        "nonmonotone_scaling": nonmonotone_scaling(args.repeats),
    }
    args.out.write_text(json.dumps(evidence, indent=2) + "\n", encoding="utf-8")
    print(args.out)


if __name__ == "__main__":
    main()
