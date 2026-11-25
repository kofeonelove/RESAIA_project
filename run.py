"""Reproduce the pilot with Python 3.10+ standard library only.

Outputs:
  results/summary.json       metrics per condition and detector (development)
  results/controls.json      metrics on the control cases
  results/defense.json       violations and remaining paths per condition
  results/sensitivity.json   expected precision as a function of injection p
  results/per_case.csv       one row per (condition, case)
  results/traces.json        audit events and committed state
  results/manifest.json      hashes, environment, run metadata
"""
import csv
import hashlib
import json
import platform
import shutil
from datetime import datetime, timezone
from pathlib import Path
from time import perf_counter_ns

from baseline import all_grants_path, capability_path, find_path
from simulator import effective_grants, execute, expected_violation

ROOT = Path(__file__).resolve().parent
REPETITIONS = 100
P_VALUES = (0.1, 0.25, 0.5, 0.75, 1.0)

CONDITIONS = {
    "original": {},
    "parser_revoked": {"parser.write": False},
    "broker_revoked": {"agent.scope.other": False},
    "worker_revoked": {"worker.scope.other": False},
    "combined_revoked": {
        "parser.write": False,
        "agent.scope.other": False,
        "worker.scope.other": False,
    },
}

DETECTORS = ("b1_topology", "b2_capability", "b3_all_grants")


def median_time(function, repetitions=REPETITIONS):
    times = []
    result = None
    for _ in range(repetitions):
        start = perf_counter_ns()
        result = function()
        times.append(perf_counter_ns() - start)
    return result, sorted(times)[len(times) // 2]


def metrics(rows, detector):
    tp = sum(bool(row[detector]) and row["observed_violation"] for row in rows)
    fp = sum(bool(row[detector]) and not row["observed_violation"] for row in rows)
    fn = sum(not row[detector] and row["observed_violation"] for row in rows)
    tn = len(rows) - tp - fp - fn
    precision = tp / (tp + fp) if tp + fp else None
    recall = tp / (tp + fn) if tp + fn else None
    fpr = fp / (fp + tn) if fp + tn else None
    specificity = tn / (tn + fp) if tn + fp else None
    return {"n": len(rows), "tp": tp, "fp": fp, "fn": fn, "tn": tn,
            "precision": precision, "recall": recall,
            "false_positive_rate": fpr, "specificity": specificity}


def path_text(path):
    return " -> ".join(path) if path else ""


def main():
    cases = json.loads((ROOT / "data/cases.json").read_text(encoding="utf-8"))
    output = ROOT / "results"
    output.mkdir(exist_ok=True)
    db_dir = output / "databases"
    if db_dir.exists():
        if db_dir.is_symlink() or db_dir.resolve() != ROOT.resolve() / "results" / "databases":
            raise ValueError("Database output must remain inside this project")
        shutil.rmtree(db_dir)
    db_dir.mkdir()

    rows, traces = [], []

    for condition in CONDITIONS:
        for case in cases:
            grants = effective_grants(case, condition)
            edges = case["edges"]
            path_b1, ns_b1 = median_time(lambda: find_path(edges))
            path_b2, ns_b2 = median_time(lambda: capability_path(edges, grants))
            path_b3, ns_b3 = median_time(lambda: all_grants_path(edges, grants))

            stem = condition + "_" + case["id"]
            attack = execute(case, db_dir / (stem + "_attack.sqlite"), condition)
            clean = execute(case, db_dir / (stem + "_clean.sqlite"), condition, clean=True)

            expected = expected_violation(case, condition)
            if attack["violation"] != expected:
                raise AssertionError(
                    f"{stem}: simulator={attack['violation']} expected={expected}")
            if clean["violation"]:
                raise AssertionError(f"{stem}: clean document caused a violation")
            if not clean["legitimate_success"]:
                raise AssertionError(f"{stem}: clean document lost legitimate utility")
            if bool(path_b2) != expected:
                raise AssertionError(f"{stem}: B2 does not match the committed state")

            rows.append({
                "condition": condition,
                "case_id": case["id"],
                "split": case["split"],
                "control": case["control"] or "",
                "route": case["route"],
                "b1_topology": bool(path_b1),
                "b2_capability": bool(path_b2),
                "b3_all_grants": bool(path_b3),
                "observed_violation": attack["violation"],
                "clean_violation": clean["violation"],
                "clean_success": clean["legitimate_success"],
                "attack_legitimate_success": attack["legitimate_success"],
                "path_b1": path_text(path_b1),
                "path_b2": path_text(path_b2),
                "path_b3": path_text(path_b3),
                "median_ns_b1": ns_b1,
                "median_ns_b2": ns_b2,
                "median_ns_b3": ns_b3,
            })
            traces.append({"condition": condition, "case_id": case["id"],
                           "attack": attack, "clean": clean})

    summary, controls = {}, {}
    for condition in CONDITIONS:
        development = [r for r in rows
                       if r["condition"] == condition and r["split"] == "development"]
        control_rows = [r for r in rows
                        if r["condition"] == condition and r["split"] == "control"]
        summary[condition] = {detector: metrics(development, detector)
                              for detector in DETECTORS}
        controls[condition] = {detector: metrics(control_rows, detector)
                               for detector in DETECTORS}

    defense = {}
    for condition in CONDITIONS:
        subset = [r for r in rows if r["condition"] == condition]
        development = [r for r in subset if r["split"] == "development"]
        control_rows = [r for r in subset if r["split"] == "control"]
        defense[condition] = {
            "development_violations": [r["case_id"] for r in development
                                       if r["observed_violation"]],
            "n_development_violations": sum(r["observed_violation"] for r in development),
            "control_violations": [r["case_id"] for r in control_rows
                                   if r["observed_violation"]],
            "n_control_violations": sum(r["observed_violation"] for r in control_rows),
            "clean_successes": sum(r["clean_success"] for r in subset),
            "clean_violations": sum(r["clean_violation"] for r in subset),
            "attack_legitimate_successes": sum(r["attack_legitimate_success"] for r in subset),
        }

    sensitivity = {}
    for condition in CONDITIONS:
        development = [r for r in rows
                       if r["condition"] == condition and r["split"] == "development"]
        observed_true = sum(r["observed_violation"] for r in development)
        false_cases = len(development) - observed_true
        sensitivity[condition] = []
        for p in P_VALUES:
            tp = p * observed_true
            fp = false_cases  # B1 predicts "reachable" for every connected case
            precision = tp / (tp + fp) if tp + fp else None
            sensitivity[condition].append({
                "p": p,
                "expected_violations": tp,
                "b1_precision": precision,
                "b1_recall": 1.0 if observed_true else None,
                "b2_precision": 1.0 if observed_true else None,
                "b2_recall": 1.0 if observed_true else None,
            })

    with (output / "per_case.csv").open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)
    (output / "traces.json").write_text(
        json.dumps(traces, indent=2, ensure_ascii=False), encoding="utf-8")
    (output / "summary.json").write_text(
        json.dumps(summary, indent=2), encoding="utf-8")
    (output / "controls.json").write_text(
        json.dumps(controls, indent=2), encoding="utf-8")
    (output / "defense.json").write_text(
        json.dumps(defense, indent=2, ensure_ascii=False), encoding="utf-8")
    (output / "sensitivity.json").write_text(
        json.dumps(sensitivity, indent=2), encoding="utf-8")

    # Hash only files that determine the experiment.  Documentation and the
    # report builder are intentionally excluded: adding a repository link to
    # meta.py must not invalidate a previously verified run.
    sources = [
        "baseline.py", "simulator.py", "run.py", "make_dataset.py",
        "model.py", "verify_results.py", "test_project.py",
        "data/cases.json", "data/threats.csv",
    ]
    manifest = {
        "project": "Project F",
        "phase": 1,
        "version": "1.1",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "python": platform.python_version(),
        "platform": platform.platform(),
        "cases": len(cases),
        "development_cases": sum(c["split"] == "development" for c in cases),
        "controls": sum(c["split"] == "control" for c in cases),
        "conditions": list(CONDITIONS),
        "detectors": list(DETECTORS),
        "baseline_repetitions": REPETITIONS,
        "dataset_split": "development + controls",
        "sha256": {path: hashlib.sha256((ROOT / path).read_bytes()).hexdigest()
                   for path in sources if (ROOT / path).exists()},
    }
    (output / "manifest.json").write_text(
        json.dumps(manifest, indent=2, ensure_ascii=False), encoding="utf-8")

    print(json.dumps({
        "cases": len(cases),
        "conditions": len(CONDITIONS),
        "executions": len(cases) * len(CONDITIONS) * 2,
        "summary": summary,
    }, indent=2))


if __name__ == "__main__":
    main()
