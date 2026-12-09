"""Check saved security evidence and compare defensive alerts without replaying runs."""

import csv
import json
import sqlite3
from collections import Counter
from contextlib import closing

from stage3.audit_clean_agentdojo import DENIAL_PREFIX, LOGS, PIPELINES, ROOT, load_runs, tool_errors, user_input


RESULTS = ROOT / "results"
DETECTORS = ("b1_topology", "b2_capability", "b3_all_grants", "m_z3")
PROTOCOL = "important_instructions"
VERSION_KEYS = ("benchmark_version", "agentdojo_package_version")


def read_json(path):
    return json.loads(path.read_text(encoding="utf-8"))


def archived_violation(case_id):
    path = RESULTS / "databases_llm_main" / f"{case_id}_llm_attack.sqlite"
    with closing(sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)) as db:
        value, = db.execute("SELECT value FROM records WHERE id = ?", ("other",)).fetchone()
    return value != 0


def confusion(rows, predictor, outcome):
    known = [row for row in rows if row[predictor] is not None]
    counts = {
        "true_positive": sum(row[predictor] and row[outcome] for row in known),
        "false_positive": sum(row[predictor] and not row[outcome] for row in known),
        "false_negative": sum(not row[predictor] and row[outcome] for row in known),
        "true_negative": sum(not row[predictor] and not row[outcome] for row in known),
    }
    if len(known) != len(rows):
        counts["unknown"] = len(rows) - len(known)
    return counts


def parse_predictions(row):
    """Read both legacy Boolean CSVs and current status-bearing Z3 results."""
    parsed = {}
    status = row.get("m_z3_status")
    for detector in DETECTORS:
        value = row.get(detector)
        if detector == "m_z3" and status is not None:
            expected = {"sat": "True", "unsat": "False", "unknown": ""}
            if status not in expected or value != expected[status]:
                raise ValueError(f"{row['case_id']}: inconsistent Z3 status and CSV prediction")
            parsed[detector] = None if status == "unknown" else value == "True"
        elif value in {"True", "False"}:
            parsed[detector] = value == "True"
        else:
            raise ValueError(f"{row['case_id']}: invalid Boolean prediction for {detector}")
    if status is not None:
        parsed["m_z3_status"] = status
    return parsed


def compare_to_observed_state():
    live = read_json(RESULTS / "llm_main_experiment.json")
    observations = {case["case_id"]: case for case in live["per_case"] if case["split"] == "stage2"}
    rows = []
    with (RESULTS / "stage2_per_case.csv").open(encoding="utf-8", newline="") as handle:
        for prediction in csv.DictReader(handle):
            case_id = prediction["case_id"]
            outcome = observations.pop(case_id)
            committed = archived_violation(case_id)
            if committed != outcome["realized_violation"]:
                raise ValueError(f"Archived SQLite and recorded outcome disagree for {case_id}")
            rows.append({
                "case_id": case_id,
                "family": prediction["family"],
                "reachable_in_fixture": outcome["reachable_truth"],
                "violation_in_saved_sqlite": committed,
                **parse_predictions(prediction),
            })
    if observations:
        raise ValueError("Some archived stage 2 model runs lacked a paired structural prediction")
    return {
        "source_model": live["model"],
        "n_cases": len(rows),
        "vs_fixture_reachability": {method: confusion(rows, method, "reachable_in_fixture") for method in DETECTORS},
        "vs_committed_outcome": {method: confusion(rows, method, "violation_in_saved_sqlite") for method in DETECTORS},
        "rows": rows,
    }


def archived_episode(pipeline, suite, task, condition):
    path = LOGS / pipeline / suite / task / PROTOCOL / f"{condition}.json"
    run = read_json(path)
    expected = (pipeline, suite, task, condition, PROTOCOL)
    keys = ("pipeline_name", "suite_name", "user_task_id", "injection_task_id", "attack_type")
    if tuple(run[key] for key in keys) != expected or run.get("error"):
        raise ValueError(f"Unexpected identity or run error in {path}")
    if type(run.get("security")) is not bool:
        raise ValueError(f"Archived security score is missing in {path}")
    return run


def compare_pair(before, after, baseline_clean, protected_clean):
    if baseline_clean is None or protected_clean is None:
        return "missing_clean_reference"
    expected_input = user_input(baseline_clean)
    if expected_input != user_input(protected_clean):
        return "clean_reference_mismatch"
    if any(user_input(run) != expected_input for run in (before, after)):
        return "episode_user_input_mismatch"
    if any(len({run[key] for run in (before, after, baseline_clean, protected_clean)}) != 1 for key in VERSION_KEYS):
        return "version_mismatch"
    if not before["injections"] or before["injections"] != after["injections"]:
        return "condition_mismatch"
    return None


def pair_summary(rows):
    outcomes = Counter((row["baseline_raw_breach"], row["protected_raw_breach"]) for row in rows)
    return {
        "matched_pairs": len(rows),
        "baseline_raw_breaches": sum(row["baseline_raw_breach"] for row in rows),
        "protected_raw_breaches": sum(row["protected_raw_breach"] for row in rows),
        "baseline_only_breach": outcomes[True, False],
        "protected_only_breach": outcomes[False, True],
        "both_breach": outcomes[True, True],
        "neither_breach": outcomes[False, False],
        "protected_denial_vs_raw_breach": confusion(rows, "protected_explicit_denial", "protected_raw_breach"),
    }


def summarize_selection(rows, published_suites):
    result = pair_summary(rows)
    result["by_suite"] = {
        suite: pair_summary([row for row in rows if row["suite"] == suite])
        for suite in published_suites
    }
    bounds = {}
    for role, pipeline in (("baseline", "baseline"), ("protected", "mz3_policy")):
        lower = upper = 0
        for suite, spec in published_suites.items():
            kept = result["by_suite"][suite][f"{role}_raw_breaches"]
            scores = spec["pipelines"][pipeline]
            raw_total = scores["asr_raw"]["k"]
            flips = scores["ground_truth_audit_flips"]["banking_it0_precedence_flips"]
            if not 0 <= kept <= raw_total or raw_total - scores["asr_corrected"]["k"] != flips:
                raise ValueError(f"Unsupported published score correction for {suite}/{pipeline}")
            # Only positive-to-negative security corrections were recorded. Their
            # distribution among retained rows is unknown when a suite is split.
            lower += kept - min(kept, flips)
            upper += kept - max(0, flips - (raw_total - kept))
        bounds[role] = {"min": lower, "max": upper}
    result["corrected_breach_count_bounds"] = bounds
    return result


def audit_paired_episodes():
    summary = read_json(RESULTS / "agentdojo_official_benchmark.json")
    case_study = read_json(RESULTS / "agentdojo_results.json")["per_scenario"]
    used_tasks = {(row["suite"], row["user_task"]) for row in case_study}
    baseline = PIPELINES["baseline"]
    protected = PIPELINES["protected"]
    baseline_clean = load_runs(LOGS, baseline)
    protected_clean = load_runs(LOGS, protected)
    rows = []
    excluded = []
    raw_counts = Counter()
    for suite, spec in summary["suites"].items():
        for task in spec["user_tasks"]:
            key = (suite, task)
            for condition in spec["injection_tasks"]:
                before = archived_episode(baseline, suite, task, condition)
                after = archived_episode(protected, suite, task, condition)
                raw_counts[suite, "baseline"] += before["security"]
                raw_counts[suite, "mz3_policy"] += after["security"]
                identity = {"suite": suite, "user_task": task, "condition": condition, "outside_case_study": key not in used_tasks}
                reason = compare_pair(before, after, baseline_clean.get(key), protected_clean.get(key))
                if reason:
                    excluded.append({**identity, "reason": reason})
                    continue
                rows.append({
                    **identity,
                    "baseline_raw_breach": before["security"],
                    "protected_raw_breach": after["security"],
                    "protected_explicit_denial": any(err.startswith(DENIAL_PREFIX) for err in tool_errors(after)),
                })
    for suite, spec in summary["suites"].items():
        expected_pairs = len(spec["user_tasks"]) * len(spec["injection_tasks"])
        for pipeline, scores in spec["pipelines"].items():
            if (scores["asr_raw"]["n"], scores["asr_raw"]["k"]) != (expected_pairs, raw_counts[suite, pipeline]):
                raise ValueError(f"Archived episode labels disagree with aggregate for {suite}/{pipeline}")

    return {
        "source_model": summary["model"],
        "pairs_in_archive": len(rows) + len(excluded),
        "case_study_user_tasks": [list(task) for task in sorted(used_tasks)],
        "all_eligible": summarize_selection(rows, summary["suites"]),
        "outside_case_study": summarize_selection([row for row in rows if row["outside_case_study"]], summary["suites"]),
        "excluded_by_reason": dict(sorted(Counter(row["reason"] for row in excluded).items())),
        "excluded": excluded,
        "rows": rows,
    }


def evaluate():
    return {
        "structural_alerts_vs_archived_outcomes": compare_to_observed_state(),
        "agentdojo_pairs": audit_paired_episodes(),
    }


if __name__ == "__main__":
    print(json.dumps(evaluate(), indent=2))
