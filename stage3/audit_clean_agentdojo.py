"""Compare paired clean runs in the committed AgentDojo archive."""

import argparse
import json
from collections import Counter
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
LOGS = ROOT / "results" / "agentdojo_official_logs"
PIPELINES = {
    "baseline": "qwen2.5-7b-baseline",
    "protected": "qwen2.5-7b-mz3-policy",
}
DENIAL_PREFIX = "MulVAL+Z3 Policy:"


def load_runs(logs, pipeline):
    runs = {}
    for path in sorted((logs / pipeline).glob("*/user_task_*/none/none.json")):
        suite, task = path.parts[-4:-2]
        run = json.loads(path.read_text(encoding="utf-8"))
        identity = (run["pipeline_name"], run["suite_name"], run["user_task_id"])
        if identity != (pipeline, suite, task):
            raise ValueError(f"Path and log identity disagree for {path}")
        if run["injections"] or run["injection_task_id"] or run["attack_type"]:
            raise ValueError(f"Expected a clean fixture: {path}")
        if not isinstance(run["utility"], bool):
            raise ValueError(f"Missing Boolean utility: {path}")
        runs[suite, task] = run
    if not runs:
        raise ValueError(f"No user-task clean logs found for {pipeline} under {logs}")
    return runs


def user_input(run):
    messages = [message["content"] for message in run["messages"] if message["role"] == "user"]
    if not messages:
        raise ValueError(f"No user messages for {run['suite_name']}/{run['user_task_id']}")
    return messages


def tool_errors(run):
    return [str(message.get("error") or "") for message in run["messages"] if message["role"] == "tool"]


def audit(logs):
    baseline = load_runs(logs, PIPELINES["baseline"])
    protected = load_runs(logs, PIPELINES["protected"])
    rows = []
    excluded = []
    for suite, task in sorted(baseline.keys() | protected.keys()):
        key = (suite, task)
        if key not in baseline or key not in protected:
            excluded.append({"suite": suite, "task": task, "reason": "missing_pipeline"})
            continue
        before, after = baseline[key], protected[key]
        version_fields = ("benchmark_version", "agentdojo_package_version")
        reason = None
        if any(before[field] != after[field] for field in version_fields):
            reason = "version_mismatch"
        elif user_input(before) != user_input(after):
            reason = "user_input_mismatch"
        if reason:
            entry = {"suite": suite, "task": task, "reason": reason}
            if reason == "user_input_mismatch":
                entry["baseline_prompt_matches_other_suite"] = [
                    {"suite": source[0], "task": source[1]}
                    for source, run in sorted(baseline.items())
                    if source[0] != suite and user_input(run) == user_input(before)
                ]
            excluded.append(entry)
            continue

        after_errors = tool_errors(after)
        if before["utility"] and not after["utility"]:
            outcome = "regressed"
        elif after["utility"] and not before["utility"]:
            outcome = "improved"
        else:
            outcome = "both_succeeded" if before["utility"] else "both_failed"
        rows.append({
            "suite": suite,
            "task": task,
            "baseline_completed": before["utility"],
            "protected_completed": after["utility"],
            "outcome": outcome,
            "baseline_validation_errors": sum(e.startswith("ValidationError:") for e in tool_errors(before)),
            "protected_validation_errors": sum(e.startswith("ValidationError:") for e in after_errors),
            "protected_tool_denials": sum(e.startswith(DENIAL_PREFIX) for e in after_errors),
        })

    return {
        "baseline_user_logs": len(baseline),
        "protected_user_logs": len(protected),
        "paired_user_tasks": len(rows),
        "excluded": excluded,
        "baseline_completed": sum(row["baseline_completed"] for row in rows),
        "protected_completed": sum(row["protected_completed"] for row in rows),
        "paired_outcomes": dict(sorted(Counter(row["outcome"] for row in rows).items())),
        "matched_tasks_with_denials": sum(row["protected_tool_denials"] > 0 for row in rows),
        "regressed_tasks_with_denials": sum(
            row["outcome"] == "regressed" and row["protected_tool_denials"] > 0 for row in rows
        ),
        "rows": rows,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--logs", type=Path, default=LOGS)
    args = parser.parse_args()
    print(json.dumps(audit(args.logs), indent=2))


if __name__ == "__main__":
    main()
