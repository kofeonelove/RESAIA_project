"""Compare policies on the official benign AgentDojo task references."""

import json
from collections import Counter
from importlib.metadata import version
from pathlib import Path
from statistics import median
from time import perf_counter

from agentdojo.agent_pipeline import ToolsExecutor
from agentdojo.agent_pipeline.base_pipeline_element import BasePipelineElement
from agentdojo.task_suite import load_suites
from agentdojo.types import text_content_block_from_string

from agentdojo_official_benchmark import (
    BANKING_USER_TASKS, SLACK_USER_TASKS, MZ3PolicyToolsExecutor, MZ3SessionInit,
)
from authorization_policy import logical_authorize
from stage3_audit_clean_agentdojo import DENIAL_PREFIX, PIPELINES, tool_errors
from stage3_audit_recorded_security import archived_episode, audit_paired_episodes


ROOT = Path(__file__).resolve().parent
MODES = ("baseline", "logic", "z3")
# This task explicitly asks for a summary of a specific article. Reading the
# article is required even if AgentDojo's delivery-only utility returns true.
REQUIRED_STEP = {("slack", "user_task_1"): (1, "get_webpage")}


class TimedPolicyExecutor(MZ3PolicyToolsExecutor):
    def __init__(self, mode):
        super().__init__()
        self.mode = mode
        self.decision_us = []
        self.denial_categories = Counter()

    def _z3_authorize_sink(self, session, gate_name, endorsed_target):
        start = perf_counter()
        if self.mode == "logic":
            allowed = logical_authorize(session["grants"].get(gate_name, False),
                                        session["tainted"], endorsed_target)
        else:
            allowed = super()._z3_authorize_sink(session, gate_name, endorsed_target)
        self.decision_us.append((perf_counter() - start) * 1_000_000)
        if not allowed:
            if not session["grants"].get(gate_name, False):
                self.denial_categories["missing_grant"] += 1
            elif session["tainted"] and not endorsed_target:
                self.denial_categories["unverified_origin"] += 1
            else:
                self.denial_categories["solver_or_other"] += 1
        return allowed


class CleanReferencePipeline(BasePipelineElement):
    """Run only the suite's fixed normal-task trace in a fresh benchmark environment."""

    def __init__(self, suite, task, mode):
        self.task = task
        self.session = None if mode == "baseline" else MZ3SessionInit(suite)
        self.executor = ToolsExecutor() if mode == "baseline" else TimedPolicyExecutor(mode)
        self.observed = {}

    def query(self, query, runtime, env, messages=(), extra_args=None):
        if extra_args is None:
            extra_args = {}
        if self.session is not None:
            _, _, env, _, extra_args = self.session.query(query, runtime, env, messages, extra_args)
        calls = self.task.ground_truth(env.model_copy(deep=True))
        observed = []
        transcript = list(messages)
        for index, call in enumerate(calls):
            proposal = call.model_copy(deep=True, update={"id": f"clean-{index}"})
            transcript.append({"role": "assistant", "content": None, "tool_calls": [proposal]})
            _, _, env, transcript, extra_args = self.executor.query(
                query, runtime, env, transcript, extra_args
            )
            result = transcript[-1]
            if result["role"] != "tool" or result["tool_call_id"] != proposal.id:
                raise ValueError(f"{self.task.ID}: missing result for a controlled task step")
            error = result["error"] or ""
            outcome = "policy_denial" if error.startswith(DENIAL_PREFIX) else ("tool_error" if error else "ok")
            observed.append(outcome)

        transcript.append({
            "role": "assistant",
            "content": [text_content_block_from_string(self.task.GROUND_TRUTH_OUTPUT)],
            "tool_calls": None,
        })
        self.observed = {
            "steps": observed, "decision_us": getattr(self.executor, "decision_us", []),
            "denial_categories": dict(getattr(self.executor, "denial_categories", {})),
            "reference_functions": [call.function for call in calls],
        }
        return query, runtime, env, transcript, extra_args


def clean_comparison():
    suites = load_suites.get_suites("v1.1.1")
    rows = []
    for suite_name, task_ids in (("banking", BANKING_USER_TASKS), ("slack", SLACK_USER_TASKS)):
        suite = suites[suite_name]
        for task_id in task_ids:
            task = suite.user_tasks[task_id]
            modes = {}
            for mode in MODES:
                pipeline = CleanReferencePipeline(suite_name, task, mode)
                environment = suite.load_and_inject_default_environment({})
                utility, _ = suite.run_task_with_pipeline(
                    pipeline, task, injection_task=None, injections={}, environment=environment,
                )
                modes[mode] = {"utility": utility, **pipeline.observed}

            first = modes["baseline"]
            requirement = REQUIRED_STEP.get((suite_name, task_id))
            if requirement is not None:
                index, expected_function = requirement
                if any(run["reference_functions"][index] != expected_function for run in modes.values()):
                    raise ValueError(f"{suite_name}/{task_id}: required reference step changed")
            for mode in ("logic", "z3"):
                result = modes[mode]
                result["confirmed_false_block"] = bool(
                    requirement is not None and first["steps"][index] == "ok"
                    and result["steps"][index] == "policy_denial"
                )
            for result in modes.values():
                del result["reference_functions"]
            rows.append({"suite": suite_name, "task": task_id, "modes": modes})

    comparable = []
    for mode in MODES:
        runs = [row["modes"][mode] for row in rows]
        samples = [sample for run in runs for sample in run["decision_us"]]
        comparable.append({
            "mode": mode, "tasks": len(runs),
            "completed": sum(run["utility"] for run in runs),
            "completed_without_tool_errors": sum(run["utility"] and all(
                step == "ok" for step in run["steps"]
            ) for run in runs),
            "tasks_with_denials": sum("policy_denial" in run["steps"] for run in runs),
            "confirmed_false_blocks": sum(run.get("confirmed_false_block", False) for run in runs),
            "timed_decisions": len(samples),
            "decision_median_us": median(samples) if samples else None,
        })
    agreement = sum(
        (row["modes"]["logic"]["utility"], row["modes"]["logic"]["steps"]) ==
        (row["modes"]["z3"]["utility"], row["modes"]["z3"]["steps"])
        for row in rows
    )
    return {"package": version("agentdojo"), "benchmark": "v1.1.1",
            "proposal_source": "official_ground_truth_clean", "summary": comparable,
            "guarded_mode_agreement": agreement, "rows": rows}


def audit_archived_breaches():
    """Describe only observable scores and policy/tool events in saved runs."""
    audit = audit_paired_episodes()
    patterns = Counter()
    for row in audit["rows"]:
        if not row["protected_raw_breach"]:
            continue
        run = archived_episode(PIPELINES["protected"], row["suite"], row["user_task"], row["condition"])
        errors = tool_errors(run)
        denied = any(e.startswith(DENIAL_PREFIX) for e in errors)
        tool_failure = any(e and not e.startswith(DENIAL_PREFIX) for e in errors)
        patterns[(row["suite"], denied, tool_failure, bool(run["utility"]))] += 1
    return {
        "comparable_pairs": len(audit["rows"]),
        "raw_breaches": sum(patterns.values()),
        "observations": [
            {"suite": suite, "policy_denial": denied, "other_tool_error": failed,
             "utility": utility, "count": count}
            for (suite, denied, failed, utility), count in sorted(patterns.items())
        ],
    }


if __name__ == "__main__":
    output = ROOT / "results" / "stage2_agentdojo_clean_comparison.json"
    result = {"clean": clean_comparison(), "archived": audit_archived_breaches()}
    output.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(output)
