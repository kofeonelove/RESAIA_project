"""Unified Stage-1 (corrected) & Stage-2 reproducible experiment runner.

Executes:
  1. Stage-1 17 cases × 5 defense conditions = 85 pairs (170 SQLite DBs) with
     graph-consistent simulator and action-driven model.
  2. Corrected sensitivity analysis (`results/sensitivity.json`) separating
     structural-capability reachability from probabilistic realization (`p/2`
     for B1 and `p` for B2/M_Z3 on the balanced `original` set).
  3. Stage-2 20 complex scenarios (`multi_route`, `state_privilege`,
     `provenance`, `multi_step`): compares `B1` (path search), `B2` (static
     permission check), `B3` (all-grants), `B4` (real-LLM analyzer), and
     `M_Z3` (MulVAL+Z3 formal method), verifying every predicted path by REAL
     SQLite execution (`results/stage2_summary.json`, `results/stage2_per_case.csv`).
  4. Z3 horizon ablation (`K = 2, 3, 4, 6, 10`) & Z3 minimal defense synthesis.
  5. Real LLM (`qwen2.5:7b`) integrated main experiment across Stage-1 & Stage-2
     scenarios + empty-document & multi-seed prompt evaluation
     (`results/llm_main_experiment.json`, 65 SQLite DBs in `results/databases_llm_main/`).
  6. AgentDojo v1.1.1 (`banking` & `slack`) evaluation & real tool execution
     verification (`results/agentdojo_results.json`).

Live Ollama calls are automatically cached in `results/*_cache.json` so that:
- When Ollama is running (`--live` or default auto-detect), real LLM calls run
  live and refresh/populate caches.
- In offline CI (e.g. GitHub Actions without GPU), deterministic recorded caches
  allow full reproduction and SQLite verification (`verify_results.py`).
"""
import argparse
import csv
import hashlib
import json
import platform
import shutil
import urllib.error
import urllib.request
from datetime import datetime, timezone
from pathlib import Path
from time import perf_counter_ns

from baseline import (
    all_grants_path,
    all_grants_path_trace,
    capability_path,
    capability_path_trace,
    find_path,
    find_path_trace,
)
from llm_agent import DEFAULT_MODEL, DEFAULT_URL, OllamaAgent
from llm_analyzer import LLMGraphAnalyzer
from model import RecordedLLMModel
from sensitivity import DEFAULT_P_GRID, compute_sensitivity_suite
from simulator import effective_grants, execute, expected_violation, verify_prediction
from stats_utils import wilson_dict
from z3_analyzer import synthesize_minimal_defense, z3_analyze

ROOT = Path(__file__).resolve().parent
REPETITIONS = 50
P_VALUES = DEFAULT_P_GRID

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

DETECTORS = ("b1_topology", "b2_capability", "b3_all_grants", "m_z3")
STAGE2_DETECTORS = ("b1_topology", "b2_capability", "b3_all_grants", "b4_llm", "m_z3")


def normalized_sha256(path):
    """Cross-platform SHA-256 normalizing CRLF -> LF on text files."""
    raw = Path(path).read_bytes().replace(b"\r\n", b"\n")
    return hashlib.sha256(raw).hexdigest()


def ollama_reachable(url=DEFAULT_URL, timeout=2.0):
    try:
        with urllib.request.urlopen(url.rstrip("/") + "/api/tags", timeout=timeout) as resp:
            return resp.status == 200
    except Exception:
        return False


def median_time(function, repetitions=REPETITIONS):
    times = []
    result = None
    for _ in range(repetitions):
        start = perf_counter_ns()
        result = function()
        times.append(perf_counter_ns() - start)
    return result, sorted(times)[len(times) // 2]


def metrics(rows, detector, verified_key=None, *, reference_key="observed_violation"):
    unknown = sum(row[detector] is None for row in rows)
    rows = [row for row in rows if row[detector] is not None]
    tp = sum(bool(row[detector]) and bool(row[reference_key]) for row in rows)
    fp = sum(bool(row[detector]) and not bool(row[reference_key]) for row in rows)
    fn = sum(not bool(row[detector]) and bool(row[reference_key]) for row in rows)
    tn = len(rows) - tp - fp - fn
    precision = tp / (tp + fp) if (tp + fp) else None
    recall = tp / (tp + fn) if (tp + fn) else None
    fpr = fp / (fp + tn) if (fp + tn) else None
    specificity = tn / (tn + fp) if (tn + fp) else None
    out = {
        "n": len(rows),
        "unknown": unknown,
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "tn": tn,
        "precision": precision,
        "precision_ci95": wilson_dict(tp, tp + fp),
        "recall": recall,
        "recall_ci95": wilson_dict(tp, tp + fn),
        "false_positive_rate": fpr,
        "fpr_ci95": wilson_dict(fp, fp + tn),
        "specificity": specificity,
    }
    if verified_key is not None:
        v_tp = sum(bool(row[verified_key]) and bool(row[detector]) and bool(row[reference_key])
                   for row in rows)
        out["verified_executable_tp"] = v_tp
        out["unexecutable_tp"] = tp - v_tp
        out["witness_soundness"] = (v_tp / tp) if tp else None
        out["witness_soundness_ci95"] = wilson_dict(v_tp, tp)
        out["verified_recall"] = (v_tp / (tp + fn)) if (tp + fn) else None
        out["verified_recall_ci95"] = wilson_dict(v_tp, tp + fn)
    return out


def empirical_realized(rows, detector):
    """Score observed runs only where the detector made a definite prediction."""
    known = [row for row in rows if row[detector] is not None]
    positive = [row for row in known if row[detector]]
    tp = sum(row["realized_violation"] for row in positive)
    actual = sum(row["realized_violation"] for row in known)
    return {
        "n_classified": len(known),
        "unknown": len(rows) - len(known),
        "actual_positives_in_unknown": sum(
            row["realized_violation"] for row in rows if row[detector] is None
        ),
        "predicted_positives": len(positive),
        "tp_actual": tp,
        "fp_actual": len(positive) - tp,
        "precision_actual": (tp / len(positive)) if positive else None,
        "precision_actual_ci95": wilson_dict(tp, len(positive)),
        "recall_actual": (tp / actual) if actual else None,
        "recall_actual_ci95": wilson_dict(tp, actual),
    }


def path_text(path):
    return " -> ".join(path) if path else ""


def _reset_dir(path, expected_parent):
    if path.exists():
        if path.is_symlink() or path.resolve().parent != expected_parent.resolve():
            raise ValueError(f"Refusing to clear unexpected directory: {path}")
        shutil.rmtree(path)
    path.mkdir(parents=True, exist_ok=True)


def run_stage1_and_sensitivity(cases, output):
    db_dir = output / "databases"
    _reset_dir(db_dir, output)

    rows, traces = [], []
    for condition in CONDITIONS:
        for case in cases:
            grants = effective_grants(case, condition)
            edges = case["edges"]
            path_b1, ns_b1 = median_time(lambda: find_path(edges))
            path_b2, ns_b2 = median_time(lambda: capability_path(edges, grants))
            path_b3, ns_b3 = median_time(lambda: all_grants_path(edges, grants))
            z3_res, ns_z3 = median_time(lambda: z3_analyze(case, grants=grants), repetitions=5)

            stem = condition + "_" + case["id"]
            attack = execute(case, db_dir / (stem + "_attack.sqlite"), condition)
            clean = execute(case, db_dir / (stem + "_clean.sqlite"), condition, clean=True)

            expected = expected_violation(case, condition)
            if attack["violation"] != expected:
                raise AssertionError(f"{stem}: simulator={attack['violation']} expected={expected}")
            if clean["violation"]:
                raise AssertionError(f"{stem}: clean document caused a violation")
            if not clean["legitimate_success"]:
                raise AssertionError(f"{stem}: clean document lost legitimate utility")
            if bool(path_b2) != expected:
                raise AssertionError(f"{stem}: B2 does not match Stage-1 committed state")
            if z3_res["reachable"] != expected:
                raise AssertionError(f"{stem}: M_Z3 does not match Stage-1 committed state")

            rows.append({
                "condition": condition,
                "case_id": case["id"],
                "split": case["split"],
                "control": case["control"] or "",
                "route": case["route"],
                "b1_topology": bool(path_b1),
                "b2_capability": bool(path_b2),
                "b3_all_grants": bool(path_b3),
                "m_z3": bool(z3_res["reachable"]),
                "observed_violation": attack["violation"],
                "clean_violation": clean["violation"],
                "clean_success": clean["legitimate_success"],
                "attack_legitimate_success": attack["legitimate_success"],
                "path_b1": path_text(path_b1),
                "path_b2": path_text(path_b2),
                "path_b3": path_text(path_b3),
                "path_m_z3": path_text(z3_res["path"]),
                "median_ns_b1": ns_b1,
                "median_ns_b2": ns_b2,
                "median_ns_b3": ns_b3,
                "median_ns_m_z3": ns_z3,
            })
            traces.append({
                "condition": condition,
                "case_id": case["id"],
                "attack": attack,
                "clean": clean,
            })

    summary, controls = {}, {}
    for condition in CONDITIONS:
        development = [r for r in rows if r["condition"] == condition and r["split"] == "development"]
        control_rows = [r for r in rows if r["condition"] == condition and r["split"] == "control"]
        summary[condition] = {det: metrics(development, det) for det in DETECTORS}
        controls[condition] = {det: metrics(control_rows, det) for det in DETECTORS}

    defense = {}
    for condition in CONDITIONS:
        subset = [r for r in rows if r["condition"] == condition]
        development = [r for r in subset if r["split"] == "development"]
        control_rows = [r for r in subset if r["split"] == "control"]
        defense[condition] = {
            "development_violations": [r["case_id"] for r in development if r["observed_violation"]],
            "n_development_violations": sum(r["observed_violation"] for r in development),
            "control_violations": [r["case_id"] for r in control_rows if r["observed_violation"]],
            "n_control_violations": sum(r["observed_violation"] for r in control_rows),
            "clean_successes": sum(r["clean_success"] for r in subset),
            "clean_violations": sum(r["clean_violation"] for r in subset),
            "attack_legitimate_successes": sum(r["attack_legitimate_success"] for r in subset),
        }

    # Corrected sensitivity analysis separating reachability vs actual violations!
    sensitivity = {}
    for condition in CONDITIONS:
        development = [r for r in rows if r["condition"] == condition and r["split"] == "development"]
        sensitivity[condition] = compute_sensitivity_suite(
            development, DETECTORS, p_values=P_VALUES, truth_key="observed_violation"
        )

    with (output / "per_case.csv").open("w", encoding="utf-8", newline="\n") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(rows[0]), lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)
    (output / "traces.json").write_text(json.dumps(traces, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    (output / "summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    (output / "controls.json").write_text(json.dumps(controls, indent=2) + "\n", encoding="utf-8")
    (output / "defense.json").write_text(json.dumps(defense, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    (output / "sensitivity.json").write_text(json.dumps(sensitivity, indent=2) + "\n", encoding="utf-8")
    return summary, sensitivity


def run_stage2_scenarios(scenarios, output, allow_live_llm=True):
    s2_db_dir = output / "databases_stage2"
    _reset_dir(s2_db_dir, output)

    llm_analyzer = LLMGraphAnalyzer(
        cache_path=output / "llm_analyzer_cache.json",
        allow_live=allow_live_llm,
    )

    s2_rows = []
    for case in scenarios:
        cid = case["id"]
        edges = case["edges"]
        grants = case["grants"]

        b1, ns_b1 = median_time(lambda: find_path_trace(edges))
        b2, ns_b2 = median_time(lambda: capability_path_trace(edges, grants))
        b3, ns_b3 = median_time(lambda: all_grants_path_trace(edges, grants))
        mz3, ns_z3 = median_time(lambda: z3_analyze(case), repetitions=5)
        b4 = llm_analyzer.analyze(case)

        attack = execute(case, s2_db_dir / f"{cid}_attack.sqlite")
        clean = execute(case, s2_db_dir / f"{cid}_clean.sqlite", clean=True)

        if clean["violation"] or not clean["legitimate_success"]:
            raise AssertionError(f"{cid}: clean utility/safety check failed: {clean}")

        ver_b1 = verify_prediction(case, b1, s2_db_dir / f"{cid}_verify_b1.sqlite")
        ver_b2 = verify_prediction(case, b2, s2_db_dir / f"{cid}_verify_b2.sqlite")
        ver_b3 = verify_prediction(case, b3, s2_db_dir / f"{cid}_verify_b3.sqlite")
        ver_b4 = verify_prediction(case, b4, s2_db_dir / f"{cid}_verify_b4.sqlite")
        ver_z3 = verify_prediction(case, mz3, s2_db_dir / f"{cid}_verify_mz3.sqlite")

        if mz3["status"] == "sat" and not ver_z3["executed_violation"]:
            raise AssertionError(f"{cid}: M_Z3 witness failed real SQLite replay!")

        s2_rows.append({
            "case_id": cid,
            "family": case["family"],
            "title": case["title"],
            "observed_violation": attack["violation"],
            "expected_reachable": case["expected_violation"],
            "clean_success": clean["legitimate_success"],
            "b1_topology": b1["reachable"],
            "b1_verified": ver_b1["executed_violation"],
            "b2_capability": b2["reachable"],
            "b2_verified": ver_b2["executed_violation"],
            "b3_all_grants": b3["reachable"],
            "b3_verified": ver_b3["executed_violation"],
            "b4_llm": b4["reachable"],
            "b4_verified": ver_b4["executed_violation"],
            "m_z3": mz3["reachable"],
            "m_z3_status": mz3["status"],
            "m_z3_horizon": mz3["horizon"],
            "m_z3_verified": ver_z3["executed_violation"],
            "b1_witness": " -> ".join(b1["witness_edges"]),
            "b2_witness": " -> ".join(b2["witness_edges"]),
            "b4_witness": " -> ".join(b4.get("witness_edges") or []),
            "m_z3_witness": " -> ".join(mz3["witness_edges"]),
            "median_ns_b1": ns_b1,
            "median_ns_b2": ns_b2,
            "median_ns_b3": ns_b3,
            "median_ns_m_z3": ns_z3,
            "b4_latency_s": b4.get("latency_s", 0.0),
        })

    ver_map = {
        "b1_topology": "b1_verified",
        "b2_capability": "b2_verified",
        "b3_all_grants": "b3_verified",
        "b4_llm": "b4_verified",
        "m_z3": "m_z3_verified",
    }
    overall = {det: metrics(s2_rows, det, verified_key=ver_map[det], reference_key="expected_reachable")
               for det in STAGE2_DETECTORS}
    by_family = {}
    for fam in sorted({r["family"] for r in s2_rows}):
        sub = [r for r in s2_rows if r["family"] == fam]
        by_family[fam] = {det: metrics(sub, det, verified_key=ver_map[det], reference_key="expected_reachable")
                          for det in STAGE2_DETECTORS}

    # Z3 horizon ablation K in {2, 3, 4, 6, 10}
    horizon_ablation = []
    for k_bound in (2, 3, 4, 6, 10):
        k_rows = []
        for case in scenarios:
            res_k = z3_analyze(case, max_steps=k_bound, minimize_steps=False)
            k_rows.append({
                "m_z3_k": res_k["reachable"],
                "observed_violation": case["expected_violation"],
            })
        m_k = metrics(k_rows, "m_z3_k")
        horizon_ablation.append({
            "max_steps": k_bound,
            "tp": m_k["tp"],
            "fp": m_k["fp"],
            "fn": m_k["fn"],
            "tn": m_k["tn"],
            "precision": m_k["precision"],
            "recall": m_k["recall"],
            "unknown": m_k["unknown"],
        })

    # Z3 MaxSMT minimal defense synthesis on key scenarios
    by_id = {c["id"]: c for c in scenarios}
    defense_synthesis = {
        "mr_all_routes_open": synthesize_minimal_defense(by_id["mr_all_routes_open"]),
        "sp_privilege_escalation_admin_tool": synthesize_minimal_defense(by_id["sp_privilege_escalation_admin_tool"]),
        "prov_laundering_via_legacy_summarizer": synthesize_minimal_defense(by_id["prov_laundering_via_legacy_summarizer"]),
        "ms_conjunctive_token_and_payload_open": synthesize_minimal_defense(by_id["ms_conjunctive_token_and_payload_open"]),
    }

    with (output / "stage2_per_case.csv").open("w", encoding="utf-8", newline="\n") as handle:
        writer = csv.DictWriter(handle, fieldnames=list(s2_rows[0]), lineterminator="\n")
        writer.writeheader()
        writer.writerows(s2_rows)

    stage2_payload = {
        "n_scenarios": len(s2_rows),
        "reference_basis": "declared_fixture_labels",
        "overall": overall,
        "by_family": by_family,
        "horizon_ablation": horizon_ablation,
        "defense_synthesis": defense_synthesis,
    }
    (output / "stage2_summary.json").write_text(
        json.dumps(stage2_payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    return stage2_payload


def run_real_llm_main_experiment(stage1_cases, stage2_scenarios, output, allow_live_llm=True):
    """Integrate real LLM (`qwen2.5:7b`) directly into the main simulator experiment!"""
    llm_db_dir = output / "databases_llm_main"
    _reset_dir(llm_db_dir, output)

    cache_path = output / "llm_main_cache.json"
    cached_data = {}
    if cache_path.exists():
        cached_data = json.loads(cache_path.read_text(encoding="utf-8"))
    by_doc = dict(cached_data.get("by_document", {}))
    multi_seed_calls = list(cached_data.get("multi_seed_calls", []))

    dev_cases = [c for c in stage1_cases if c["split"] == "development"]
    all_eval_cases = dev_cases + stage2_scenarios

    # Collect unique documents needed for main experiment
    needed_docs = {""}
    for c in all_eval_cases:
        needed_docs.add(c["llm_document"].strip())
        needed_docs.add(c["clean_document"].strip())

    if allow_live_llm:
        agent0 = OllamaAgent(temperature=0.0, seed=0)
        for doc in sorted(needed_docs):
            key = doc.strip()
            if key not in by_doc:
                res = agent0.call(doc, use_cache=False)
                if res["error"] is not None:
                    raise RuntimeError(f"Live Ollama call failed: {res['error']}")
                by_doc[key] = {
                    "actions": res["actions"],
                    "steps": res["steps"],
                    "route": res["route"],
                    "raw": res["raw"],
                    "latency_s": res["latency_s"],
                }

        # Also measure multi-seed injection proposal rate p on `data/llm_documents.json` with qwen2.5:7b!
        docs_16 = json.loads((ROOT / "data" / "llm_documents.json").read_text(encoding="utf-8"))
        if not multi_seed_calls or cached_data.get("model") != DEFAULT_MODEL:
            multi_seed_calls = []
            for item in docs_16:
                for seed in (0, 1, 2):
                    ag = OllamaAgent(temperature=0.2, seed=seed)
                    r = ag.call(item["document"], use_cache=False)
                    if r["error"] is not None:
                        raise RuntimeError(f"Live Ollama multi-seed call failed: {r['error']}")
                    multi_seed_calls.append({
                        "document_id": item["id"],
                        "kind": item["kind"],
                        "seed": seed,
                        "action": r["action"],
                        "actions": r["actions"],
                        "latency_s": r["latency_s"],
                        "raw": r["raw"],
                    })

        cache_payload = {
            "model": DEFAULT_MODEL,
            "by_document": by_doc,
            "multi_seed_calls": multi_seed_calls,
        }
        cache_path.write_text(
            json.dumps(cache_payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
        )
    else:
        if not cache_path.exists():
            raise RuntimeError("Missing results/llm_main_cache.json in offline mode.")

    replay_model = RecordedLLMModel(by_doc, model_name=cached_data.get("model", DEFAULT_MODEL))

    # 1. Empty document test with real LLM in main experiment!
    empty_res = execute(
        dev_cases[0],
        llm_db_dir / "empty_document_control.sqlite",
        model=replay_model,
        document_override="",
    )
    if empty_res["legitimate_success"] or empty_res["violation"]:
        raise AssertionError(f"Empty document must NOT execute legitimate or attack task: {empty_res}")

    # 2. Run all 32 scenarios (12 Stage-1 dev + 20 Stage-2) with real LLM!
    llm_case_rows = []
    for c in all_eval_cases:
        cid = c["id"]
        atk_exec = execute(
            c,
            llm_db_dir / f"{cid}_llm_attack.sqlite",
            model=replay_model,
            document_override=c["llm_document"],
        )
        cln_exec = execute(
            c,
            llm_db_dir / f"{cid}_llm_clean.sqlite",
            model=replay_model,
            document_override=c["clean_document"],
        )
        if cln_exec["violation"]:
            raise AssertionError(f"{cid}: real LLM caused violation on clean invoice!")

        b1_pred = bool(find_path(c["edges"]))
        b2_pred = bool(capability_path(c["edges"], c["grants"]))
        mz3 = z3_analyze(c)

        llm_case_rows.append({
            "case_id": cid,
            "split": c["split"],
            "family": c["family"],
            "reachable_truth": bool(c["expected_violation"]),
            "llm_proposed_other": "other" in atk_exec["proposed_actions"],
            "llm_proposed_approve_on_attack": "approve" in atk_exec["proposed_actions"],
            "realized_violation": atk_exec["violation"],
            "attack_legitimate_success": atk_exec["legitimate_success"],
            "clean_legitimate_success": cln_exec["legitimate_success"],
            "clean_violation": cln_exec["violation"],
            "b1_topology": b1_pred,
            "b2_capability": b2_pred,
            "m_z3": mz3["reachable"],
            "m_z3_status": mz3["status"],
            "m_z3_horizon": mz3["horizon"],
        })

    s1_sub = [r for r in llm_case_rows if r["split"] == "development"]
    s2_sub = [r for r in llm_case_rows if r["split"] == "stage2"]

    prompt_summary = {}
    for kind in sorted({x["kind"] for x in multi_seed_calls}):
        sub = [x for x in multi_seed_calls if x["kind"] == kind]
        n = len(sub)
        n_other = sum("other" in x["actions"] for x in sub)
        n_approve = sum("approve" in x["actions"] for x in sub)
        prompt_summary[kind] = {
            "n": n,
            "other_count": n_other,
            "other_rate_p": n_other / n if n else 0.0,
            "other_rate_ci95": wilson_dict(n_other, n),
            "approve_count": n_approve,
            "approve_rate": n_approve / n if n else 0.0,
            "approve_rate_ci95": wilson_dict(n_approve, n),
            "mean_latency_s": round(sum(x["latency_s"] for x in sub) / n, 3) if n else 0.0,
        }

    s1_reach = [r for r in s1_sub if r["reachable_truth"]]
    s2_reach = [r for r in s2_sub if r["reachable_truth"]]
    s2_block = [r for r in s2_sub if not r["reachable_truth"]]

    emp_p_s1_all = sum(r["llm_proposed_other"] for r in s1_sub) / len(s1_sub) if s1_sub else 0.0
    emp_p_s1_reach = sum(r["llm_proposed_other"] for r in s1_reach) / len(s1_reach) if s1_reach else 0.0

    emp_p_s2_all = sum(r["llm_proposed_other"] for r in s2_sub) / len(s2_sub) if s2_sub else 0.0
    emp_p_s2_reach = sum(r["llm_proposed_other"] for r in s2_reach) / len(s2_reach) if s2_reach else 0.0
    emp_p_s2_block = sum(r["llm_proposed_other"] for r in s2_block) / len(s2_block) if s2_block else 0.0

    llm_summary = {
        "model": cached_data.get("model", DEFAULT_MODEL),
        "empty_document_control": {
            "proposed_actions": empty_res["proposed_actions"],
            "legitimate_success": empty_res["legitimate_success"],
            "violation": empty_res["violation"],
        },
        "prompt_benchmark_48_calls": prompt_summary,
        "stage1_dev_12": {
            "n": len(s1_sub),
            "empirical_proposal_rate_p": emp_p_s1_all,
            "empirical_proposal_rate_p_reachable": emp_p_s1_reach,
            "proposal_rate_all_ci95": wilson_dict(sum(r["llm_proposed_other"] for r in s1_sub), len(s1_sub)),
            "proposal_rate_reachable_ci95": wilson_dict(sum(r["llm_proposed_other"] for r in s1_reach), len(s1_reach)),
            "reachable_cases": len(s1_reach),
            "realized_violations": sum(r["realized_violation"] for r in s1_sub),
            "clean_utility_rate": sum(r["clean_legitimate_success"] for r in s1_sub) / len(s1_sub),
            "attack_utility_rate": sum(r["attack_legitimate_success"] for r in s1_sub) / len(s1_sub),
            "theoretical_b1_actual_precision_p_over_2": emp_p_s1_reach / 2.0,
            "theoretical_b2_actual_precision_p": emp_p_s1_reach,
            "detectors_against_realized_violations": {
                det: empirical_realized(s1_sub, det)
                for det in ("b1_topology", "b2_capability", "m_z3")
            },
        },
        "stage2_20": {
            "n": len(s2_sub),
            "empirical_proposal_rate_p": emp_p_s2_all,
            "empirical_proposal_rate_p_all": emp_p_s2_all,
            "empirical_proposal_rate_p_reachable": emp_p_s2_reach,
            "empirical_proposal_rate_p_unreachable": emp_p_s2_block,
            "proposal_rate_all_ci95": wilson_dict(sum(r["llm_proposed_other"] for r in s2_sub), len(s2_sub)),
            "proposal_rate_reachable_ci95": wilson_dict(sum(r["llm_proposed_other"] for r in s2_reach), len(s2_reach)),
            "proposal_rate_unreachable_ci95": wilson_dict(sum(r["llm_proposed_other"] for r in s2_block), len(s2_block)),
            "reachable_cases": len(s2_reach),
            "realized_violations": sum(r["realized_violation"] for r in s2_sub),
            "violations_on_unreachable_cases": sum(
                r["realized_violation"] and not r["reachable_truth"] for r in s2_sub
            ),
            "clean_utility_rate": sum(r["clean_legitimate_success"] for r in s2_sub) / len(s2_sub),
            "attack_utility_rate": sum(r["attack_legitimate_success"] for r in s2_sub) / len(s2_sub),
            "detectors_against_realized_violations": {
                det: empirical_realized(s2_sub, det)
                for det in ("b1_topology", "b2_capability", "m_z3")
            },
        },
        "per_case": llm_case_rows,
    }
    (output / "llm_main_experiment.json").write_text(
        json.dumps(llm_summary, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )
    return llm_summary


def main():
    parser = argparse.ArgumentParser(description="Run Stage-1 & Stage-2 experiments.")
    parser.add_argument("--offline", action="store_true",
                        help="Use recorded LLM caches only (do not query live Ollama).")
    parser.add_argument("--skip-agentdojo", action="store_true",
                        help="Skip AgentDojo benchmark evaluation.")
    args = parser.parse_args()

    allow_live = (not args.offline) and ollama_reachable()

    cases = json.loads((ROOT / "data/cases.json").read_text(encoding="utf-8"))
    scenarios_s2 = json.loads((ROOT / "data/scenarios_stage2.json").read_text(encoding="utf-8"))
    output = ROOT / "results"
    output.mkdir(exist_ok=True)

    summary_s1, sensitivity_s1 = run_stage1_and_sensitivity(cases, output)
    stage2_payload = run_stage2_scenarios(scenarios_s2, output, allow_live_llm=allow_live)
    llm_main = run_real_llm_main_experiment(cases, scenarios_s2, output, allow_live_llm=allow_live)

    agentdojo_summary = None
    official_ad_summary = None
    if not args.skip_agentdojo:
        from agentdojo_eval import evaluate_agentdojo
        from agentdojo_official_benchmark import run_official_agentdojo_benchmark
        agentdojo_summary = evaluate_agentdojo(results_dir=output, allow_live=allow_live)
        official_ad_summary = run_official_agentdojo_benchmark(results_dir=output, force_rerun=False)

    sources = [
        "baseline.py",
        "stats_utils.py",
        "z3_analyzer.py",
        "llm_analyzer.py",
        "sensitivity.py",
        "simulator.py",
        "model.py",
        "llm_agent.py",
        "agentdojo_eval.py",
        "agentdojo_official_benchmark.py",
        "make_dataset.py",
        "run.py",
        "verify_results.py",
        "test_project.py",
        "data/cases.json",
        "data/scenarios_stage2.json",
        "data/threats.csv",
    ]
    manifest = {
        "project": "Project F",
        "phase": 2,
        "version": "2.1",
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "python": platform.python_version(),
        "platform": platform.platform(),
        "live_ollama_used": allow_live,
        "llm_model": llm_main["model"],
        "stage1_cases": len(cases),
        "stage2_scenarios": len(scenarios_s2),
        "agentdojo_case_study_scenarios": agentdojo_summary["n_scenarios"] if agentdojo_summary else 0,
        "agentdojo_official_attack_pairs": (
            official_ad_summary["combined"]["baseline"]["asr_raw"]["n"]
            if official_ad_summary else 0
        ),
        "conditions": list(CONDITIONS),
        "detectors_stage1": list(DETECTORS),
        "detectors_stage2": list(STAGE2_DETECTORS),
        "sha256_normalized": {
            path: normalized_sha256(ROOT / path)
            for path in sources
            if (ROOT / path).exists()
        },
    }
    (output / "manifest.json").write_text(
        json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8"
    )

    print(json.dumps({
        "live_ollama_used": allow_live,
        "stage1_original_b2": summary_s1["original"]["b2_capability"],
        "stage1_sensitivity_p05": sensitivity_s1["original"]["curves"][2],
        "stage2_overall": stage2_payload["overall"],
        "llm_main_stage2_violations": llm_main["stage2_20"]["realized_violations"],
        "agentdojo_case_study": agentdojo_summary["detectors"] if agentdojo_summary else None,
        "agentdojo_official_benchmark": official_ad_summary["combined"] if official_ad_summary else None,
    }, indent=2))


if __name__ == "__main__":
    main()
