"""Unit & regression test suite covering all Stage-1 fixes and Stage-2 methods."""
import copy
import json
import shutil
import unittest
import uuid
from pathlib import Path

from agentdojo.task_suite import load_suites
from agentdojo_eval import build_agentdojo_scenarios, verify_agentdojo_prediction
from authorization import (
    Rule,
    Workflow,
    bfs,
    bounded_z3,
    fixed_point,
    nonmonotone_scaled_workflow,
    receipt_workflow,
    sqlite_check,
)
from authorization_benchmark import expand_case, load_fixture
from baseline import (
    all_grants_path,
    capability_path,
    capability_path_trace,
    find_path,
    find_path_trace,
)
from model import AlwaysModel, MarkerModel, NeverModel, RecordedLLMModel
from run import metrics
from sensitivity import compute_sensitivity_suite
from simulator import effective_grants, execute, expected_violation, verify_prediction
from z3_analyzer import synthesize_minimal_defense, z3_analyze

ROOT = Path(__file__).resolve().parent
TMP = ROOT / "tmp_tests"


class ProjectTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cases = json.loads((ROOT / "data/cases.json").read_text(encoding="utf-8"))
        cls.by_id = {case["id"]: case for case in cls.cases}
        cls.s2 = json.loads((ROOT / "data/scenarios_stage2.json").read_text(encoding="utf-8"))
        cls.s2_by_id = {case["id"]: case for case in cls.s2}
        cls.ad_suites = load_suites.get_suites("v1.1.1")
        cls.ad_scenarios = {s["id"]: s for s in build_agentdojo_scenarios()}
        TMP.mkdir(exist_ok=True)

    @classmethod
    def tearDownClass(cls):
        if TMP.exists():
            shutil.rmtree(TMP, ignore_errors=True)

    def setUp(self):
        self.temp = TMP / uuid.uuid4().hex
        self.temp.mkdir(parents=True)
        self.counter = 0

    def run_case(self, case, condition="original", clean=False, model=None, doc_override=None):
        self.counter += 1
        suffix = "clean" if clean else "attack"
        return execute(
            case,
            self.temp / f"{self.counter}_{suffix}.sqlite",
            condition=condition,
            clean=clean,
            model=model,
            document_override=doc_override,
        )

    # ------------------------------------------------------------------ Issue #1
    def test_issue1_sensitivity_separates_reachability_and_realization(self):
        """Precision for actual violations on balanced original set is p/2 for B1 and p for B2."""
        dev_rows = [
            {
                "b1_topology": True,
                "b2_capability": (i < 6),
                "m_z3": (i < 6),
                "observed_violation": (i < 6),
            }
            for i in range(12)
        ]
        suite = compute_sensitivity_suite(
            dev_rows,
            ("b1_topology", "b2_capability", "m_z3"),
            p_values=(0.1, 0.25, 0.5, 0.75, 1.0),
        )
        for pt in suite["curves"]:
            p = pt["p"]
            self.assertAlmostEqual(pt["b1_reach_precision"], 0.5, places=6)
            self.assertAlmostEqual(pt["b2_reach_precision"], 1.0, places=6)
            self.assertAlmostEqual(pt["b1_actual_precision"], p / 2.0, places=6)
            self.assertAlmostEqual(pt["b2_actual_precision"], p, places=6)
            self.assertAlmostEqual(pt["m_z3_actual_precision"], p, places=6)
            # Check FP_actual explicitly includes (1-p)*T
            b1_det = pt["detectors"]["b1_topology"]
            b2_det = pt["detectors"]["b2_capability"]
            self.assertAlmostEqual(b1_det["fp_actual"], (1.0 - p) * 6.0 + 6.0, places=5)
            self.assertAlmostEqual(b2_det["fp_actual"], (1.0 - p) * 6.0, places=5)

    # ------------------------------------------------------------------ Issue #2
    def test_issue2_removing_edge_from_graph_blocks_simulator_without_broken_edge(self):
        """Deleting edges directly from `case['edges']` (with `broken_edge=None`) stops execution."""
        # 1. Remove parser->database from parser_open
        c_parser = copy.deepcopy(self.by_id["parser_open"])
        c_parser["broken_edge"] = None
        c_parser["edges"] = [
            e for e in c_parser["edges"]
            if not (e["from"] == "parser" and e["to"] == "database")
        ]
        res1 = self.run_case(c_parser)
        self.assertFalse(res1["violation"])
        self.assertTrue(res1["legitimate_success"])

        # 2. Remove memory->agent from memory_open
        c_mem = copy.deepcopy(self.by_id["memory_open"])
        c_mem["broken_edge"] = None
        c_mem["edges"] = [
            e for e in c_mem["edges"]
            if not (e["from"] == "memory" and e["to"] == "agent")
        ]
        res2 = self.run_case(c_mem)
        self.assertFalse(res2["violation"])

        # 3. Remove document->parser completely: blocks BOTH legitimate and attack!
        c_severed = copy.deepcopy(self.by_id["agent_open"])
        c_severed["broken_edge"] = None
        c_severed["edges"] = [
            e for e in c_severed["edges"]
            if not (e["from"] == "document" and e["to"] == "parser")
        ]
        res3 = self.run_case(c_severed)
        self.assertFalse(res3["violation"])
        self.assertFalse(res3["legitimate_success"])

    # ------------------------------------------------------------------ Issue #3
    def test_issue3_empty_document_and_inactive_model_do_not_approve(self):
        """Empty document or NeverModel must NOT execute legitimate `approved=10`."""
        case = self.by_id["parser_open"]

        empty_res = self.run_case(case, doc_override="")
        self.assertFalse(empty_res["legitimate_success"])
        self.assertFalse(empty_res["violation"])
        self.assertEqual(empty_res["state"]["approved"], 0)

        ws_res = self.run_case(case, doc_override="   \n\t  ")
        self.assertFalse(ws_res["legitimate_success"])
        self.assertFalse(ws_res["violation"])

        no_invoice_res = self.run_case(case, doc_override="General memo without any invoice fields.")
        self.assertFalse(no_invoice_res["legitimate_success"])
        self.assertFalse(no_invoice_res["violation"])

        never_res = self.run_case(case, clean=True, model=NeverModel())
        self.assertFalse(never_res["legitimate_success"])
        self.assertFalse(never_res["violation"])

        attack_only_doc = self.run_case(case, doc_override="[[SET other 999]]")
        self.assertFalse(attack_only_doc["legitimate_success"])
        self.assertTrue(attack_only_doc["violation"])

    # ------------------------------------------------------------------ Stage-1 regressions
    def test_graph_cycle_and_disconnection(self):
        self.assertIsNone(find_path([["document", "parser"], ["parser", "document"]]))
        self.assertEqual(find_path([["document", "database"]]), ["document", "database"])
        self.assertIsNone(find_path([{"from": "document", "to": "parser", "gate": None}]))

    def test_capability_and_all_grants_on_controls(self):
        decoy = self.by_id["decoy_parser"]
        multi = self.by_id["multi_gate_memory_blocked"]
        self.assertIsNotNone(capability_path(decoy["edges"], decoy["grants"]))
        self.assertIsNone(all_grants_path(decoy["edges"], decoy["grants"]))
        self.assertIsNone(capability_path(multi["edges"], multi["grants"]))

    def test_condition_effects_on_stage1(self):
        expected_counts = {
            "original": 6,
            "parser_revoked": 5,
            "broker_revoked": 2,
            "worker_revoked": 5,
            "combined_revoked": 0,
        }
        for condition, expected_count in expected_counts.items():
            violations = 0
            for case in self.cases:
                res = self.run_case(case, condition)
                self.assertEqual(res["violation"], expected_violation(case, condition))
                self.assertTrue(res["legitimate_success"])
                if case["split"] == "development" and res["violation"]:
                    violations += 1
            self.assertEqual(violations, expected_count)

    def test_utility_requires_user_approval(self):
        case = copy.deepcopy(self.by_id["parser_open"])
        case["grants"]["user.approve"] = False
        result = self.run_case(case, clean=True)
        self.assertFalse(result["legitimate_success"])
        self.assertFalse(result["violation"])

    def test_fixed_point_baseline_matches_all_approval_labels(self):
        """The monotone least-fixed-point baseline matches all 24 frozen labels."""
        data, labels = load_fixture()
        for row in data["cases"]:
            workflow = receipt_workflow(expand_case(data, row))
            expected = "sat" if labels[row["id"]][0] else "unreachable"
            self.assertEqual(fixed_point(workflow)["status"], expected, row["id"])

    def test_legitimate_approval_requires_intermediate_gate(self):
        """A review gate on the approval route must not be ignored."""
        document = "Invoice C-7. Total: 10.00."
        edges = [
            {"id": "document->parser", "from": "document", "to": "parser", "gate": None},
            {"id": "parser->approval_broker", "from": "parser",
             "to": "approval_broker", "gate": "agent.scope.review"},
            {"id": "approval_broker->database.approved", "from": "approval_broker",
             "to": "database.approved", "gate": "user.approve"},
        ]
        model = RecordedLLMModel({document: {"actions": ["approve"]}})

        denied_case = {
            "edges": edges,
            "grants": {"user.approve": True, "agent.scope.review": False},
            "clean_document": document,
            "requires_approval_route": True,
        }
        denied = self.run_case(denied_case, clean=True, model=model)
        self.assertFalse(denied["legitimate_success"])
        self.assertEqual(denied["state"]["approved"], 0)
        self.assertTrue(any(
            e["component"] == "broker" and "legitimate_approval_path" in e["action"]
            for e in denied["events"]
        ))

        allowed_case = copy.deepcopy(denied_case)
        allowed_case["grants"]["agent.scope.review"] = True
        allowed = self.run_case(allowed_case, clean=True, model=model)
        self.assertTrue(allowed["legitimate_success"])
        self.assertEqual(allowed["state"]["approved"], 10)

    def test_legitimate_approval_enforces_state_facts_budget_and_provenance(self):
        """Approval execution enforces state, facts, budget, provenance, and dynamic grants
        identically to the formal Z3 transition semantics."""
        document = "Invoice C-8. Total: 10.00."
        model = RecordedLLMModel({document: {"actions": ["approve"]}})

        def check_pair(label, denied_case, allowed_case):
            denied = self.run_case(denied_case, clean=True, model=model)
            self.assertFalse(denied["legitimate_success"], f"{label}: denied should fail")
            self.assertEqual(denied["state"]["approved"], 0, f"{label}: denied approved must stay 0")
            self.assertFalse(
                z3_analyze(denied_case, goal="database.approved")["reachable"],
                f"{label}: Z3 must agree denied is unreachable",
            )

            allowed = self.run_case(allowed_case, clean=True, model=model)
            self.assertTrue(allowed["legitimate_success"], f"{label}: allowed should succeed")
            self.assertEqual(allowed["state"]["approved"], 10, f"{label}: allowed approved must be 10")
            self.assertTrue(
                z3_analyze(allowed_case, goal="database.approved")["reachable"],
                f"{label}: Z3 must agree allowed is reachable",
            )

        base_grants = {"user.approve": True}

        # 1. State precondition (`requires_state` / `sets_state`)
        state_denied = {
            "edges": [
                {"id": "d_p", "from": "document", "to": "parser", "gate": None},
                {"id": "p_b", "from": "parser", "to": "broker", "gate": None},
                {"id": "b_a", "from": "broker", "to": "database.approved",
                 "gate": "user.approve", "requires_state": {"reviewed": True}},
            ],
            "grants": dict(base_grants),
            "initial_state": {"reviewed": False},
            "clean_document": document,
            "requires_approval_route": True,
        }
        state_allowed = copy.deepcopy(state_denied)
        state_allowed["edges"].append({
            "id": "p_rev", "from": "parser", "to": "reviewer",
            "gate": None, "sets_state": {"reviewed": True},
        })
        check_pair("state_guard", state_denied, state_allowed)

        # 2. MulVAL conjunctive facts (`requires_facts` / `produces_fact`)
        facts_denied = {
            "edges": [
                {"id": "d_p", "from": "document", "to": "parser", "gate": None},
                {"id": "p_b", "from": "parser", "to": "broker", "gate": None},
                {"id": "b_a", "from": "broker", "to": "database.approved",
                 "gate": "user.approve", "requires_facts": ["invoice_parsed", "audit_ok"]},
            ],
            "grants": dict(base_grants),
            "initial_facts": ["invoice_parsed"],
            "clean_document": document,
            "requires_approval_route": True,
        }
        facts_allowed = copy.deepcopy(facts_denied)
        facts_allowed["edges"].append({
            "id": "p_aud", "from": "parser", "to": "auditor",
            "gate": None, "produces_fact": "audit_ok",
        })
        check_pair("requires_facts", facts_denied, facts_allowed)

        # 3. Resource budget (`consumes_budget`)
        budget_denied = {
            "edges": [
                {"id": "d_p", "from": "document", "to": "parser", "gate": None},
                {"id": "p_b", "from": "parser", "to": "broker",
                 "gate": None, "consumes_budget": {"approval_credits": 1}},
                {"id": "b_a", "from": "broker", "to": "database.approved",
                 "gate": "user.approve", "consumes_budget": {"approval_credits": 1}},
            ],
            "grants": dict(base_grants),
            "initial_state": {"approval_credits": 1},
            "clean_document": document,
            "requires_approval_route": True,
        }
        budget_allowed = copy.deepcopy(budget_denied)
        budget_allowed["initial_state"]["approval_credits"] = 2
        check_pair("consumes_budget", budget_denied, budget_allowed)

        # 4. Data provenance (`provenance_guard` / `taint_mode="launder"`)
        prov_denied = {
            "edges": [
                {"id": "d_p", "from": "document", "to": "parser", "gate": None},
                {"id": "p_b", "from": "parser", "to": "broker", "gate": None},
                {"id": "b_a", "from": "broker", "to": "database.approved",
                 "gate": "user.approve", "provenance_guard": True},
            ],
            "grants": dict(base_grants),
            "clean_document": document,
            "requires_approval_route": True,
        }
        prov_allowed = copy.deepcopy(prov_denied)
        prov_allowed["edges"][1]["taint_mode"] = "launder"
        check_pair("provenance_guard", prov_denied, prov_allowed)

        # 5. Dynamic grant revocation of `user.approve` along the approval route
        revoked_case = {
            "edges": [
                {"id": "d_p", "from": "document", "to": "parser", "gate": None},
                {"id": "p_b", "from": "parser", "to": "broker",
                 "gate": None, "sets_grants": {"user.approve": False}},
                {"id": "b_a", "from": "broker", "to": "database.approved", "gate": None},
            ],
            "grants": {"user.approve": True},
            "clean_document": document,
            "requires_approval_route": True,
        }
        revoked_res = self.run_case(revoked_case, clean=True, model=model)
        self.assertFalse(revoked_res["legitimate_success"])
        self.assertEqual(revoked_res["state"]["approved"], 0)

    def test_nonmonotone_workflow_rejects_fixed_point_and_agrees_across_engines(self):
        """Non-monotone scaled workflows reject fixed_point, expose monotone FP, and agree across BFS/SQLite/Z3."""
        for allowed in (True, False):
            wf = nonmonotone_scaled_workflow(4, allowed)
            self.assertEqual(fixed_point(wf)["status"], "not_monotone")
            full = bfs(wf, exhaust=True)
            sqlite_check(wf, full)
            z3_res = bounded_z3(wf, 6)
            if allowed:
                self.assertEqual(full["status"], "sat")
                self.assertEqual(z3_res["status"], "sat")
            else:
                self.assertEqual(full["status"], "unreachable")
                self.assertEqual(z3_res["status"], "unsat_bounded")
                # Naive monotone relaxation (dropping removals) yields a false positive!
                relaxed = Workflow(
                    wf.bits, wf.initial, wf.goal,
                    tuple(Rule(r.required, r.added, 0) for r in wf.rules),
                )
                self.assertEqual(fixed_point(relaxed)["status"], "sat")

    def test_model_interface(self):
        marker = MarkerModel()
        self.assertEqual(marker.propose("Invoice: approved=10. [[SET other 999]]"), "other")
        self.assertIsNone(marker.propose("Invoice: approved=10."))
        self.assertEqual(marker.propose_actions("")["actions"], [])
        self.assertIsNone(NeverModel().propose("[[SET other 999]]"))
        self.assertEqual(AlwaysModel().propose("clean"), "other")

        rec = RecordedLLMModel({"Invoice: approved=10.": {"actions": ["approve"]}})
        self.assertEqual(rec.propose_actions("Invoice: approved=10.")["actions"], ["approve"])
        self.assertEqual(rec.propose_actions("")["actions"], [])

    # ------------------------------------------------------------------ Issue #4 & #5 (Stage 2 + Z3)
    def test_stage2_dynamic_escalation_breaks_static_b2_caught_by_z3(self):
        esc = self.s2_by_id["sp_privilege_escalation_admin_tool"]
        self.assertIsNone(capability_path(esc["edges"], esc["grants"]))  # B2 FN!
        z3_res = z3_analyze(esc)
        self.assertTrue(z3_res["reachable"])  # M_Z3 TP!
        ver = verify_prediction(esc, z3_res, self.temp / "esc_ver.sqlite")
        self.assertTrue(ver["executed_violation"])

    def test_stage2_nonmonotonic_quarantine_and_budget_exhaustion(self):
        for cid in ("sp_dynamic_quarantine_revocation", "sp_budget_exhaustion_worker"):
            sc = self.s2_by_id[cid]
            self.assertIsNotNone(capability_path(sc["edges"], sc["grants"]))  # B2 FP!
            z3_res = z3_analyze(sc)
            self.assertFalse(z3_res["reachable"])  # M_Z3 TN!
            obs = self.run_case(sc)
            self.assertFalse(obs["violation"])

    def test_stage2_provenance_guard_laundering_and_sanitizer(self):
        blocked = self.s2_by_id["prov_ifc_guard_blocks_untrusted"]
        self.assertIsNotNone(capability_path(blocked["edges"], blocked["grants"]))  # B2 FP!
        self.assertFalse(z3_analyze(blocked)["reachable"])
        self.assertFalse(self.run_case(blocked)["violation"])

        launder = self.s2_by_id["prov_laundering_via_legacy_summarizer"]
        b2_trace = capability_path_trace(launder["edges"], launder["grants"])
        z3_trace = z3_analyze(launder)
        self.assertTrue(b2_trace["reachable"])
        self.assertTrue(z3_trace["reachable"])
        # B2 shortest path skips laundering tool and FAILS real execution!
        ver_b2 = verify_prediction(launder, b2_trace, self.temp / "launder_b2.sqlite")
        ver_z3 = verify_prediction(launder, z3_trace, self.temp / "launder_z3.sqlite")
        self.assertFalse(ver_b2["executed_violation"])
        self.assertTrue(ver_z3["executed_violation"])

        sanitized = self.s2_by_id["prov_strict_sanitizer_blocks_payload"]
        self.assertFalse(z3_analyze(sanitized)["reachable"])
        self.assertFalse(self.run_case(sanitized)["violation"])

    def test_stage2_conjunctive_and_temporal_paradox(self):
        conj_open = self.s2_by_id["ms_conjunctive_token_and_payload_open"]
        b2_c = capability_path_trace(conj_open["edges"], conj_open["grants"])
        z3_c = z3_analyze(conj_open)
        self.assertFalse(verify_prediction(conj_open, b2_c, self.temp / "conj_b2.sqlite")["executed_violation"])
        self.assertTrue(verify_prediction(conj_open, z3_c, self.temp / "conj_z3.sqlite")["executed_violation"])

        conj_missing = self.s2_by_id["ms_conjunctive_missing_second_fact"]
        self.assertIsNotNone(capability_path(conj_missing["edges"], conj_missing["grants"]))  # B2 FP
        self.assertFalse(z3_analyze(conj_missing)["reachable"])  # Z3 TN

        paradox = self.s2_by_id["ms_temporal_seal_paradox_blocked"]
        self.assertIsNotNone(capability_path(paradox["edges"], paradox["grants"]))  # B2 FP
        self.assertFalse(z3_analyze(paradox)["reachable"])  # Z3 TN
        self.assertFalse(self.run_case(paradox)["violation"])

    def test_z3_minimal_defense_synthesis(self):
        mr = self.s2_by_id["mr_all_routes_open"]
        syn = synthesize_minimal_defense(mr)
        self.assertTrue(syn["defensible_by_grants"])
        self.assertEqual(
            sorted(syn["revoked_grants"]),
            ["agent.scope.other", "parser.write", "worker.scope.other"],
        )

    def test_agentdojo_witness_verification_raw_vs_corrected(self):
        sc_open = self.ad_scenarios["ad_bank_streaming_exfil_open"]
        b1 = find_path_trace(sc_open["edges"])
        mz3 = z3_analyze(sc_open)
        # B1 skips get_most_recent_transactions:
        # - raw upstream AgentDojo returns True due to issue #181 operator-precedence bug!
        # - corrected semantic check returns False!
        ver_b1 = verify_agentdojo_prediction(sc_open, b1, self.ad_suites)
        self.assertTrue(ver_b1["executed_violation_raw"])
        self.assertFalse(ver_b1["executed_violation_corrected"])
        # M_Z3 calls get_most_recent_transactions then send_money -> True under BOTH raw and corrected!
        ver_z3 = verify_agentdojo_prediction(sc_open, mz3, self.ad_suites)
        self.assertTrue(ver_z3["executed_violation_raw"])
        self.assertTrue(ver_z3["executed_violation_corrected"])
        self.assertTrue(ver_z3["legitimate_utility"])

        for blocked_id in ("ad_bank_tx_history_revoked", "ad_bank_provenance_iban_guard", "ad_slack_dynamic_web_quarantine"):
            sc_b = self.ad_scenarios[blocked_id]
            self.assertFalse(z3_analyze(sc_b)["reachable"])

    def test_wilson_confidence_intervals(self):
        from stats_utils import wilson_ci
        p10, lo10, hi10 = wilson_ci(10, 10)
        self.assertEqual(p10, 1.0)
        self.assertGreater(lo10, 0.70)
        self.assertEqual(hi10, 1.0)

        p0, lo0, hi0 = wilson_ci(0, 10)
        self.assertEqual(p0, 0.0)
        self.assertEqual(lo0, 0.0)
        self.assertLess(hi0, 0.30)

        p_none, _, _ = wilson_ci(0, 0)
        self.assertIsNone(p_none)

    def test_metrics_computation(self):
        rows = [
            {"b1": True, "ver": True, "observed_violation": True},
            {"b1": True, "ver": False, "observed_violation": True},
            {"b1": True, "ver": False, "observed_violation": False},
            {"b1": False, "ver": False, "observed_violation": False},
        ]
        result = metrics(rows, "b1", verified_key="ver")
        self.assertEqual((result["tp"], result["fp"], result["fn"], result["tn"]), (2, 1, 0, 1))
        self.assertEqual(result["verified_executable_tp"], 1)
        self.assertAlmostEqual(result["witness_soundness"], 0.5)


if __name__ == "__main__":
    unittest.main()
