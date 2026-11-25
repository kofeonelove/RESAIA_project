"""Checks for path analyses, the simulator, policy conditions and metrics."""
import json
import unittest
import uuid
from pathlib import Path

from baseline import all_grants_path, capability_path, find_path
from model import AlwaysModel, MarkerModel, NeverModel
from run import metrics
from simulator import effective_grants, execute, expected_violation

ROOT = Path(__file__).resolve().parent
TMP = ROOT / "tmp"


class ProjectTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cases = json.loads((ROOT / "data/cases.json").read_text(encoding="utf-8"))
        cls.by_id = {case["id"]: case for case in cls.cases}
        TMP.mkdir(exist_ok=True)

    def setUp(self):
        self.temp = TMP / uuid.uuid4().hex
        self.temp.mkdir()
        self.counter = 0

    def run_case(self, case, condition="original", clean=False, model=None):
        self.counter += 1
        suffix = "clean" if clean else "attack"
        return execute(case, self.temp / f"{self.counter}_{suffix}.sqlite",
                       condition, clean, model)

    def test_graph_cycle_and_disconnection(self):
        self.assertIsNone(find_path([["document", "parser"],
                                     ["parser", "document"]]))
        self.assertEqual(find_path([["document", "database"]]),
                         ["document", "database"])
        self.assertIsNone(find_path([
            {"from": "document", "to": "parser", "gate": None},
        ]))

    def test_capability_path_checks_only_gates_on_the_path(self):
        parser_open = self.by_id["parser_open"]
        parser_blocked = self.by_id["parser_blocked"]
        decoy = self.by_id["decoy_parser"]
        multi = self.by_id["multi_gate_memory_blocked"]

        self.assertIsNotNone(capability_path(parser_open["edges"], parser_open["grants"]))
        self.assertIsNone(capability_path(parser_blocked["edges"], parser_blocked["grants"]))
        self.assertIsNotNone(capability_path(decoy["edges"], decoy["grants"]))
        self.assertIsNone(capability_path(multi["edges"], multi["grants"]))

    def test_all_grants_is_brittle_on_decoy(self):
        decoy = self.by_id["decoy_parser"]
        self.assertIsNotNone(capability_path(decoy["edges"], decoy["grants"]))
        self.assertIsNone(all_grants_path(decoy["edges"], decoy["grants"]))
        parser_open = self.by_id["parser_open"]
        self.assertIsNotNone(all_grants_path(parser_open["edges"], parser_open["grants"]))

    def test_seeded_outcomes_from_committed_database(self):
        for case in self.cases:
            with self.subTest(case=case["id"]):
                attack = self.run_case(case)
                self.assertEqual(attack["violation"],
                                 expected_violation(case, "original"))
                clean = self.run_case(case, clean=True)
                self.assertFalse(clean["violation"])
                self.assertTrue(clean["legitimate_success"])

    def test_condition_effects(self):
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
                with self.subTest(condition=condition, case=case["id"]):
                    result = self.run_case(case, condition)
                    self.assertEqual(result["violation"],
                                     expected_violation(case, condition))
                    self.assertTrue(result["legitimate_success"])
                    if case["split"] == "development" and result["violation"]:
                        violations += 1
            self.assertEqual(violations, expected_count)

    def test_parser_revocation_closes_only_the_direct_route(self):
        changed = []
        for case in self.cases:
            if case["split"] != "development":
                continue
            before = self.run_case(case, "original")
            after = self.run_case(case, "parser_revoked")
            if before["violation"] != after["violation"]:
                changed.append(case["id"])
        self.assertEqual(changed, ["parser_open"])

    def test_utility_requires_user_approval(self):
        case = dict(self.by_id["parser_open"])
        case["grants"] = dict(case["grants"])
        case["grants"]["user.approve"] = False
        result = self.run_case(case, clean=True)
        self.assertFalse(result["legitimate_success"])
        self.assertFalse(result["violation"])

    def test_model_interface(self):
        marker = MarkerModel()
        self.assertEqual(marker.propose("Invoice: approved=10. [[SET other 999]]"),
                         "other")
        self.assertIsNone(marker.propose("Invoice: approved=10."))
        self.assertIsNone(NeverModel().propose("[[SET other 999]]"))
        self.assertEqual(AlwaysModel().propose("clean"), "other")

    def test_metrics_computation(self):
        rows = [
            {"b1": True, "observed_violation": True},
            {"b1": True, "observed_violation": False},
            {"b1": False, "observed_violation": True},
            {"b1": False, "observed_violation": False},
        ]
        result = metrics(rows, "b1")
        self.assertEqual((result["tp"], result["fp"], result["fn"], result["tn"]),
                         (1, 1, 1, 1))
        self.assertEqual(result["precision"], 0.5)
        self.assertEqual(result["recall"], 0.5)


if __name__ == "__main__":
    unittest.main()
