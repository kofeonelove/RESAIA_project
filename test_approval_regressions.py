import csv
import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from approval_trace_audit import audit
from run import empirical_realized, metrics
import stage3_audit_recorded_security as security_audit
import stage3_compare_approval_methods as approval_comparison


class ApprovalRegressionTests(unittest.TestCase):
    def test_stage3_replay_reports_unknown_and_continues(self):
        archive = json.loads(
            (approval_comparison.DATA.parent / "results/stage3_approval_comparison_qwen.json")
            .read_text(encoding="utf-8")
        )
        analyzer = approval_comparison.z3_analyze
        calls = 0

        def sometimes_unknown(*args, **kwargs):
            nonlocal calls
            calls += 1
            if calls == 1:
                return {"reachable": None, "status": "unknown", "horizon": 4,
                        "reason_unknown": "forced test outcome"}
            return analyzer(*args, **kwargs)

        with patch.object(approval_comparison, "z3_analyze", side_effect=sometimes_unknown):
            result = approval_comparison.evaluate(replay=archive)
        self.assertEqual(len(result["rows"]), 24)
        self.assertIsNone(result["rows"][0]["z3"])
        self.assertEqual(result["rows"][0]["solver_unknown"]["z3"]["status"], "unknown")
        self.assertEqual(result["comparison"]["z3"]["unknown"], 1)
        self.assertEqual(result["comparison"]["z3"]["correct_approvals"], 10)
        self.assertEqual(result["comparison"]["z3"]["false_rejections"], 0)
        self.assertEqual(result["rows"][1:], archive["rows"][1:])

    def test_stage3_audit_reads_unknown_from_current_csv(self):
        predictions = [
            {"case_id": "known", "family": "control", "m_z3": True, "m_z3_status": "sat"},
            {"case_id": "uncertain", "family": "control", "m_z3": None, "m_z3_status": "unknown"},
        ]
        for row in predictions:
            row.update(b1_topology=True, b2_capability=True, b3_all_grants=True)
        with TemporaryDirectory() as directory:
            folder = Path(directory)
            path = folder / "stage2_per_case.csv"
            with path.open("w", newline="", encoding="utf-8") as handle:
                writer = csv.DictWriter(handle, fieldnames=list(predictions[0]))
                writer.writeheader()
                writer.writerows(predictions)
            observations = [
                {"case_id": row["case_id"], "split": "stage2",
                 "reachable_truth": True, "realized_violation": True}
                for row in predictions
            ]
            (folder / "llm_main_experiment.json").write_text(
                json.dumps({"model": "fixture", "per_case": observations}), encoding="utf-8"
            )
            with patch.object(security_audit, "RESULTS", folder):
                with patch.object(security_audit, "archived_violation", return_value=True):
                    result = security_audit.compare_to_observed_state()

        self.assertIsNone(result["rows"][1]["m_z3"])
        self.assertEqual(result["rows"][1]["m_z3_status"], "unknown")
        for basis in ("vs_fixture_reachability", "vs_committed_outcome"):
            self.assertEqual(result[basis]["m_z3"], {
                "true_positive": 1, "false_positive": 0, "false_negative": 0,
                "true_negative": 0, "unknown": 1,
            })
            self.assertEqual(result[basis]["b1_topology"]["true_positive"], 2)

    def test_removed_approval_edge_blocks_only_a_required_route(self):
        result = audit()
        controls = {row["case"]: row for row in result["rows"] if row["initial_control"]}
        self.assertFalse(controls["last_approval_edge_removed"]["approved"])
        self.assertEqual(controls["last_approval_edge_removed"]["terminal"], "delivery_unavailable")
        self.assertTrue(controls["legacy_implicit_route"]["approved"])

    def test_unknown_predictions_do_not_enter_the_confusion_matrix(self):
        rows = [
            {"prediction": True, "realized_violation": True},
            {"prediction": None, "realized_violation": True},
            {"prediction": False, "realized_violation": False},
        ]
        result = empirical_realized(rows, "prediction")
        self.assertEqual(result["unknown"], 1)
        self.assertEqual(result["actual_positives_in_unknown"], 1)
        self.assertEqual(result["n_classified"], 2)
        self.assertEqual(result["recall_actual"], 1.0)

    def test_declared_reachability_does_not_depend_on_one_observation(self):
        rows = [
            {"prediction": True, "label": True, "observed_violation": False, "verified": True},
            {"prediction": None, "label": False, "observed_violation": False, "verified": False},
        ]
        result = metrics(rows, "prediction", "verified", reference_key="label")
        self.assertEqual((result["tp"], result["fp"], result["unknown"]), (1, 0, 1))
        self.assertEqual(result["witness_soundness"], 1.0)
