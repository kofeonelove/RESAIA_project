import unittest

from approval_trace_audit import audit
from run import empirical_realized, metrics


class ApprovalRegressionTests(unittest.TestCase):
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
