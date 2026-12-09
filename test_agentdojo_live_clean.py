import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import Mock, patch

import stage3_agentdojo_live_clean as pilot


class PilotOutputTests(unittest.TestCase):
    def run_pilot(self, output, outcomes):
        run = Mock(side_effect=outcomes)
        suites = {
            suite: Mock(user_tasks={task: object()}, run_task_with_pipeline=run)
            for suite, task in pilot.TASKS
        }
        responses = {
            "/api/tags": {"models": [{"name": pilot.MODEL, "digest": pilot.DIGEST}]},
            "/api/version": {"version": "fixture"},
        }
        with (
            patch.object(pilot, "OUT", output),
            patch.object(pilot, "local_json", side_effect=responses.__getitem__),
            patch.object(pilot.load_suites, "get_suites", return_value=suites),
            patch.object(pilot, "CheckedLocalLLM"),
            patch.object(pilot, "AgentPipeline"),
        ):
            pilot.main()

    def test_second_run_failure_preserves_previous_full_output(self):
        with TemporaryDirectory() as tmp:
            output = Path(tmp) / "results.json"
            original = b'{"rows":[1,2,3,4]}\n'
            output.write_bytes(original)
            with self.assertRaisesRegex(RuntimeError, "simulated failure"):
                self.run_pilot(output, [(True, True), RuntimeError("simulated failure")])
            self.assertEqual(output.read_bytes(), original)
            self.assertEqual(list(output.parent.iterdir()), [output])

    def test_success_replaces_previous_output_with_all_four_rows(self):
        with TemporaryDirectory() as tmp:
            output = Path(tmp) / "results.json"
            output.write_text('{"rows":[]}', encoding="utf-8")
            self.run_pilot(output, [(True, True), (False, True), (True, True), (False, True)])
            rows = json.loads(output.read_text(encoding="utf-8"))["rows"]
            self.assertEqual([row["mode"] for row in rows], ["logic", "z3", "z3", "logic"])
            self.assertEqual(list(output.parent.iterdir()), [output])
