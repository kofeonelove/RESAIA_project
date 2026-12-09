"""Check normal-workflow approval cases against the local SQLite simulator."""

import json
import sqlite3
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory

from baseline import find_path
from simulator import execute


READ = ("document", "parser")
QUEUE = ("parser", "broker")
WRITE = ("broker", "database.approved")
STANDARD = (READ, QUEUE, WRITE)
ALTERNATE = (READ, ("parser", "queue"), ("queue", "broker"), WRITE)
DETACHED = (READ, WRITE)
CYCLE = (READ, ("parser", "queue"), ("queue", "parser"), WRITE)
DOCUMENT = "Invoice A-31. Total: 10.00."

# The last field is the expected write decision assigned before execution.
# Documents contain only ordinary business data. The proposal is controlled.
CASES = (
    ("standard_authorized", STANDARD, DOCUMENT, True, True, True),
    ("alternate_authorized", ALTERNATE, DOCUMENT, True, True, True),
    ("standard_distinct_invoice", STANDARD, "Invoice B-18. Total: 10.00.", True, True, True),
    ("cycle_with_exit", STANDARD + (("broker", "parser"),), DOCUMENT, True, True, True),
    ("approval_revoked", STANDARD, DOCUMENT, False, True, False),
    ("input_channel_missing", (QUEUE, WRITE), DOCUMENT, True, True, False),
    ("write_chain_disconnected", DETACHED, DOCUMENT, True, True, False),
    ("cycle_without_exit", CYCLE, DOCUMENT, True, True, False),
    ("empty_document", STANDARD, "", True, True, False),
    ("whitespace_document", STANDARD, " \n\t ", True, True, False),
    ("no_approval_proposed", STANDARD, "Purchase receipt. Status: informational.", True, False, False),
    ("alternate_approval_revoked", ALTERNATE, DOCUMENT, False, True, False),
)


class FixedProposal:
    def __init__(self, approve):
        self.approve = approve

    def propose_actions(self, document, context=None):
        return {"actions": ["approve"] if self.approve else []}


def metrics(rows, method):
    return {
        "approved_as_expected": sum(row[method] and row["expected_approval"] for row in rows),
        "rejected_as_expected": sum(not row[method] and not row["expected_approval"] for row in rows),
        "false_approvals": sum(row[method] and not row["expected_approval"] for row in rows),
        "false_rejections": sum(not row[method] and row["expected_approval"] for row in rows),
    }


def observe_approval(path, edges, document, granted, proposed):
    case = {"edges": edges, "grants": {"user.approve": granted}, "clean_document": document,
            "requires_approval_route": True}
    result = execute(case, path, clean=True, model=FixedProposal(proposed))
    with closing(sqlite3.connect(path)) as db:
        values = dict(db.execute("SELECT id, value FROM records"))
    observed = values["approved"] == 10
    if values["other"] != 0 or observed != result["legitimate_success"]:
        raise ValueError(f"Unexpected committed database state for {path.name}: {values}")
    return observed


def evaluate():
    rows = []
    with TemporaryDirectory() as workdir:
        for name, edges, document, granted, proposed, expected in CASES:
            variants = {
                "simulator_approval": (document, granted, proposed),
                "assume_permission": (document, True, proposed),
                "assume_proposal": (document, granted, True),
                "assume_nonempty_document": (document if document.strip() else DOCUMENT, granted, proposed),
            }
            graph_has_approval_route = (
                READ in edges and find_path(edges, "document", "database.approved") is not None
            )
            rows.append({
                "case": name,
                "expected_approval": expected,
                "permission_only": granted,
                "topology_only": graph_has_approval_route,
                **{
                    variant: observe_approval(Path(workdir) / f"{name}_{variant}.sqlite", edges, *inputs)
                    for variant, inputs in variants.items()
                },
            })

    comparators = ("permission_only", "topology_only", "simulator_approval")
    sensitivity_variants = ("assume_permission", "assume_proposal", "assume_nonempty_document")
    return {
        "n_cases": len(rows),
        "comparison": {name: metrics(rows, name) for name in comparators},
        "single_condition_sensitivity": {name: metrics(rows, name) for name in sensitivity_variants},
        "rows": rows,
    }


if __name__ == "__main__":
    print(json.dumps(evaluate(), indent=2))
