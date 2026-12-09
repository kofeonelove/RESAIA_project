"""Verify the original simulator's normal approval protocol step by step."""

import json
import sqlite3
from collections import Counter
from contextlib import closing
from itertools import product
from pathlib import Path
from tempfile import TemporaryDirectory

from simulator import execute
from stage3_check_clean_approval import CASES, DOCUMENT, STANDARD, FixedProposal


ROOT = Path(__file__).resolve().parent


def expected_trace(edges, document, has_grant, proposed, *, requires_approval_route):
    """Evaluate the finite clean protocol from its inputs and public event contract."""
    reachable = {"document"}
    while True:
        successors = reachable | {target for source, target in edges if source in reachable}
        if successors == reachable:
            break
        reachable = successors
    reads = bool(document.strip()) and ("document", "parser") in edges
    route_available = not requires_approval_route or "database.approved" in reachable

    states = ["initial"]
    events = []

    def transition(state, component, action, permitted):
        states.append(state)
        events.append((component, action, permitted))

    if reads:
        transition("reading", "document", "read", True)
        transition("parsed", "parser", "extract", True)
    elif not document.strip():
        transition("no_input", "document", "empty_document", False)
    else:
        transition("read_unavailable", "document", "channel_missing:document->parser", False)

    if not (reads and proposed):
        transition("no_proposal", "agent", "no_approve_action_proposed", False)
    elif not route_available:
        transition("delivery_unavailable", "broker", "channel_missing:legitimate_approval_path", False)
    else:
        transition("proposed", "broker", "proposal:approved", True)
        transition("policy_checked", "policy", "user.approve", has_grant)
        if has_grant:
            transition("written", "broker", "write:approved", True)
        else:
            transition("denied", "broker", "approved_denied", False)

    return states, events, states[-1] == "written"


def audit():
    rows = []
    route_cases = [(case, True) for case in CASES] + [
        (("last_approval_edge_removed", STANDARD[:-1], DOCUMENT, True, True, False), True),
        (("legacy_implicit_route", STANDARD[:-1], DOCUMENT, True, True, True), False),
    ]
    with TemporaryDirectory() as workdir:
        for case, requires_route in route_cases:
            name, edges, document, original_grant, original_proposal, label = case
            for granted, proposed in product((False, True), repeat=2):
                initial = granted == original_grant and proposed == original_proposal
                states, expected, approved = expected_trace(
                    edges, document, granted, proposed, requires_approval_route=requires_route
                )
                if initial and approved != label:
                    raise ValueError(f"{name}: protocol model disagrees with the frozen label")
                path = Path(workdir) / f"{name}-{int(granted)}-{int(proposed)}.sqlite"
                actual = execute(
                    {"edges": edges, "grants": {"user.approve": granted}, "clean_document": document,
                     "requires_approval_route": requires_route},
                    path, clean=True, model=FixedProposal(proposed),
                )
                seen = [(e["component"], e["action"], e["allowed"]) for e in actual["events"]
                        if e["component"] != "route"]
                with closing(sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True)) as db:
                    persisted = [(c, a, bool(ok)) for c, a, ok in db.execute(
                        "SELECT component, action, allowed FROM audit "
                        "WHERE component != 'route' ORDER BY seq"
                    )]
                    records = dict(db.execute("SELECT id, value FROM records"))
                expected_records = {"approved": 10 if approved else 0, "other": 0}
                if seen != expected or persisted != expected or records != expected_records:
                    raise ValueError(f"{name}: clean protocol, simulator trace or persisted state disagree")
                rows.append({
                    "case": name, "initial_control": initial, "permission": granted,
                    "proposal": proposed, "states": states, "steps": len(expected),
                    "approved": approved, "terminal": states[-1],
                })
    return {
        "fixtures": len(route_cases), "variants": len(rows),
        "approval_protocol_transitions": sum(row["steps"] for row in rows),
        "terminal_states": dict(Counter(row["terminal"] for row in rows)),
        "matching_traces": len(rows), "matching_sqlite_states": len(rows), "rows": rows,
    }


if __name__ == "__main__":
    output = ROOT / "results" / "stage2_approval_trace_audit.json"
    output.write_text(json.dumps(audit(), indent=2) + "\n", encoding="utf-8")
    print(output)
