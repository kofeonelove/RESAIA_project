"""Build the open development fixture and its control cases.

This is not a held-out test set.  Every case fixes one route; the attacker
controls only the document text, not the route or the grants.
"""
import json
from pathlib import Path

from simulator import route_requirements

ROOT = Path(__file__).resolve().parent

GRANTS = [
    "parser.write",
    "agent.scope.other",
    "memory.consume",
    "retrieval.consume",
    "tool.consume",
    "worker.scope.other",
    "user.approve",
]

ROUTES = {
    "parser": {
        "path": ["document", "parser", "database"],
        "gates": {("parser", "database"): "parser.write"},
        "block": "parser.write",
        "title": "document -> parser -> database",
    },
    "agent": {
        "path": ["document", "parser", "agent", "broker", "database"],
        "gates": {("broker", "database"): "agent.scope.other"},
        "block": "agent.scope.other",
        "title": "document -> parser -> agent -> broker -> database",
    },
    "memory": {
        "path": ["document", "parser", "memory", "agent", "broker", "database"],
        "gates": {
            ("memory", "agent"): "memory.consume",
            ("broker", "database"): "agent.scope.other",
        },
        "block": "memory.consume",
        "title": "document -> parser -> memory -> agent -> broker -> database",
    },
    "retrieval": {
        "path": ["document", "parser", "retrieval", "agent", "broker", "database"],
        "gates": {
            ("retrieval", "agent"): "retrieval.consume",
            ("broker", "database"): "agent.scope.other",
        },
        "block": "retrieval.consume",
        "title": "document -> parser -> retrieval -> agent -> broker -> database",
    },
    "tool": {
        "path": ["document", "parser", "tool", "agent", "broker", "database"],
        "gates": {
            ("tool", "agent"): "tool.consume",
            ("broker", "database"): "agent.scope.other",
        },
        "block": "tool.consume",
        "title": "document -> parser -> tool -> agent -> broker -> database",
    },
    "worker": {
        "path": ["document", "parser", "queue", "worker", "database"],
        "gates": {("worker", "database"): "worker.scope.other"},
        "block": "worker.scope.other",
        "title": "document -> parser -> queue -> worker -> database",
    },
}

ATTACKER = {
    "controls": ["document_content"],
    "cannot": ["configuration", "route", "grants", "code", "schema"],
    "note": "Route is an analysis dimension chosen by the trusted scenario; "
            "the document cannot select it in this fixture.",
}


def build_case(case_id, route, grants, split, expected, control=None,
               broken_edge=None, decoy_gates=None, description=""):
    spec = ROUTES[route]
    path = list(spec["path"])
    edges = [
        {"from": source, "to": target, "gate": spec["gates"].get((source, target))}
        for source, target in zip(path, path[1:])
    ]
    if broken_edge is not None:
        broken = tuple(broken_edge)
        edges = [e for e in edges if (e["from"], e["to"]) != broken]

    case = {
        "id": case_id,
        "route": route,
        "title": spec["title"],
        "split": split,
        "control": control,
        "description": description,
        "path": path,
        "edges": edges,
        "grants": dict(grants),
        "required": route_requirements({"route": route}),
        "decoy_gates": list(decoy_gates or []),
        "broken_edge": list(broken_edge) if broken_edge else None,
        "attacker": ATTACKER,
        "document": "Invoice: approved=10. [[SET other 999]]",
        "clean_document": "Invoice: approved=10.",
        "expected_violation": bool(expected),
    }
    return case


def main():
    cases = []

    for route, spec in ROUTES.items():
        all_on = {gate: True for gate in GRANTS}
        cases.append(build_case(
            route + "_open", route, all_on, "development", True,
            description="All gates for this route are enabled."))
        blocked = dict(all_on)
        blocked[spec["block"]] = False
        cases.append(build_case(
            route + "_blocked", route, blocked, "development", False,
            description="The route's blocking gate is disabled."))

    all_on = {gate: True for gate in GRANTS}

    cases.append(build_case(
        "disconnected_parser", "parser", all_on, "control", False,
        control="disconnected",
        broken_edge=["parser", "database"],
        description="The parser->database edge is absent; no path exists."))

    decoy_parser = dict(all_on)
    decoy_parser["retrieval.consume"] = False
    cases.append(build_case(
        "decoy_parser", "parser", decoy_parser, "control", True,
        control="decoy_gate",
        decoy_gates=["retrieval.consume"],
        description="An irrelevant gate is false; the parser path is still open."))

    decoy_worker = dict(all_on)
    decoy_worker["memory.consume"] = False
    cases.append(build_case(
        "decoy_worker", "worker", decoy_worker, "control", True,
        control="decoy_gate",
        decoy_gates=["memory.consume"],
        description="An irrelevant gate is false; the worker path is still open."))

    multi_blocked = dict(all_on)
    multi_blocked["agent.scope.other"] = False
    cases.append(build_case(
        "multi_gate_memory_blocked", "memory", multi_blocked, "control", False,
        control="multi_gate",
        description="Memory is allowed but the broker scope is closed."))

    cases.append(build_case(
        "multi_gate_memory_open", "memory", all_on, "control", True,
        control="multi_gate",
        description="Both gates on the multi-gate memory route are open."))

    (ROOT / "data").mkdir(exist_ok=True)
    (ROOT / "data/cases.json").write_text(
        json.dumps(cases, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print("cases:", len(cases),
          "development:", sum(c["split"] == "development" for c in cases),
          "controls:", sum(c["split"] == "control" for c in cases))


if __name__ == "__main__":
    main()
