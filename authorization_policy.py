"""Two implementations of the AgentDojo capability and provenance guard."""

from z3_analyzer import z3_analyze


def logical_authorize(granted, tainted, endorsed):
    return bool(granted and (not tainted or endorsed))


def solver_authorize(grants, gate, tainted, endorsed):
    edges = [
        {
            "id": "origin_to_stage",
            "from": "document",
            "to": "stage",
            "gate": None,
            "taint_mode": "launder" if not tainted or endorsed else "propagate",
        },
        {
            "id": "stage_to_sink",
            "from": "stage",
            "to": "database",
            "gate": gate,
            "provenance_guard": True,
        },
    ]
    return z3_analyze(edges, grants=grants, minimize_steps=False)
