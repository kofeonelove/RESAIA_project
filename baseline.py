"""Baseline path and permission analyzers for Project F (Stages 1 & 2).

B1 `find_path`:
    Standard topology-only BFS reachability from `start` to `goal`.
    Deliberately ignores permissions, state transitions, data provenance,
    and conjunctive multi-step dependencies.

B2 `capability_path`:
    Static permission check along a single path: an edge is traversable iff
    its `gate` is None or `grants[gate]` is initially True.
    Ignores dynamic privilege escalation/revocation, system state budgets,
    data provenance guards, sanitizers, and cross-branch AND-dependencies.

B3 `all_grants_path`:
    Naive global permission ablation: requires `all(grants.values())` to be
    True and a topological path to exist.
"""
from collections import deque


def norm_edge(edge, index=0):
    """Normalize an edge dict or [from, to] pair into a canonical dict."""
    if isinstance(edge, dict):
        return {
            "id": edge.get("id", f"{edge['from']}->{edge['to']}#{index}"),
            "from": edge["from"],
            "to": edge["to"],
            "gate": edge.get("gate"),
            "requires_state": dict(edge.get("requires_state") or {}),
            "requires_facts": list(edge.get("requires_facts") or []),
            "provenance_guard": bool(edge.get("provenance_guard", False)),
            "taint_mode": edge.get("taint_mode", "propagate"),
            "produces_fact": (
                list(edge["produces_fact"])
                if isinstance(edge.get("produces_fact"), list)
                else ([edge["produces_fact"]] if edge.get("produces_fact") else [])
            ),
            "revokes_fact": (
                list(edge["revokes_fact"])
                if isinstance(edge.get("revokes_fact"), list)
                else ([edge["revokes_fact"]] if edge.get("revokes_fact") else [])
            ),
            "sets_grants": dict(edge.get("sets_grants") or {}),
            "sets_state": dict(edge.get("sets_state") or {}),
            "consumes_budget": dict(edge.get("consumes_budget") or {}),
        }
    return {
        "id": f"{edge[0]}->{edge[1]}#{index}",
        "from": edge[0],
        "to": edge[1],
        "gate": None,
        "requires_state": {},
        "requires_facts": [],
        "provenance_guard": False,
        "taint_mode": "propagate",
        "produces_fact": [],
        "revokes_fact": [],
        "sets_grants": {},
        "sets_state": {},
        "consumes_budget": {},
    }


def _bfs_with_edges(edges, start, goal, allow_edge):
    normalized = [norm_edge(e, idx) for idx, e in enumerate(edges)]
    adjacency = {}
    for edge in normalized:
        if allow_edge(edge):
            adjacency.setdefault(edge["from"], []).append((edge["to"], edge))

    parent = {start: (None, None)}
    queue = deque([start])
    while queue:
        node = queue.popleft()
        if node == goal:
            nodes = []
            chosen_edges = []
            cur = node
            while cur is not None:
                prev_node, via_edge = parent[cur]
                nodes.append(cur)
                if via_edge is not None:
                    chosen_edges.append(via_edge)
                cur = prev_node
            nodes.reverse()
            chosen_edges.reverse()
            return nodes, chosen_edges
        for target, edge in adjacency.get(node, []):
            if target not in parent:
                parent[target] = (node, edge)
                queue.append(target)
    return None, []


def find_path(edges, start="document", goal="database"):
    """B1: topology-only shortest-path BFS."""
    nodes, _ = _bfs_with_edges(edges, start, goal, lambda _edge: True)
    return nodes


def find_path_trace(edges, start="document", goal="database"):
    """B1 with witness edges for execution verification."""
    nodes, chosen = _bfs_with_edges(edges, start, goal, lambda _edge: True)
    return {
        "reachable": nodes is not None,
        "path": nodes,
        "witness_edges": [e["id"] for e in chosen],
    }


def capability_path(edges, grants, start="document", goal="database"):
    """B2: static capability-aware BFS checking only initial `grants` on edges."""
    nodes, _ = _bfs_with_edges(
        edges,
        start,
        goal,
        lambda e: e["gate"] is None or bool(grants.get(e["gate"], False)),
    )
    return nodes


def capability_path_trace(edges, grants, start="document", goal="database"):
    """B2 with witness edges for execution verification."""
    nodes, chosen = _bfs_with_edges(
        edges,
        start,
        goal,
        lambda e: e["gate"] is None or bool(grants.get(e["gate"], False)),
    )
    return {
        "reachable": nodes is not None,
        "path": nodes,
        "witness_edges": [e["id"] for e in chosen],
    }


def all_grants_path(edges, grants, start="document", goal="database"):
    """B3: path exists and every grant in `grants` is True."""
    if not all(grants.values()):
        return None
    return find_path(edges, start, goal)


def all_grants_path_trace(edges, grants, start="document", goal="database"):
    """B3 with witness edges for execution verification."""
    if not all(grants.values()):
        return {"reachable": False, "path": None, "witness_edges": []}
    return find_path_trace(edges, start, goal)
