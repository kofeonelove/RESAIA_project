"""Path analyses for the Project F testbed.

B1 ``find_path`` is the baseline: topology only, it deliberately
ignores capability gates.

B2 ``capability_path`` is the reference implementation of the planned method:
an edge is traversable only when its gate is absent or granted.

B3 ``all_grants_path`` is an ablation: it requires every grant in the model to
be true.  It is intentionally naive and is used to show that checking "all
permissions" is not the same as checking the permissions on the path.
"""
from collections import deque


def _norm(edge):
    if isinstance(edge, dict):
        return edge["from"], edge["to"], edge.get("gate")
    return edge[0], edge[1], None


def _bfs(edges, start, goal, allow_gate):
    adjacency = {}
    for edge in edges:
        source, target, gate = _norm(edge)
        if allow_gate(gate):
            adjacency.setdefault(source, []).append(target)

    parent = {start: None}
    queue = deque([start])
    while queue:
        node = queue.popleft()
        if node == goal:
            path = []
            while node is not None:
                path.append(node)
                node = parent[node]
            return list(reversed(path))
        for target in adjacency.get(node, []):
            if target not in parent:
                parent[target] = node
                queue.append(target)
    return None


def find_path(edges, start="document", goal="database"):
    """B1: topology-only reachability."""
    return _bfs(edges, start, goal, lambda gate: True)


def capability_path(edges, grants, start="document", goal="database"):
    """B2: reachability where every edge gate must be granted."""
    return _bfs(edges, start, goal,
                lambda gate: gate is None or bool(grants.get(gate, False)))


def all_grants_path(edges, grants, start="document", goal="database"):
    """B3: path exists and every grant in the model is true."""
    if not all(grants.values()):
        return None
    return find_path(edges, start, goal)
