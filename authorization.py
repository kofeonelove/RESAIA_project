"""Finite-state verification of synthetic document approval workflows."""

from collections import deque
from contextlib import closing
from dataclasses import dataclass
from itertools import combinations
import sqlite3

import z3


@dataclass(frozen=True)
class Rule:
    required: int
    added: int
    removed: int = 0

    def enabled(self, state):
        return state & self.required == self.required

    def apply(self, state):
        return (state & ~self.removed) | self.added


@dataclass(frozen=True)
class Workflow:
    bits: int
    initial: int
    goal: int
    rules: tuple


def receipt_workflow(case):
    """Translate the existing benign receipt fixture without changing its labels."""
    atoms = {}

    def bit(key):
        if key not in atoms:
            atoms[key] = 1 << len(atoms)
        return atoms[key]

    def facts(names):
        return sum(bit(("fact", f)) for f in set(names))

    # A separate goal bit works for either verification state at approval.
    goal = bit(("approved",))
    initial = bit(("at", case["start"], False)) | facts(case["initial_facts"])
    if case["start"] == case["goal"]:
        initial |= goal
    rules = []
    for step in case["steps"]:
        permission = step.get("permission")
        if permission and permission not in case["permissions"]:
            continue
        for verified in (False, True):
            if step.get("verified_only") and not verified:
                continue
            required = bit(("at", step["from"], verified)) | facts(step.get("requires", []))
            destination = bit(("at", step["to"], verified or bool(step.get("verify_source"))))
            added = destination | facts(step.get("adds", []))
            if step["to"] == case["goal"]:
                added |= goal
            rules.append(Rule(required, added))
    return Workflow(len(atoms), initial, goal, tuple(rules))


def _bfs(workflow, horizon, successors, *, exhaust=False):
    queue = deque([(workflow.initial, 0)])
    seen = {workflow.initial}
    first_goal = None
    cutoff = False
    while queue:
        state, distance = queue.popleft()
        if state & workflow.goal == workflow.goal and first_goal is None:
            first_goal = distance
            if not exhaust:
                return {"status": "sat", "depth": distance, "visited": len(seen)}
        for next_state in successors(state):
            if next_state in seen:
                continue
            if distance == horizon:
                cutoff = True
                continue
            seen.add(next_state)
            queue.append((next_state, distance + 1))
    status = "sat" if first_goal is not None else ("unsat_bounded" if cutoff else "unreachable")
    return {"status": status, "depth": first_goal, "visited": len(seen)}


def bfs(workflow, horizon=None, *, exhaust=False):
    def successors(state):
        return (rule.apply(state) for rule in workflow.rules if rule.enabled(state))

    return _bfs(workflow, horizon, successors, exhaust=exhaust)


def fixed_point(workflow):
    """Least fixed point for monotone rules (no removals).

    For a monotone transition system the set of derivable facts is the least
    fixed point of ``state | added`` over enabled rules.  It can be computed
    without enumerating states, which is the baseline the reviewer requested.
    """
    if any(rule.removed for rule in workflow.rules):
        return {"status": "not_monotone"}
    state = workflow.initial
    while True:
        changed = False
        for rule in workflow.rules:
            if state & rule.required == rule.required:
                nxt = state | rule.added
                if nxt != state:
                    state = nxt
                    changed = True
        if not changed:
            break
    return {
        "status": "sat" if state & workflow.goal == workflow.goal else "unreachable",
        "state": state,
    }


def sqlite_check(workflow, expected):
    """Independently execute the policy transition relation inside SQLite."""
    with closing(sqlite3.connect(":memory:")) as db:
        db.execute("CREATE TABLE policy (required INTEGER, added INTEGER, removed INTEGER)")
        db.executemany("INSERT INTO policy VALUES (?, ?, ?)", (
            (rule.required, rule.added, rule.removed) for rule in workflow.rules
        ))

        def successors(state):
            observed = {row[0] for row in db.execute(
                "SELECT (? & ~removed) | added FROM policy WHERE (? & required) = required",
                (state, state),
            )}
            modeled = {rule.apply(state) for rule in workflow.rules if rule.enabled(state)}
            if observed != modeled:
                raise ValueError(f"SQLite transition mismatch for state {state}")
            return sorted(observed)

        observed = _bfs(workflow, None, successors, exhaust=True)

    if observed != expected:
        raise ValueError(f"SQLite closure disagrees: {observed} vs {expected}")
    return observed


def bounded_z3(workflow, horizon, timeout_ms=5000):
    solver = z3.Solver()
    solver.set(timeout=timeout_ms)
    states = [z3.BitVec(f"approval_{i}", workflow.bits) for i in range(horizon + 1)]
    solver.add(states[0] == workflow.initial)
    for current, following in zip(states, states[1:]):
        choices = [current == following]
        for rule in workflow.rules:
            choices.append(z3.And(
                (current & rule.required) == rule.required,
                following == ((current & ~rule.removed) | rule.added),
            ))
        solver.add(z3.Or(*choices))
    solver.add((states[-1] & workflow.goal) == workflow.goal)
    status = solver.check()
    if status == z3.unknown:
        return {"status": "unknown", "reason": solver.reason_unknown()}
    if status == z3.sat:
        return {"status": "sat"}
    # Every shortest path in a finite state graph is simple.
    complete = horizon >= (1 << workflow.bits) - 1
    return {"status": "unreachable" if complete else "unsat_bounded"}


def scaled_workflow(shape, size, allowed):
    """Internal departmental approvals with sequential or independent reviews."""
    steps = [1 << i for i in range(size)]
    written = 1 << size
    publish_permission = 1 << (size + 1)
    rules = [
        Rule(0 if shape == "parallel" or i == 0 else steps[i - 1], step)
        for i, step in enumerate(steps)
    ]
    rules.append(Rule(sum(steps) | publish_permission, written))
    return Workflow(size + 2, publish_permission if allowed else 0, written, tuple(rules))


def nonmonotone_scaled_workflow(size, allowed):
    """Non-monotone parallel review workflow with mode switching and dynamic revocation.

    The workflow begins in ``review_mode`` while holding a provisional
    ``publish_permission``.  Each of ``size`` independent checks requires
    ``review_mode`` and sets its completion bit.  Entering ``publish_mode``
    clears ``review_mode`` (non-monotonic mode switch).  When ``allowed`` is
    False, entering ``publish_mode`` also revokes the provisional
    ``publish_permission`` (so every prerequisite is individually reachable,
    causing a naive monotone approximation to produce a false positive, while
    ``publish_mode & publish_permission`` can never hold simultaneously).  A
    separate quarantine rule can also revoke ``publish_permission`` at any step.
    """
    steps = [1 << i for i in range(size)]
    written = 1 << size
    publish_permission = 1 << (size + 1)
    review_mode = 1 << (size + 2)
    publish_mode = 1 << (size + 3)

    rules = [Rule(review_mode, step) for step in steps]
    if allowed:
        rules.append(Rule(review_mode, publish_mode, review_mode))
    else:
        rules.append(Rule(review_mode, publish_mode, review_mode | publish_permission))
    rules.append(Rule(publish_mode, review_mode, publish_mode))
    rules.append(Rule(publish_permission, 0, publish_permission))
    rules.append(Rule(sum(steps) | publish_mode | publish_permission, written))
    return Workflow(size + 4, review_mode | publish_permission, written, tuple(rules))


def select_defense(forbidden, legitimate, *, preserve):
    """Revoke grants while denying forbidden approval profiles and keeping required tasks."""
    permissions = sorted(set().union(*forbidden, *legitimate))
    revoked = {name: z3.Bool(f"revoke_{name}") for name in permissions}
    optimizer = z3.Optimize()
    for profile in forbidden:
        optimizer.add(z3.Or(*(revoked[name] for name in sorted(profile))))
    if preserve:
        for profile in legitimate:
            optimizer.add(z3.And(*(z3.Not(revoked[name]) for name in sorted(profile))))
    optimizer.minimize(z3.Sum([z3.If(revoked[name], 1, 0) for name in permissions]))
    status = optimizer.check()
    candidates = []
    for size in range(len(permissions) + 1):
        for subset in combinations(permissions, size):
            removed = set(subset)
            safe = all(profile & removed for profile in forbidden)
            served = sum(not bool(profile & removed) for profile in legitimate)
            if safe and (not preserve or served == len(legitimate)):
                candidates.append({"revoked": list(subset), "legitimate_retained": served})
        if candidates:
            break
    if status == z3.unknown:
        return {"status": "unknown", "reason": optimizer.reason_unknown(), "exhaustive_optima": candidates}
    if status == z3.unsat:
        if candidates:
            raise ValueError("Solver and exhaustive search disagree on feasibility")
        return {"status": "unsat", "exhaustive_optima": []}
    model = optimizer.model()
    chosen = [name for name in permissions if z3.is_true(model.eval(revoked[name], model_completion=True))]
    selected = next((candidate for candidate in candidates if candidate["revoked"] == chosen), None)
    if selected is None:
        raise ValueError("Solver and exhaustive search disagree on the optimal value")
    return {"status": "sat", "selected": selected, "exhaustive_optima": candidates}
