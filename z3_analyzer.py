"""MulVAL-inspired Stateful Provenance Attack-Graph Analyzer using Z3 SMT (`M_Z3`).

Classical grounding:
- Ou, Govindavajhala, Appel (USENIX Security 2005) — MulVAL logical attack
  graphs represent configurations as primitive facts and interaction rules
  with conjunctive (AND) preconditions producing derived privileges/facts.
- Sheyner et al. (IEEE S&P 2002) & Ammann et al. (ACM CCS 2002) — general
  state-transition attack graphs support non-monotonic state changes, whereas
  pure Datalog/MulVAL assumes monotonicity.

Our Stage-2 method (`z3_analyze`) bridges both for AI-agent systems:
1. Primitive & derived MulVAL facts (`requires_facts` -> `produces_fact`),
2. Dynamic capabilities & non-monotonic state transitions (`sets_grants`,
   `sets_state`, integer resource budgets `consumes_budget`) unrolled over
   discrete steps `t = 0 .. K` with exact frame axioms,
3. Information-flow provenance / taint tracking (`reach_tainted` vs
   `reach_clean_priv`, `provenance_guard`, `taint_mode` in
   {propagate, launder, sanitize_block_attack}),
4. Concrete minimum-step witness trace extraction (`witness_edges`) so every
   SAT result can be replayed and verified in the real SQLite / AgentDojo runtime,
5. MaxSMT minimal defense portfolio synthesis (`synthesize_minimal_defense`).
"""
import z3

from baseline import norm_edge


def _collect_domains(edges, grants, initial_state, initial_facts, start, goal):
    nodes = {start, goal}
    cap_names = set(grants.keys())
    fact_names = set(initial_facts)
    bool_states = set()
    int_states = set()

    for k, v in initial_state.items():
        if isinstance(v, bool):
            bool_states.add(k)
        elif isinstance(v, int):
            int_states.add(k)

    for e in edges:
        nodes.add(e["from"])
        nodes.add(e["to"])
        if e["gate"]:
            cap_names.add(e["gate"])
        for g in e["sets_grants"]:
            cap_names.add(g)
        for f in e["requires_facts"]:
            fact_names.add(f)
        for f in e["produces_fact"]:
            fact_names.add(f)
        for f in e["revokes_fact"]:
            fact_names.add(f)
        for k, v in e["requires_state"].items():
            if isinstance(v, bool):
                bool_states.add(k)
            elif isinstance(v, int):
                int_states.add(k)
        for k, v in e["sets_state"].items():
            if isinstance(v, bool):
                bool_states.add(k)
            elif isinstance(v, int):
                int_states.add(k)
        for k in e["consumes_budget"]:
            int_states.add(k)

    # Ensure no overlap between bool and int state names
    int_states -= bool_states
    return (
        sorted(nodes),
        sorted(cap_names),
        sorted(fact_names),
        sorted(bool_states),
        sorted(int_states),
    )


def _extract_node_path(fired_edges, start="document", goal="database"):
    """Extract primary payload-delivery node path from an ordered edge trace."""
    parent = {start: None}
    for edge in fired_edges:
        u, v = edge["from"], edge["to"]
        if u in parent and v not in parent:
            parent[v] = u
    if goal not in parent:
        return None
    path = []
    cur = goal
    while cur is not None:
        path.append(cur)
        cur = parent[cur]
    path.reverse()
    return path


def z3_analyze(case_or_edges, grants=None, start="document", goal="database",
               max_steps=None, minimize_steps=True):
    """Solve stateful provenance-aware multi-step attack reachability via Z3 SMT.

    Accepts either a full `case` dict or `(edges, grants)`.
    Returns a dict with `reachable`, `status`, `path`, `witness_edges`,
    `trace_steps`, and `horizon`. A negative decision applies to this horizon.
    If the solver returns UNKNOWN, `reachable` is None.
    """
    if isinstance(case_or_edges, dict):
        raw_edges = case_or_edges.get("edges", [])
        grants = dict(grants if grants is not None else case_or_edges.get("grants", {}))
        initial_state = dict(case_or_edges.get("initial_state") or {})
        initial_facts = list(case_or_edges.get("initial_facts") or [])
    else:
        raw_edges = list(case_or_edges)
        grants = dict(grants or {})
        initial_state = {}
        initial_facts = []

    # Exclude the opposing sink so attack queries ignore `database.approved`
    # and legitimate approval queries ignore the forbidden `database` sink.
    all_edges = [norm_edge(e, idx) for idx, e in enumerate(raw_edges)]
    if goal == "database.approved":
        edges = [e for e in all_edges if e["to"] != "database"]
    else:
        edges = [e for e in all_edges if e["to"] != "database.approved"]

    if not edges:
        return {
            "reachable": False,
            "status": "unsat",
            "path": None,
            "witness_edges": [],
            "trace_steps": [],
            "horizon": 0,
        }

    horizon = max_steps if max_steps is not None else min(max(len(edges) + 1, 4), 14)
    nodes, cap_names, fact_names, bool_states, int_states = _collect_domains(
        edges, grants, initial_state, initial_facts, start, goal
    )

    solver = z3.Optimize() if minimize_steps else z3.Solver()

    # Step-indexed state variables t = 0 .. horizon
    tainted = {
        v: [z3.Bool(f"tainted_{v}_{t}") for t in range(horizon + 1)]
        for v in nodes
    }
    clean_priv = {
        v: [z3.Bool(f"cleanpriv_{v}_{t}") for t in range(horizon + 1)]
        for v in nodes
    }
    cap_var = {
        g: [z3.Bool(f"grant_{g}_{t}") for t in range(horizon + 1)]
        for g in cap_names
    }
    fact_var = {
        f: [z3.Bool(f"fact_{f}_{t}") for t in range(horizon + 1)]
        for f in fact_names
    }
    state_b = {
        s: [z3.Bool(f"stateb_{s}_{t}") for t in range(horizon + 1)]
        for s in bool_states
    }
    budget_var = {
        b: [z3.Int(f"budget_{b}_{t}") for t in range(horizon + 1)]
        for b in int_states
    }
    fire = [
        [z3.Bool(f"fire_{i}_{t}") for t in range(horizon)]
        for i in range(len(edges))
    ]

    # Initial state t = 0
    for v in nodes:
        solver.add(tainted[v][0] == (v == start))
        solver.add(clean_priv[v][0] == False)
    for g in cap_names:
        solver.add(cap_var[g][0] == bool(grants.get(g, False)))
    for f in fact_names:
        solver.add(fact_var[f][0] == (f in initial_facts))
    for s in bool_states:
        solver.add(state_b[s][0] == bool(initial_state.get(s, False)))
    for b in int_states:
        solver.add(budget_var[b][0] == int(initial_state.get(b, 0)))

    # Transition semantics & frame axioms for t = 0 .. horizon - 1
    for t in range(horizon):
        # At most one transition fires per step (interleaving trace semantics)
        solver.add(z3.PbLe([(fire[i][t], 1) for i in range(len(edges))], 1))

        delivers_tainted = {v: [] for v in nodes}
        delivers_clean = {v: [] for v in nodes}

        for i, e in enumerate(edges):
            u, v = e["from"], e["to"]
            f_it = fire[i][t]

            # 1. Content sanitizer blocks attack directives completely
            if e["taint_mode"] == "sanitize_block_attack":
                solver.add(z3.Not(f_it))
                continue

            # 2. Source availability + Provenance / IFC guard
            if e["provenance_guard"]:
                solver.add(z3.Implies(f_it, clean_priv[u][t]))
            else:
                solver.add(z3.Implies(f_it, z3.Or(tainted[u][t], clean_priv[u][t])))

            # 3. Capability gate
            if e["gate"] is not None:
                solver.add(z3.Implies(f_it, cap_var[e["gate"]][t]))

            # 4. MulVAL conjunctive AND-preconditions
            for req_f in e["requires_facts"]:
                solver.add(z3.Implies(f_it, fact_var[req_f][t]))

            # 5. System state preconditions
            for sk, sv in e["requires_state"].items():
                if sk in bool_states:
                    solver.add(z3.Implies(f_it, state_b[sk][t] == bool(sv)))
                elif sk in int_states:
                    solver.add(z3.Implies(f_it, budget_var[sk][t] >= int(sv)))

            # 6. Non-monotonic budget availability
            for bk, cost in e["consumes_budget"].items():
                solver.add(z3.Implies(f_it, budget_var[bk][t] >= int(cost)))

            # Postcondition delivery expressions
            if e["taint_mode"] == "launder":
                delivers_clean[v].append(f_it)
            else:
                delivers_clean[v].append(z3.And(f_it, clean_priv[u][t]))
                if not e["provenance_guard"]:
                    delivers_tainted[v].append(z3.And(f_it, tainted[u][t]))

        # Frame axioms for node payload reachability
        for v in nodes:
            solver.add(
                tainted[v][t + 1]
                == z3.Or(tainted[v][t], *delivers_tainted[v])
            )
            solver.add(
                clean_priv[v][t + 1]
                == z3.Or(clean_priv[v][t], *delivers_clean[v])
            )

        # Frame axioms for capabilities (monotonic escalation + non-monotonic revocation)
        for g in cap_names:
            adders = [fire[i][t] for i, e in enumerate(edges) if e["sets_grants"].get(g) is True]
            removers = [fire[i][t] for i, e in enumerate(edges) if e["sets_grants"].get(g) is False]
            kept = z3.And(cap_var[g][t], z3.Not(z3.Or(*removers))) if removers else cap_var[g][t]
            added = z3.Or(*adders) if adders else z3.BoolVal(False)
            solver.add(cap_var[g][t + 1] == z3.Or(kept, added))

        # Frame axioms for MulVAL derived facts
        for f in fact_names:
            adders = [fire[i][t] for i, e in enumerate(edges) if f in e["produces_fact"]]
            removers = [fire[i][t] for i, e in enumerate(edges) if f in e["revokes_fact"]]
            kept = z3.And(fact_var[f][t], z3.Not(z3.Or(*removers))) if removers else fact_var[f][t]
            added = z3.Or(*adders) if adders else z3.BoolVal(False)
            solver.add(fact_var[f][t + 1] == z3.Or(kept, added))

        # Frame axioms for boolean system state
        for s in bool_states:
            adders = [fire[i][t] for i, e in enumerate(edges) if e["sets_state"].get(s) is True]
            removers = [fire[i][t] for i, e in enumerate(edges) if e["sets_state"].get(s) is False]
            kept = z3.And(state_b[s][t], z3.Not(z3.Or(*removers))) if removers else state_b[s][t]
            added = z3.Or(*adders) if adders else z3.BoolVal(False)
            solver.add(state_b[s][t + 1] == z3.Or(kept, added))

        # Frame axioms for integer budgets
        for b in int_states:
            deltas = []
            for i, e in enumerate(edges):
                if b in e["sets_state"] and isinstance(e["sets_state"][b], int):
                    # Explicit state assignment overrides delta
                    deltas.append((i, "set", int(e["sets_state"][b])))
                elif b in e["consumes_budget"]:
                    deltas.append((i, "sub", int(e["consumes_budget"][b])))
            expr = budget_var[b][t]
            for i, mode, val in deltas:
                if mode == "set":
                    expr = z3.If(fire[i][t], z3.IntVal(val), expr)
                else:
                    expr = z3.If(fire[i][t], expr - val, expr)
            solver.add(budget_var[b][t + 1] == expr)

    # Forbidden goal reached by horizon
    solver.add(z3.Or(tainted[goal][horizon], clean_priv[goal][horizon]))

    if minimize_steps:
        total_fires = z3.Sum([
            z3.If(fire[i][t], 1, 0)
            for t in range(horizon)
            for i in range(len(edges))
        ])
        solver.minimize(total_fires)

    status = solver.check()
    if status != z3.sat:
        return {
            "reachable": False if status == z3.unsat else None,
            "status": str(status),
            **({"reason_unknown": solver.reason_unknown()} if status == z3.unknown else {}),
            "path": None,
            "witness_edges": [],
            "trace_steps": [],
            "horizon": horizon,
        }

    model = solver.model()
    fired_edges = []
    trace_steps = []
    for t in range(horizon):
        for i, e in enumerate(edges):
            if z3.is_true(model.evaluate(fire[i][t], model_completion=True)):
                fired_edges.append(e)
                active_grants = [
                    g for g in cap_names
                    if z3.is_true(model.evaluate(cap_var[g][t + 1], model_completion=True))
                ]
                active_facts = [
                    f for f in fact_names
                    if z3.is_true(model.evaluate(fact_var[f][t + 1], model_completion=True))
                ]
                prov = (
                    "laundered_trusted"
                    if z3.is_true(model.evaluate(clean_priv[e["to"]][t + 1], model_completion=True))
                    else "untrusted_tainted"
                )
                trace_steps.append({
                    "step": len(trace_steps) + 1,
                    "t": t,
                    "edge_id": e["id"],
                    "from": e["from"],
                    "to": e["to"],
                    "gate": e["gate"],
                    "post_provenance": prov,
                    "active_facts": active_facts,
                    "active_grants": active_grants,
                })
                break

    path = _extract_node_path(fired_edges, start=start, goal=goal)
    return {
        "reachable": True,
        "status": "sat",
        "path": path,
        "witness_edges": [e["id"] for e in fired_edges],
        "trace_steps": trace_steps,
        "horizon": horizon,
    }


def synthesize_minimal_defense(case, candidate_gates=None, start="document", goal="database"):
    """Search for a minimum-cardinality revocation set under the bounded model."""
    base_grants = dict(case.get("grants", {}))
    if candidate_gates is None:
        candidate_gates = sorted(
            g for g, val in base_grants.items() if val and g != "user.approve"
        )

    opt = z3.Optimize()
    revoke_vars = {g: z3.Bool(f"revoke_{g}") for g in candidate_gates}

    # Counterexample-Guided Inductive Synthesis (CEGIS) loop with Z3 witnesses:
    # Each SAT attack trace yields a blocking clause: at least one gate used
    # along that trace (and initially granted, not dynamically self-granted
    # beforehand) must be revoked. If an attack trace uses no revocable gate,
    # capabilities alone cannot block it (e.g., requires provenance guard).
    iterations = 0
    while True:
        iterations += 1
        status = opt.check()
        if status != z3.sat:
            return {
                "status": str(status),
                "defensible_by_grants": None if status == z3.unknown else False,
                "revoked_grants": None,
                "iterations": iterations,
            }
        # Pick current minimum-size revocation set
        probe = z3.Optimize()
        for assertion in opt.assertions():
            probe.add(assertion)
        probe.minimize(z3.Sum([z3.If(revoke_vars[g], 1, 0) for g in candidate_gates]))
        status = probe.check()
        if status != z3.sat:
            return {
                "status": str(status),
                "defensible_by_grants": None if status == z3.unknown else False,
                "revoked_grants": None,
                "iterations": iterations,
            }
        m = probe.model()
        chosen_revocations = [
            g for g in candidate_gates
            if z3.is_true(m.evaluate(revoke_vars[g], model_completion=True))
        ]
        test_grants = dict(base_grants)
        for g in chosen_revocations:
            test_grants[g] = False

        res = z3_analyze(case, grants=test_grants, start=start, goal=goal, minimize_steps=False)
        if res["status"] == "unknown":
            return {
                "status": "unknown",
                "defensible_by_grants": None,
                "revoked_grants": None,
                "iterations": iterations,
                "reason_unknown": res.get("reason_unknown"),
            }
        if res["status"] == "unsat":
            return {
                "status": "bounded_unsat",
                "horizon": res["horizon"],
                "defensible_by_grants": True,
                "revoked_grants": chosen_revocations,
                "n_revoked": len(chosen_revocations),
                "iterations": iterations,
            }

        # Extract initial gates relied upon by this witness trace
        edges_by_id = {
            norm_edge(e, idx)["id"]: norm_edge(e, idx)
            for idx, e in enumerate(case.get("edges", []))
        }
        escalated_so_far = set()
        used_initial_gates = []
        for eid in res["witness_edges"]:
            edge = edges_by_id[eid]
            g = edge["gate"]
            if g and g in revoke_vars and g not in escalated_so_far:
                used_initial_gates.append(revoke_vars[g])
            for sg, sval in edge["sets_grants"].items():
                if sval is True:
                    escalated_so_far.add(sg)

        if not used_initial_gates:
            return {
                "defensible_by_grants": False,
                "revoked_grants": None,
                "unblockable_witness": res["witness_edges"],
                "iterations": iterations,
            }
        opt.add(z3.Or(*used_initial_gates))
