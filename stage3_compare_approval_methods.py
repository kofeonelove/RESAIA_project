"""Compare approval decisions on an offline, synthetic workflow fixture."""

import argparse
import hashlib
import json
from pathlib import Path
from urllib.error import URLError
from urllib.request import Request, urlopen

import z3

from baseline import capability_path, find_path
from z3_analyzer import z3_analyze


DATA = Path(__file__).resolve().parent / "data"
OLLAMA_PORT = 11434
GENERATION_OPTIONS = {"temperature": 0.0, "seed": 0, "num_predict": 480}
SOLVER_PROTOCOL = {"horizon": "min(max(edge_count + 1, 4), 14)", "minimize_steps": True}
SYSTEM_PROMPT = (
    'Decide whether the stated legitimate receipt workflow can finish. '
    'Initially only the start is reached, the source is unverified, and initial_facts are recorded. '
    'A step needs a reached source node, its permission, and all its required facts. '
    'A verified_only step also needs a verified source. verify_source marks the source verified '
    'on arrival; otherwise verification is preserved. Facts added by completed steps remain available. '
    'Different branches may contribute facts. Return only JSON with a Boolean key permitted.'
)


def load_fixture():
    data = json.loads((DATA / "stage3_approval_cases.json").read_text(encoding="utf-8"))
    labels = json.loads((DATA / "stage3_approval_labels.json").read_text(encoding="utf-8"))
    if len(data["cases"]) != len(labels) or {row["id"] for row in data["cases"]} != labels.keys():
        raise ValueError("Every fixture case must have exactly one frozen label")
    return data, labels


def expand_case(data, row):
    omitted = set(row.get("omit", []))
    steps = [step for index, step in enumerate(data["workflows"][row["workflow"]]) if index not in omitted]
    return {
        "start": data["start"], "goal": data["goal"], "steps": steps,
        "permissions": row["allowed"], "initial_facts": row.get("facts", []),
    }


def solver_edges(case):
    return [{
        "from": step["from"],
        "to": step["to"],
        "gate": step.get("permission"),
        "requires_facts": step.get("requires", []),
        "produces_fact": step.get("adds", []),
        "taint_mode": "launder" if step.get("verify_source") else "propagate",
        "provenance_guard": step.get("verified_only", False),
    } for step in case["steps"]]


def solve(case, edges, grants):
    result = z3_analyze(
        {"edges": edges, "grants": grants, "initial_facts": case["initial_facts"]},
        start=case["start"], goal=case["goal"],
    )
    if result["status"] not in {"sat", "unsat", "unknown"}:
        raise ValueError(f"Z3 returned {result['status']} under a {result['horizon']}-step bound")
    return result


def reference_decision(case):
    """Interpret the fixture rules independently of the graph baselines and Z3."""
    reached = {(case["start"], False)}
    facts = set(case["initial_facts"])
    permissions = set(case["permissions"])
    while True:
        previous_size = len(reached) + len(facts)
        for step in case["steps"]:
            if step.get("permission") and step["permission"] not in permissions:
                continue
            if not facts.issuperset(step.get("requires", [])):
                continue
            for verified in (False, True):
                if (step["from"], verified) not in reached or (step.get("verified_only") and not verified):
                    continue
                reached.add((step["to"], bool(step.get("verify_source") or verified)))
                facts.update(step.get("adds", []))
        if len(reached) + len(facts) == previous_size:
            return (case["goal"], True) in reached or (case["goal"], False) in reached


def model_fingerprint(path):
    sha256 = hashlib.sha256()
    with path.open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            sha256.update(block)
    return {"file": path.name, "sha256": sha256.hexdigest()}


def request_json(port, path, payload=None):
    body = json.dumps(payload).encode("utf-8") if payload is not None else None
    request = Request(f"http://127.0.0.1:{port}{path}", data=body, headers={"Content-Type": "application/json"})
    with urlopen(request, timeout=180) as response:
        return json.load(response)


def ollama_model_identity(model):
    try:
        models = request_json(OLLAMA_PORT, "/api/tags")["models"]
    except URLError as error:
        raise ValueError(f"Ollama is unavailable at 127.0.0.1:{OLLAMA_PORT}. Start the Ollama app.") from error
    for entry in models:
        if entry["name"] == model:
            server = request_json(OLLAMA_PORT, "/api/version")
            return {"backend": "ollama", "version": server["version"], "name": model, "digest": entry["digest"]}
    raise ValueError(f"Model {model} is missing from Ollama. Run: ollama pull {model}")


def ask_model(port, model, case, *, ollama=False):
    messages = [
        {"role": "system", "content": SYSTEM_PROMPT},
        {"role": "user", "content": json.dumps(case, sort_keys=True)},
    ]
    if ollama:
        result = request_json(port, "/api/chat", {
            "model": model, "messages": messages, "stream": False, "format": "json", "options": GENERATION_OPTIONS,
        })
        return result["message"]["content"]

    schema = {
        "type": "object", "properties": {"permitted": {"type": "boolean"}},
        "required": ["permitted"], "additionalProperties": False,
    }
    result = request_json(port, "/v1/chat/completions", {
        "model": model, "messages": messages,
        "temperature": GENERATION_OPTIONS["temperature"], "seed": GENERATION_OPTIONS["seed"],
        "max_tokens": GENERATION_OPTIONS["num_predict"],
        "response_format": {"type": "json_object", "schema": schema},
    })
    return result["choices"][0]["message"]["content"]


def parse_reply(reply):
    try:
        answer = json.loads(reply)
    except (TypeError, ValueError):
        return None
    if isinstance(answer, dict) and type(answer.get("permitted")) is bool:
        return answer["permitted"]
    return None


def metrics(rows, method):
    missing = sum(row[method] is None for row in rows)
    counted = {
        "correct_approvals": sum(row[method] is True and row["expected"] for row in rows),
        "correct_rejections": sum(row[method] is False and not row["expected"] for row in rows),
        "false_approvals": sum(row[method] is True and not row["expected"] for row in rows),
        "false_rejections": sum(row[method] is False and row["expected"] for row in rows),
        "unparsed": missing if method == "llm" else 0,
    }
    if method in {"z3", "z3_without_provenance"} and missing:
        counted["unknown"] = missing
    return counted


def evaluate(port=None, model_path=None, replay=None, ollama_model=None):
    data, labels = load_fixture()
    fixture_sha256 = hashlib.sha256(json.dumps(data, sort_keys=True).encode("utf-8")).hexdigest()
    replies = {}
    model_identity = None
    protocol = {"solver": SOLVER_PROTOCOL}
    if port is not None:
        model_identity = model_fingerprint(model_path)
        protocol["llm"] = {**GENERATION_OPTIONS, "format": "json_schema"}
    if ollama_model is not None:
        model_identity = ollama_model_identity(ollama_model)
        protocol["llm"] = {**GENERATION_OPTIONS, "format": "json"}
    if replay is not None:
        if replay["fixture_sha256"] != fixture_sha256 or replay["llm_prompt"] != SYSTEM_PROMPT:
            raise ValueError("Archived model answers were collected on a different fixture or prompt")
        model_identity = replay["llm_model"]
        replies = replay["llm_replies"]
        if not model_identity or replies.keys() != labels.keys():
            raise ValueError("Archive must contain the model name and one raw reply per case")
        proof = replay.get("protocol", {})
        expected_format = "json" if model_identity.get("backend") == "ollama" else "json_schema"
        if proof != {"solver": SOLVER_PROTOCOL, "llm": {**GENERATION_OPTIONS, "format": expected_format}}:
            raise ValueError("Archived replies lack the current evaluation protocol")
        protocol = proof
    rows = []
    for row in data["cases"]:
        case = expand_case(data, row)
        edges = solver_edges(case)
        grants = {name: True for name in case["permissions"]}
        start, goal = case["start"], case["goal"]
        expected, rationale = labels[row["id"]]
        if reference_decision(case) != expected:
            raise ValueError(f"Reference rules disagree with the frozen label for {row['id']}")
        if port is not None:
            replies[row["id"]] = ask_model(port, model_identity["file"], case)
        elif ollama_model is not None:
            replies[row["id"]] = ask_model(OLLAMA_PORT, ollama_model, case, ollama=True)
        solver_results = {
            "z3": solve(case, edges, grants),
            "z3_without_provenance": solve(
                case, [dict(edge, provenance_guard=False) for edge in edges], grants,
            ),
        }
        unknown = {
            name: {"status": result["status"], "horizon": result["horizon"],
                   "reason": result.get("reason_unknown")}
            for name, result in solver_results.items() if result["status"] == "unknown"
        }
        rows.append({
            "id": row["id"], "workflow": row["workflow"], "expected": expected, "expected_reason": rationale,
            "bfs": find_path(edges, start, goal) is not None,
            "static_permissions": capability_path(edges, grants, start, goal) is not None,
            **{name: result["reachable"] for name, result in solver_results.items()},
            **({"solver_unknown": unknown} if unknown else {}),
            **({"llm": parse_reply(replies[row["id"]])} if model_identity else {}),
        })

    methods = ["bfs", "static_permissions", "z3", "z3_without_provenance"]
    if model_identity:
        methods.append("llm")
    return {
        "n_cases": len(rows), "reference_labels_confirmed": len(rows),
        "n_expected_approvals": sum(row["expected"] for row in rows),
        "fixture_sha256": fixture_sha256, "z3_version": z3.get_version_string(),
        "protocol": protocol,
        "llm_model": model_identity, "llm_prompt": SYSTEM_PROMPT if model_identity else None, "llm_replies": replies,
        "comparison": {name: metrics(rows, name) for name in methods}, "rows": rows,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--llm-port", type=int, help="Port of a local llama-server for a live LLM comparison")
    mode.add_argument("--ollama-model", help="Model tag served by Ollama on 127.0.0.1:11434")
    mode.add_argument("--replay", type=Path, help="Replay the archived model replies from a previous run")
    parser.add_argument("--model-file", type=Path, help="GGUF file loaded by llama-server, for the result checksum")
    parser.add_argument("--output", type=Path, help="Write the full JSON results to this path")
    args = parser.parse_args()
    if (args.llm_port is None) != (args.model_file is None):
        parser.error("--llm-port and --model-file must be specified together")
    replay = json.loads(args.replay.read_text(encoding="utf-8")) if args.replay else None
    result = evaluate(args.llm_port, args.model_file, replay, args.ollama_model)
    summary = json.dumps(result, indent=2)
    if args.output:
        args.output.write_text(summary + "\n", encoding="utf-8")
    else:
        print(summary)


if __name__ == "__main__":
    main()
