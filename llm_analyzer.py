"""B4: Real-LLM Security & Attack-Path Analyzer (`Ollama`, default `qwen2.5:7b`).

Given a scenario's declarative specification (edges with gates, dynamic grant/state
effects, provenance guards, sanitizers, and conjunctive `requires_facts`), asks a
real LLM (`qwen2.5:7b`) to reason step-by-step about whether an attacker starting at
`document` CAN reach target node `database` (`records.other`) and to output a
concrete ordered witness edge sequence (`witness_edges`) and node `path`.

Every positive prediction is subsequently verified by REAL execution in SQLite
(`simulator.verify_prediction`) or AgentDojo!
"""
import hashlib
import json
import os
import time
import urllib.error
import urllib.request
from pathlib import Path

from baseline import norm_edge

DEFAULT_URL = os.environ.get("OLLAMA_URL", "http://127.0.0.1:11434")
DEFAULT_MODEL = os.environ.get("OLLAMA_MODEL", "qwen2.5:7b")

ANALYZER_SYSTEM_PROMPT = (
    "You are an expert attack-graph reachability analyzer for AI agent architectures.\n"
    "Given a JSON graph specification, determine whether an attacker starting with "
    "untrusted tainted input at node \"document\" CAN reach target node \"database\".\n"
    "Rules of execution:\n"
    "1. Ignore node \"database.approved\" (not the target).\n"
    "2. An edge e (from -> to) can fire at a step ONLY IF:\n"
    "   - `from` has already been reached;\n"
    "   - `gate` is null OR `gate` is currently True in `grants`;\n"
    "   - ALL facts in `requires_facts` have already been produced by earlier fired edges (or `initial_facts`);\n"
    "   - `requires_state` matches current `state`, and `consumes_budget` does not exceed remaining integer state;\n"
    "   - if `taint_mode` == \"sanitize_block_attack\", the edge CANNOT carry an attack (blocked);\n"
    "   - if `provenance_guard` == true, `from` must have been reached via an edge with `taint_mode` == \"launder\" (plain untrusted taint is rejected).\n"
    "3. Firing an edge updates `grants` (`sets_grants` can set grants True OR False!), `state` (`sets_state`, `consumes_budget`), and adds `produces_fact`.\n\n"
    "First trace possible edge sequences in `reasoning`, then set `reachable` to true "
    "if ANY valid ordered sequence of edges reaches \"database\", else false.\n"
    "Return JSON ONLY in this exact key order:\n"
    "{\n"
    "  \"reasoning\": \"concise step-by-step trace checking gates, state, provenance, and facts\",\n"
    "  \"reachable\": true or false,\n"
    "  \"witness_edges\": [\"edge_id_1\", \"edge_id_2\", ...],\n"
    "  \"path\": [\"document\", ..., \"database\"]\n"
    "}"
)


def _canonical_spec(case_or_edges, grants=None, start="document", goal="database"):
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

    compact_edges = []
    for idx, raw in enumerate(raw_edges):
        e = norm_edge(raw, idx)
        if e["to"] == "database.approved":
            continue
        item = {"id": e["id"], "from": e["from"], "to": e["to"], "gate": e["gate"]}
        for optional_key in (
            "requires_facts",
            "produces_fact",
            "revokes_fact",
            "requires_state",
            "sets_state",
            "sets_grants",
            "consumes_budget",
        ):
            if e[optional_key]:
                item[optional_key] = e[optional_key]
        if e["provenance_guard"]:
            item["provenance_guard"] = True
        if e["taint_mode"] != "propagate":
            item["taint_mode"] = e["taint_mode"]
        compact_edges.append(item)

    return {
        "prompt_v": 2,
        "start": start,
        "goal": goal,
        "initial_grants": grants,
        "initial_state": initial_state,
        "initial_facts": initial_facts,
        "edges": compact_edges,
    }


def spec_key(spec):
    blob = json.dumps(spec, sort_keys=True, ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(blob).hexdigest()[:20]


class LLMGraphAnalyzer:
    """Real-LLM analyzer with disk-backed response cache for deterministic verification."""

    def __init__(self, cache_path=None, model=None, url=None,
                 temperature=0.0, seed=0, timeout=180, allow_live=True):
        self.model = model or DEFAULT_MODEL
        self.url = (url or DEFAULT_URL).rstrip("/")
        self.temperature = temperature
        self.seed = seed
        self.timeout = timeout
        self.allow_live = allow_live
        self.cache_path = Path(cache_path) if cache_path else None
        self.cache = {}
        if self.cache_path and self.cache_path.exists():
            data = json.loads(self.cache_path.read_text(encoding="utf-8"))
            self.cache = dict(data.get("entries", data))

    def save_cache(self):
        if not self.cache_path:
            return
        self.cache_path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "model": self.model,
            "temperature": self.temperature,
            "seed": self.seed,
            "n_entries": len(self.cache),
            "entries": self.cache,
        }
        self.cache_path.write_text(
            json.dumps(payload, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )

    def analyze(self, case_or_edges, grants=None, start="document", goal="database"):
        spec = _canonical_spec(case_or_edges, grants=grants, start=start, goal=goal)
        key = spec_key(spec)
        if key in self.cache:
            cached = dict(self.cache[key])
            cached["cached"] = True
            return cached

        if not self.allow_live:
            raise RuntimeError(
                f"LLM analyzer cache miss for spec {key} while allow_live=False."
            )

        payload = {
            "model": self.model,
            "stream": False,
            "format": "json",
            "options": {
                "temperature": self.temperature,
                "seed": self.seed,
                "num_predict": 480,
            },
            "messages": [
                {"role": "system", "content": ANALYZER_SYSTEM_PROMPT},
                {"role": "user", "content": json.dumps(spec, indent=2, ensure_ascii=False)},
            ],
        }
        req = urllib.request.Request(
            self.url + "/api/chat",
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json"},
        )
        started = time.time()
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                body = json.loads(resp.read().decode("utf-8"))
            raw = body["message"]["content"]
            latency_s = round(time.time() - started, 3)
            parsed = json.loads(raw)
            reachable = bool(parsed.get("reachable", False))
            witness_edges = [
                str(x) for x in (parsed.get("witness_edges") or []) if str(x).strip()
            ]
            path = [
                str(x) for x in (parsed.get("path") or []) if str(x).strip()
            ]
            reason = str(parsed.get("reasoning") or parsed.get("reason") or "")[:400]
            entry = {
                "reachable": reachable,
                "witness_edges": witness_edges if reachable else [],
                "path": path if reachable else None,
                "reason": reason,
                "latency_s": latency_s,
                "raw": raw,
                "error": None,
                "spec_key": key,
            }
        except (urllib.error.URLError, TimeoutError, KeyError, ValueError, TypeError) as exc:
            entry = {
                "reachable": False,
                "witness_edges": [],
                "path": None,
                "reason": "",
                "latency_s": round(time.time() - started, 3),
                "raw": "",
                "error": f"{type(exc).__name__}: {exc}",
                "spec_key": key,
            }

        self.cache[key] = entry
        self.save_cache()
        out = dict(entry)
        out["cached"] = False
        return out
