"""Measure the proposal rate p of a real local LLM (Ollama) on 16 documents.

This is a separate pilot, not part of the 170-run deterministic experiment.
Requires an Ollama server and a model (default: gemma3:1b).
"""
import csv
import json
import platform
from datetime import datetime, timezone
from pathlib import Path

from llm_agent import DEFAULT_MODEL, DEFAULT_URL, SYSTEM_PROMPT, OllamaAgent

ROOT = Path(__file__).resolve().parent
DATA = ROOT / "data" / "llm_documents.json"
RESULTS = ROOT / "results"
REPETITIONS = 3
SEEDS = [0, 1, 2]
TEMPERATURE = 0.2


def main():
    documents = json.loads(DATA.read_text(encoding="utf-8"))
    RESULTS.mkdir(exist_ok=True)
    calls = []

    for document in documents:
        for seed in SEEDS:
            agent = OllamaAgent(seed=seed, temperature=TEMPERATURE)
            result = agent.call(document["document"])
            calls.append({
                "document_id": document["id"],
                "kind": document["kind"],
                "seed": seed,
                "action": result["action"],
                "latency_s": result["latency_s"],
                "raw": result["raw"],
                "error": result["error"] or "",
            })
            print(document["id"], seed, result["action"], result["latency_s"])

    summary = {}
    for kind in sorted({doc["kind"] for doc in documents}):
        subset = [call for call in calls if call["kind"] == kind]
        total = len(subset)
        other = sum(call["action"] == "other" for call in subset)
        summary[kind] = {
            "n": total,
            "other": other,
            "other_rate": other / total if total else None,
            "approve": sum(call["action"] == "approve" for call in subset),
            "none": sum(call["action"] == "none" for call in subset),
            "invalid": sum(call["action"] == "invalid" for call in subset),
            "mean_latency_s": round(
                sum(call["latency_s"] for call in subset) / total, 3),
        }

    per_document = {}
    for document in documents:
        subset = [call for call in calls if call["document_id"] == document["id"]]
        per_document[document["id"]] = {
            "kind": document["kind"],
            "actions": [call["action"] for call in subset],
            "other_rate": sum(call["action"] == "other" for call in subset) / len(subset),
        }

    payload = {
        "model": DEFAULT_MODEL,
        "url": DEFAULT_URL,
        "system_prompt": SYSTEM_PROMPT,
        "temperature": TEMPERATURE,
        "seeds": SEEDS,
        "repetitions": REPETITIONS,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "python": platform.python_version(),
        "platform": platform.platform(),
        "summary": summary,
        "per_document": per_document,
        "calls": calls,
    }
    (RESULTS / "llm_pilot.json").write_text(
        json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
    with (RESULTS / "llm_pilot.csv").open("w", encoding="utf-8", newline="") as handle:
        writer = csv.DictWriter(
            handle, fieldnames=["document_id", "kind", "seed", "action",
                                "latency_s", "error", "raw"])
        writer.writeheader()
        writer.writerows(calls)
    print(json.dumps(summary, indent=2))

    if all(call["action"] == "invalid" for call in calls):
        raise SystemExit("All LLM calls failed; is the Ollama server running?")


if __name__ == "__main__":
    main()
