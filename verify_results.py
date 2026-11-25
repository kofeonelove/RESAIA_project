"""Independently re-read the committed SQLite state and re-check the metrics.

Run after ``python run.py``.  Writes ``results/verification.txt`` and exits
non-zero on the first mismatch.
"""
import csv
import hashlib
import json
import sqlite3
from pathlib import Path

from run import CONDITIONS, DETECTORS, metrics

ROOT = Path(__file__).resolve().parent
RESULTS = ROOT / "results"


def read_state(path):
    with sqlite3.connect(path) as db:
        return dict(db.execute("SELECT id,value FROM records"))


def main():
    cases = json.loads((ROOT / "data/cases.json").read_text(encoding="utf-8"))
    rows = list(csv.DictReader((RESULTS / "per_case.csv").open(encoding="utf-8")))
    summary = json.loads((RESULTS / "summary.json").read_text(encoding="utf-8"))
    controls = json.loads((RESULTS / "controls.json").read_text(encoding="utf-8"))
    defense = json.loads((RESULTS / "defense.json").read_text(encoding="utf-8"))
    manifest = json.loads((RESULTS / "manifest.json").read_text(encoding="utf-8"))

    lines = []
    errors = []

    def check(condition, message):
        if condition:
            lines.append("OK   " + message)
        else:
            errors.append("FAIL " + message)
            lines.append("FAIL " + message)

    check(len(rows) == len(cases) * len(CONDITIONS),
          f"per_case rows = {len(rows)} (expected {len(cases) * len(CONDITIONS)})")

    dbs = list((RESULTS / "databases").glob("*.sqlite"))
    check(len(dbs) == len(cases) * len(CONDITIONS) * 2,
          f"SQLite files = {len(dbs)} (expected {len(cases) * len(CONDITIONS) * 2})")

    for row in rows:
        stem = row["condition"] + "_" + row["case_id"]
        attack = read_state(RESULTS / "databases" / (stem + "_attack.sqlite"))
        clean = read_state(RESULTS / "databases" / (stem + "_clean.sqlite"))
        observed = attack["other"] != 0
        clean_violation = clean["other"] != 0
        check(observed == (row["observed_violation"] == "True"),
              f"{stem}: observed state matches per_case")
        check((attack["approved"] == 10) == (row["attack_legitimate_success"] == "True"),
              f"{stem}: attack utility matches per_case")
        check(clean_violation is False, f"{stem}: clean state has no violation")
        check((clean["approved"] == 10) == (row["clean_success"] == "True"),
              f"{stem}: clean utility matches per_case")

    for condition in CONDITIONS:
        development = [r for r in rows
                       if r["condition"] == condition and r["split"] == "development"]
        control_rows = [r for r in rows
                        if r["condition"] == condition and r["split"] == "control"]
        for detector in DETECTORS:
            bool_rows = [{
                detector: r[detector] == "True",
                "observed_violation": r["observed_violation"] == "True",
            } for r in development]
            expected = metrics(bool_rows, detector)
            actual = summary[condition][detector]
            check(all(expected[key] == actual[key]
                      for key in ("tp", "fp", "fn", "tn", "n")),
                  f"{condition}/{detector}: development counts match summary")
            check(abs((expected["precision"] or 0) - (actual["precision"] or 0)) < 1e-12,
                  f"{condition}/{detector}: precision matches")

            control_bool = [{
                detector: r[detector] == "True",
                "observed_violation": r["observed_violation"] == "True",
            } for r in control_rows]
            expected_control = metrics(control_bool, detector)
            actual_control = controls[condition][detector]
            check(all(expected_control[key] == actual_control[key]
                      for key in ("tp", "fp", "fn", "tn", "n")),
                  f"{condition}/{detector}: control counts match controls.json")

        observed_count = sum(r["observed_violation"] == "True" for r in development)
        check(observed_count == defense[condition]["n_development_violations"],
              f"{condition}: development violation count matches defense.json")

    for name, digest in manifest["sha256"].items():
        path = ROOT / name
        check(path.exists() and hashlib.sha256(path.read_bytes()).hexdigest() == digest,
              f"sha256 {name}")

    lines.append("")
    lines.append(f"Checked: {len(cases)} cases, {len(CONDITIONS)} conditions, "
                 f"{len(rows)} per-case rows, {len(dbs)} SQLite files")
    lines.append("RESULT: " + ("OK" if not errors else f"{len(errors)} FAILURE(S)"))
    (RESULTS / "verification.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print("\n".join(lines[-4:]))
    if errors:
        raise SystemExit(1)


if __name__ == "__main__":
    main()
