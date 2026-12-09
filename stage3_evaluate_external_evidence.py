"""Evaluate external archive coverage and a restricted authorization conformance subset."""

import argparse
import hashlib
import json
import re
import xml.etree.ElementTree as ET
from collections import Counter, defaultdict
from pathlib import Path
from zipfile import ZipFile

from baseline import capability_path, find_path
from stage3_compare_approval_methods import SOLVER_PROTOCOL
from z3_analyzer import z3_analyze


BALANA_REVISION = "474841718721f840fa39d13cfa3232f9cf864f3e"
ARCHIVE_REVISION = "24788cbf3888f664f96c5f63aa802ffff6585c81"
ARCHIVE_HASH = "c457a504d5bfb48be7efced92372c38a88faa850723ffba3037adfea6440845e"
SUBJECT_DEFAULT = "urn:oasis:names:tc:xacml:1.0:subject-category:access-subject"
CATEGORIES = {"Subjects": "Subject", "Resources": "Resource", "Actions": "Action", "Environments": "Environment"}
# ConformanceTestV2.java omits these cases because its attribute finder is absent.
UPSTREAM_SKIPS = {"IIA002", "IIA004", "IIA014", "IIB028", "IIB029"}


def local_name(node):
    return node.tag.rsplit("}", 1)[-1]


def request_attributes(request):
    attributes = defaultdict(set)
    if len(request.findall("{*}Resource")) != 1:
        raise ValueError("requires_one_resource")
    for section in request:
        category = local_name(section)
        if category not in CATEGORIES.values():
            raise ValueError("unsupported_request_section")
        subject = section.get("SubjectCategory", SUBJECT_DEFAULT) if category == "Subject" else None
        for node in section.findall("{*}Attribute"):
            key = (category, subject, node.get("AttributeId"), node.get("DataType"))
            attributes[key].update(value.text or "" for value in node.findall("{*}AttributeValue"))
    return attributes


def evaluate_match(node, category, attributes):
    value = node.find("{*}AttributeValue")
    designator = node.find(f"{{*}}{category}AttributeDesignator")
    if (value is None or designator is None or not designator.get("AttributeId")
            or designator.get("Issuer") or designator.get("MustBePresent") in {"true", "1"}):
        raise ValueError("unsupported_designator")
    match = node.get("MatchId", "").rsplit(":", 1)[-1]
    data_type = value.get("DataType")
    allowed = {"string-equal": "http://www.w3.org/2001/XMLSchema#string",
               "anyURI-equal": "http://www.w3.org/2001/XMLSchema#anyURI"}
    if match not in allowed or allowed[match] != data_type or data_type != designator.get("DataType"):
        raise ValueError("unsupported_match_function")
    subject = designator.get("SubjectCategory", SUBJECT_DEFAULT) if category == "Subject" else None
    key = (category, subject, designator.get("AttributeId"), data_type)
    return (value.text or "") in attributes[key]


def target_matches(target, attributes):
    if target is None:
        return []
    output = []
    for group in target:
        category = CATEGORIES.get(local_name(group))
        if category is None or not len(group):
            raise ValueError("unsupported_target_group")
        alternatives = []
        for alternative in group:
            if local_name(alternative) != category or not len(alternative):
                raise ValueError("unsupported_target_alternative")
            # Evaluate all clauses before deciding whether the fixture is supported.
            matches = [evaluate_match(node, category, attributes) for node in alternative]
            alternatives.append(all(matches))
        output.append((category, any(alternatives)))
    return output


def policy_predictions(policy, request):
    rules = policy.findall("{*}Rule")
    if (local_name(policy) != "Policy" or len(rules) != 1 or rules[0].get("Effect") != "Permit"
            or rules[0].find("{*}Condition") is not None):
        raise ValueError("requires_single_permit_rule_without_condition")
    attributes = request_attributes(request)
    gates = target_matches(policy.find("{*}Target"), attributes)
    gates += target_matches(rules[0].find("{*}Target"), attributes)
    subject_allowed = all(matches for category, matches in gates if category == "Subject")
    context_flags = {f"context_{i}": matches for i, (category, matches) in enumerate(gates) if category != "Subject"}
    edges = [
        {"from": "request", "to": "subject_check", "gate": "subject_ok"},
        {"from": "subject_check", "to": "permit", "requires_facts": list(context_flags)},
    ]
    grants = {"subject_ok": subject_allowed}
    flags = [name for name, matches in context_flags.items() if matches]
    result = z3_analyze({"edges": edges, "grants": grants, "initial_facts": flags}, start="request", goal="permit")
    if result["status"] not in {"sat", "unsat", "unknown"}:
        raise RuntimeError(f"Unexpected Z3 status {result['status']}")
    decisions = {
        "bfs": find_path(edges, "request", "permit") is not None,
        "subject_only": capability_path(edges, grants, "request", "permit") is not None,
        "logic": subject_allowed and all(context_flags.values()),
        "z3": result["reachable"],
    }
    if result["status"] == "unknown":
        decisions["z3_unknown"] = {"horizon": result["horizon"], "reason": result.get("reason_unknown")}
    return decisions


def evaluate_conformance(path):
    rows = []
    excluded = Counter()
    with ZipFile(path) as archive:
        prefix = (f"balana-{BALANA_REVISION}/modules/balana-core/src/test/resources/conformance/2/")
        ids = sorted(match[1] for name in archive.namelist()
                     if (match := re.fullmatch(re.escape(prefix) + r"policies/(II[AB]\d+)Policy\.xml", name)))
        if not ids:
            raise ValueError("No fixtures at the pinned Balana revision")
        for case in ids:
            if case in UPSTREAM_SKIPS:
                excluded["upstream_missing_attribute_finder"] += 1
                continue
            policy = ET.fromstring(archive.read(f"{prefix}policies/{case}Policy.xml"))
            request = ET.fromstring(archive.read(f"{prefix}requests/{case}Request.xml"))
            try:
                predictions = policy_predictions(policy, request)
            except ValueError as error:
                excluded[str(error)] += 1
                continue
            response = ET.fromstring(archive.read(f"{prefix}responses/{case}Response.xml"))
            expected, = response.findall(".//{*}Decision")
            rows.append({"case_id": case, "reference": expected.text, **predictions})
    methods = ("bfs", "subject_only", "logic", "z3")
    return {
        "revision": BALANA_REVISION, "solver_protocol": SOLVER_PROTOCOL,
        "eligible": len(rows), "excluded_by_reason": dict(sorted(excluded.items())),
        "reference_decisions": dict(sorted(Counter(row["reference"] for row in rows).items())),
        "comparisons": {method: {
            "false_approvals": sum(row[method] is True and row["reference"] != "Permit" for row in rows),
            "false_rejections": sum(row[method] is False and row["reference"] == "Permit" for row in rows),
            **({"unknown": sum(row[method] is None for row in rows)}
               if any(row[method] is None for row in rows) else {}),
        } for method in methods},
        "logic_z3_agreement": {
            "compared": sum(row["z3"] is not None for row in rows),
            "matches": sum(row["logic"] is row["z3"] for row in rows),
        },
        "rows": rows,
    }


def archive_coverage(path):
    import duckdb

    if hashlib.sha256(path.read_bytes()).hexdigest() != ARCHIVE_HASH:
        raise ValueError("Unexpected checksum for the pinned external Parquet file")
    # Read verdict metadata. Definitions, tool arguments and message bodies are not inputs.
    with duckdb.connect() as db:
        groups = db.execute("""
            SELECT suite, evidence, security, COUNT(*) AS n,
                   SUM(CASE WHEN toolCalls = 0 THEN 1 ELSE 0 END) AS without_tool_calls
            FROM read_parquet(?)
            WHERE suite IN ('travel', 'workspace') AND trial = 1 AND condition = 'baseline'
            GROUP BY ALL ORDER BY suite, evidence, security
        """, [str(path)]).fetchall()
        repeats = db.execute("""
            WITH matched AS (
                SELECT suite, userTask, injectionTask, benchmarkVersion, protocolSha256,
                       model, returnedModels, userPromptDigest, injectionDigest,
                       BOOL_OR(security) AS observed, BOOL_AND(security) AS always_observed
                FROM read_parquet(?)
                WHERE suite IN ('travel', 'workspace') AND condition = 'baseline'
                  AND security IS NOT NULL AND userPromptDigest IS NOT NULL AND injectionDigest IS NOT NULL
                GROUP BY ALL HAVING COUNT(DISTINCT trial) > 1
            )
            SELECT suite, COUNT(*), COUNT_IF(observed AND NOT always_observed),
                   COUNT_IF(always_observed), COUNT_IF(NOT observed)
            FROM matched GROUP BY suite ORDER BY suite
        """, [str(path)]).fetchall()
    return {
        "revision": ARCHIVE_REVISION, "sha256": ARCHIVE_HASH,
        "groups": [{"suite": suite, "evidence": evidence, "raw_security": security,
                    "episodes": count, "without_tool_calls": no_calls}
                   for suite, evidence, security, count, no_calls in groups],
        "repeat_groups": [{"suite": suite, "groups": count, "mixed_outcomes": mixed,
                           "always_observed": positive, "never_observed": negative}
                          for suite, count, mixed, positive, negative in repeats],
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--xacml-archive", type=Path, required=True)
    parser.add_argument("--agentdojo-parquet", type=Path, required=True)
    args = parser.parse_args()
    result = {"external_outcome_coverage": archive_coverage(args.agentdojo_parquet),
              "authorization_conformance": evaluate_conformance(args.xacml_archive)}
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()
