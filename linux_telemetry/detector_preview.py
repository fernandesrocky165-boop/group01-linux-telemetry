"""Lightweight local rule evaluator for precision/recall verification of Linux telemetry.

Note: This is a validation helper for Rocky's telemetry subsystem; full stateful
multi-event correlation and deduplication belong to Anusha's correlation engine.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any


def _get_nested(doc: dict[str, Any], dotted_key: str) -> Any:
    cur: Any = doc
    for part in dotted_key.split("."):
        if not isinstance(cur, dict) or part not in cur:
            return None
        cur = cur[part]
    return cur


def _matches_clause(event: dict[str, Any], key: str, expected: Any) -> bool:
    if key == "tags_contains":
        return expected in (event.get("tags") or [])
    if key == "mitre_contains":
        return expected in (event.get("mitre_hints") or [])
    if key.endswith("_contains"):
        field_key = key[: -len("_contains")]
        val = _get_nested(event, field_key)
        return val is not None and str(expected).lower() in str(val).lower()
    return _get_nested(event, key) == expected


def event_matches_rule(event: dict[str, Any], rule: dict[str, Any]) -> bool:
    rule_src = rule.get("log_source", "any")
    if rule_src != "any" and event.get("log_source") != rule_src:
        return False

    match_spec = rule.get("match") or {}
    for key, expected in match_spec.items():
        if key == "any_of":
            if not any(
                all(_matches_clause(event, ck, cv) for ck, cv in clause.items())
                for clause in expected
            ):
                return False
        else:
            if not _matches_clause(event, key, expected):
                return False
    return True


def load_rules(rules_path: Path) -> list[dict[str, Any]]:
    data = json.loads(Path(rules_path).read_text(encoding="utf-8"))
    return list(data["rules"])


def evaluate_against_ground_truth(
    events: list[dict[str, Any]],
    ground_truth_path: Path,
    rules_path: Path,
) -> dict[str, Any]:
    """Compare rule matches against separate ground_truth.jsonl without label leakage."""
    rules = load_rules(rules_path)
    truth_rows = [
        json.loads(ln)
        for ln in Path(ground_truth_path).read_text(encoding="utf-8").splitlines()
        if ln.strip()
    ]

    # Map normalized events back to source order by (log_source, raw_line[:120]).
    # Multiple events sharing the same preview are tracked via a queue so every
    # labelled event is scored once without accidental overwrites.
    matched_by_preview: dict[tuple[str, str], list[list[str]]] = {}
    for evt in events:
        raw_prev = str(evt.get("event", {}).get("raw_line", ""))[:120]
        src = str(evt.get("log_source", ""))
        hits = [r["id"] for r in rules if event_matches_rule(evt, r)]
        matched_by_preview.setdefault((src, raw_prev), []).append(hits)

    tp = fp = tn = fn = 0
    rule_hits: dict[str, int] = {r["id"]: 0 for r in rules}
    missed_examples: list[dict[str, Any]] = []

    for row in truth_rows:
        key = (row["log_source"], row["raw_preview"])
        bucket = matched_by_preview.get(key)
        hits = bucket.pop(0) if bucket else []
        predicted_malicious = bool(hits)
        actual_malicious = row["label"] == "malicious"
        for rid in hits:
            rule_hits[rid] += 1

        if actual_malicious and predicted_malicious:
            tp += 1
        elif not actual_malicious and predicted_malicious:
            fp += 1
        elif not actual_malicious and not predicted_malicious:
            tn += 1
        else:
            fn += 1
            if len(missed_examples) < 5:
                missed_examples.append(row)

    precision = (tp / (tp + fp)) if (tp + fp) else 0.0
    recall = (tp / (tp + fn)) if (tp + fn) else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) else 0.0

    return {
        "total_scored": tp + fp + tn + fn,
        "true_positives": tp,
        "false_positives": fp,
        "true_negatives": tn,
        "false_negatives": fn,
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1_score": round(f1, 4),
        "rule_hits": rule_hits,
        "missed_examples": missed_examples,
    }
