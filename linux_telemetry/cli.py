"""Command-line interface for Group 01 Linux Telemetry subsystem."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from .collector import HttpBatchSink, JsonlSink, LinuxTelemetryCollector
from .detector_preview import evaluate_against_ground_truth
from .synthetic_generator import generate_dataset


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="linux-telemetry",
        description="Group 01 Linux Telemetry Collector, Normalizer & Evaluator (Owner: Rocky Fernandes)",
    )
    sub = p.add_subparsers(dest="command", required=True)

    gen = sub.add_parser("generate", help="Generate deterministic labelled synthetic Linux logs.")
    gen.add_argument("--out", required=True, type=Path, help="Output directory for synthetic logs.")
    gen.add_argument("--count", type=int, default=420, help="Total synthetic events (default: 420).")
    gen.add_argument("--seed", type=int, default=2407, help="Random seed (default: 2407).")

    col = sub.add_parser("collect", help="Ingest a Linux log file with checkpointing & dedup.")
    col.add_argument("--input", required=True, type=Path, help="Input Linux log file path.")
    col.add_argument("--source", choices=["auth", "auditd", "firewall", "wazuh"], default=None)
    col.add_argument("--state-dir", type=Path, default=Path("state"))
    col.add_argument("--out-jsonl", type=Path, default=None, help="Local JSONL output sink.")
    col.add_argument("--sink-url", type=str, default=None, help="Optional HTTP/OpenSearch endpoint URL.")
    col.add_argument("--opensearch-index", type=str, default=None, help="OpenSearch index name if using OpenSearch.")
    col.add_argument("--hostname", type=str, default="linux-host")

    ev = sub.add_parser("evaluate", help="Score normalized JSONL against ground_truth.jsonl.")
    ev.add_argument("--events", required=True, type=Path, help="Normalized events JSONL file.")
    ev.add_argument("--truth", required=True, type=Path, help="ground_truth.jsonl file.")
    ev.add_argument("--rules", type=Path, default=Path("rules/linux_detection_rules.json"))
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    if args.command == "generate":
        summary = generate_dataset(args.out, total_events=args.count, seed=args.seed)
        print(json.dumps(summary, indent=2))
        return 0

    if args.command == "collect":
        if args.sink_url:
            sink = HttpBatchSink(args.sink_url, opensearch_index=args.opensearch_index)
        elif args.out_jsonl:
            sink = JsonlSink(args.out_jsonl)
        else:
            sink = JsonlSink(args.state_dir / "normalized_events.jsonl")
        collector = LinuxTelemetryCollector(
            state_dir=args.state_dir,
            sink=sink,
            hostname=args.hostname,
        )
        emitted = collector.ingest_file(args.input, source_hint=args.source)
        result = {"newly_emitted": len(emitted), "metrics": collector.metrics.snapshot()}
        print(json.dumps(result, indent=2))
        return 0

    if args.command == "evaluate":
        events = [
            json.loads(ln)
            for ln in args.events.read_text(encoding="utf-8").splitlines()
            if ln.strip()
        ]
        report = evaluate_against_ground_truth(events, args.truth, args.rules)
        print(json.dumps(report, indent=2))
        return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
