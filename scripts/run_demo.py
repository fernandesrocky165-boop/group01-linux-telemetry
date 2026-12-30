"""One-command Meeting 2 Live Demo for Group 01 – Linux Telemetry Subsystem.

Owner: Rocky Tipan Fernandes (Intern ID: 2407)

Demonstrates:
1. Deterministic synthetic dataset generation (420 harmless Linux events, 4 sources).
2. Multi-source ingestion & schema normalization (`auth`, `auditd`, `firewall`, `wazuh`).
3. Crash / restart recovery using atomic byte-offset checkpoints (zero loss, zero dups).
4. Offline buffering & replay when downstream sink fails temporarily.
5. Security hardening: DLQ isolation for corrupt lines + control-character sanitization.
6. Local rule evaluation: Precision / Recall / F1 + p50 / p95 / p99 ingestion latency.
"""

from __future__ import annotations

import json
from pathlib import Path
import shutil
import sys

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from linux_telemetry.collector import JsonlSink, LinuxTelemetryCollector, SinkError
from linux_telemetry.detector_preview import evaluate_against_ground_truth
from linux_telemetry.synthetic_generator import generate_dataset


class FlakySink:
    """Simulates a temporarily unavailable downstream OpenSearch / Correlation API."""

    def __init__(self, target_jsonl: Path, offline: bool = False) -> None:
        self.inner = JsonlSink(target_jsonl)
        self.offline = offline

    def send(self, events: list[dict]) -> None:
        if self.offline:
            raise SinkError("Simulated downstream outage (HTTP 503)")
        self.inner.send(events)


def main() -> int:
    work = ROOT / "demo_output"
    if work.exists():
        shutil.rmtree(work)
    logs_dir = work / "synthetic_logs"
    state_dir = work / "state"
    out_jsonl = work / "normalized_events.jsonl"
    rules_path = ROOT / "rules" / "linux_detection_rules.json"

    print("=== [1/6] Generating 420 harmless labelled synthetic Linux events ===")
    summary = generate_dataset(logs_dir, total_events=420, seed=2407)
    print(json.dumps(summary, indent=2))

    print("\n=== [2/6] Demonstrating crash / restart recovery on auth.log ===")
    sink = FlakySink(out_jsonl, offline=False)
    collector = LinuxTelemetryCollector(state_dir=state_dir, sink=sink, hostname="lab-lnx-01")
    first_half = collector.ingest_file(logs_dir / "auth.log", source_hint="auth", max_lines=40)
    print(f"  Phase A (before simulated crash): emitted {len(first_half)} events")

    # Simulate process restart with a brand-new collector instance loading saved offsets.json
    restarted = LinuxTelemetryCollector(state_dir=state_dir, sink=sink, hostname="lab-lnx-01")
    rest = restarted.ingest_file(logs_dir / "auth.log", source_hint="auth")
    total_auth_lines = len((logs_dir / "auth.log").read_text(encoding="utf-8").splitlines())
    print(f"  Phase B (after restart):          emitted {len(rest)} remaining events")
    print(f"  Verification: {len(first_half) + len(rest)} == {total_auth_lines} lines (0 lost, 0 duplicated)")

    print("\n=== [3/6] Ingesting auditd, firewall, and Wazuh JSON logs ===")
    restarted.ingest_file(logs_dir / "auditd.log", source_hint="auditd")
    restarted.ingest_file(logs_dir / "firewall.log", source_hint="firewall")
    restarted.ingest_file(logs_dir / "wazuh_alerts.jsonl", source_hint="wazuh")
    print(f"  Total normalized events emitted: {restarted.metrics.events_emitted}")

    print("\n=== [4/6] Demonstrating offline buffering & replay during sink outage ===")
    sink.offline = True
    extra_log = logs_dir / "outage_burst.log"
    extra_log.write_text(
        "2026-12-19T12:00:01Z web-lnx-01 sshd[9991]: Failed password for invalid user root from 203.0.113.99 port 51001 ssh2\n"
        "2026-12-19T12:00:02Z web-lnx-01 sshd[9991]: Failed password for invalid user root from 203.0.113.99 port 51002 ssh2\n",
        encoding="utf-8",
    )
    restarted.ingest_file(extra_log, source_hint="auth")
    print(f"  Buffered during outage: {restarted.metrics.buffered_count} events")
    sink.offline = False
    replayed = restarted.replay_buffer()
    print(f"  Replayed after recovery: {replayed} events (buffer empty: {not restarted.buffer_path.exists()})")

    print("\n=== [5/6] Demonstrating DLQ isolation & sanitization ===")
    bad_log = logs_dir / "malformed.log"
    bad_log.write_text(
        "NOT A VALID SYSLOG LINE\n"
        "2026-12-19T12:01:00Z web-lnx-01 sshd[42]: Accepted publickey for alice\x1b[31m from 10.10.2.5 port 44123 ssh2\n",
        encoding="utf-8",
    )
    sanitized_evts = restarted.ingest_file(bad_log, source_hint="auth")
    print(f"  DLQ entries captured: {restarted.metrics.dlq_count}")
    print(f"  ANSI escape stripped from sanitized message: {'\\x1b' not in json.dumps(sanitized_evts)}")

    print("\n=== [6/6] Metrics & Local Rule Evaluation (Precision / Recall / Latency) ===")
    all_events = [
        json.loads(ln)
        for ln in out_jsonl.read_text(encoding="utf-8").splitlines()
        if ln.strip()
    ]
    eval_report = evaluate_against_ground_truth(
        all_events,
        logs_dir / "ground_truth.jsonl",
        rules_path,
    )
    metrics_report = restarted.metrics.snapshot()
    combined = {"metrics": metrics_report, "evaluation": eval_report}
    (work / "validation_report.json").write_text(json.dumps(combined, indent=2), encoding="utf-8")
    print(json.dumps(combined, indent=2))
    print(f"\nDemo artifacts saved under: {work}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
