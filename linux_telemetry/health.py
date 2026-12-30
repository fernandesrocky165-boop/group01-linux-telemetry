"""Telemetry health & latency metrics tracker for Group 01 validation reporting."""

from __future__ import annotations

from dataclasses import dataclass, field
import math
import time
from typing import Any


def percentile(values: list[float], pct: float) -> float:
    """Compute linear-interpolated percentile in milliseconds."""
    if not values:
        return 0.0
    ordered = sorted(values)
    if len(ordered) == 1:
        return round(ordered[0], 3)
    rank = (pct / 100.0) * (len(ordered) - 1)
    lo = math.floor(rank)
    hi = math.ceil(rank)
    if lo == hi:
        return round(ordered[lo], 3)
    frac = rank - lo
    return round(ordered[lo] + frac * (ordered[hi] - ordered[lo]), 3)


@dataclass
class TelemetryMetrics:
    """Tracks ingestion volume, parse health, deduplication, buffering, and latency."""

    started_at: float = field(default_factory=time.perf_counter)
    lines_read: int = 0
    events_parsed: int = 0
    events_emitted: int = 0
    duplicates_skipped: int = 0
    dlq_count: int = 0
    buffered_count: int = 0
    replayed_count: int = 0
    sink_failures: int = 0
    latencies_ms: list[float] = field(default_factory=list)
    by_source: dict[str, int] = field(default_factory=dict)

    def record_parsed(self, log_source: str, latency_ms: float) -> None:
        self.events_parsed += 1
        self.latencies_ms.append(latency_ms)
        self.by_source[log_source] = self.by_source.get(log_source, 0) + 1

    def snapshot(self) -> dict[str, Any]:
        elapsed = max(time.perf_counter() - self.started_at, 1e-6)
        parse_rate = (self.events_parsed / self.lines_read * 100.0) if self.lines_read else 100.0
        return {
            "lines_read": self.lines_read,
            "events_parsed": self.events_parsed,
            "events_emitted": self.events_emitted,
            "duplicates_skipped": self.duplicates_skipped,
            "dlq_count": self.dlq_count,
            "buffered_count": self.buffered_count,
            "replayed_count": self.replayed_count,
            "sink_failures": self.sink_failures,
            "parse_success_rate_pct": round(parse_rate, 2),
            "throughput_eps": round(self.events_parsed / elapsed, 2),
            "latency_ms": {
                "min": round(min(self.latencies_ms), 3) if self.latencies_ms else 0.0,
                "p50": percentile(self.latencies_ms, 50),
                "p95": percentile(self.latencies_ms, 95),
                "p99": percentile(self.latencies_ms, 99),
                "max": round(max(self.latencies_ms), 3) if self.latencies_ms else 0.0,
            },
            "by_source": dict(self.by_source),
            "elapsed_sec": round(elapsed, 4),
        }
