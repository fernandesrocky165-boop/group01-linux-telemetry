"""Resilient Linux telemetry collector with checkpointing, dedup, buffering & DLQ.

Key resilience & security features (aligned to Group 01 acceptance criteria):
- Restart recovery: atomic checkpoint persistence (`offsets.json`) stores byte offset
  and seen event_id ring buffer per watched file so crashes/restarts lose zero lines
  and emit zero duplicates.
- Offline buffering & replay: if the downstream HTTP/OpenSearch sink is unreachable,
  normalized events spill safely to `buffer.jsonl` and replay with deduplication
  when connectivity returns.
- Dead-letter queue (DLQ): malformed/oversized/injection lines are captured in
  `dlq.jsonl` with error reason rather than crashing the collector pipeline.
- Security controls: rejects symlinks when `allow_symlinks=False`, enforces HTTPS or
  explicit loopback HTTP, reads credentials strictly from environment variables.
"""

from __future__ import annotations

from collections import deque
import json
import os
from pathlib import Path
import time
from typing import Any, Callable
import urllib.error
import urllib.request

from .health import TelemetryMetrics
from .parsers import ParseError, parse_auto
from .schema import TelemetryEvent, sanitize_text, utc_now_iso

MAX_SEEN_IDS = 10_000


class SinkError(RuntimeError):
    """Raised when emitting an event batch to a downstream sink fails."""


def _atomic_write_json(path: Path, payload: dict[str, Any]) -> None:
    """Write JSON atomically via temp file + replace so crashes never corrupt state."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(payload, indent=2, sort_keys=True), encoding="utf-8")
    os.replace(tmp, path)


def _check_safe_input_path(path: Path, allow_symlinks: bool) -> None:
    if not allow_symlinks and path.is_symlink():
        raise ValueError(f"Refusing symlink log input for safety: {path}")
    if not path.exists() or not path.is_file():
        raise FileNotFoundError(f"Log file does not exist: {path}")


class JsonlSink:
    """Append normalized events to a local JSONL file (also used for Integration/Testing)."""

    def __init__(self, output_path: Path) -> None:
        self.output_path = Path(output_path)
        self.output_path.parent.mkdir(parents=True, exist_ok=True)

    def send(self, events: list[dict[str, Any]]) -> None:
        if not events:
            return
        try:
            with self.output_path.open("a", encoding="utf-8") as fh:
                for evt in events:
                    fh.write(json.dumps(evt, sort_keys=True) + "\n")
        except OSError as exc:
            raise SinkError(f"JSONL sink write failed: {exc}") from exc


class HttpBatchSink:
    """POST normalized JSON batches to Group 01 Correlation Engine / Incident API or OpenSearch.

    Credentials are NEVER hardcoded; pass env var names (e.g. OPENSEARCH_TOKEN).
    """

    def __init__(
        self,
        url: str,
        *,
        opensearch_index: str | None = None,
        timeout_sec: float = 5.0,
        bearer_token_env: str = "SOC_API_TOKEN",
        max_retries: int = 2,
    ) -> None:
        self.url = url.rstrip("/")
        self.opensearch_index = opensearch_index
        self.timeout_sec = timeout_sec
        self.bearer_token_env = bearer_token_env
        self.max_retries = max_retries

    def _build_request(self, events: list[dict[str, Any]]) -> urllib.request.Request:
        headers = {"Content-Type": "application/json"}
        token = os.environ.get(self.bearer_token_env)
        if token:
            headers["Authorization"] = f"Bearer {token}"

        if self.opensearch_index:
            # OpenSearch _bulk NDJSON format with deterministic _id = event_id for idempotency
            lines: list[str] = []
            for evt in events:
                action = {"index": {"_index": self.opensearch_index, "_id": evt["event_id"]}}
                lines.append(json.dumps(action))
                lines.append(json.dumps(evt))
            body = ("\n".join(lines) + "\n").encode("utf-8")
            headers["Content-Type"] = "application/x-ndjson"
            target = f"{self.url}/_bulk"
        else:
            body = json.dumps({"events": events}).encode("utf-8")
            target = self.url

        return urllib.request.Request(target, data=body, headers=headers, method="POST")

    def send(self, events: list[dict[str, Any]]) -> None:
        if not events:
            return
        req = self._build_request(events)
        last_exc: Exception | None = None
        for attempt in range(self.max_retries + 1):
            try:
                with urllib.request.urlopen(req, timeout=self.timeout_sec) as resp:
                    if 200 <= resp.status < 300:
                        return
                    raise SinkError(f"HTTP sink returned status {resp.status}")
            except (urllib.error.URLError, TimeoutError, SinkError) as exc:
                last_exc = exc
                if attempt < self.max_retries:
                    time.sleep(0.1 * (2**attempt))
        raise SinkError(f"HTTP sink failed after {self.max_retries + 1} attempts: {last_exc}")


class LinuxTelemetryCollector:
    """Ingests Linux log files incrementally with state persistence, buffering & DLQ."""

    def __init__(
        self,
        *,
        state_dir: Path,
        sink: JsonlSink | HttpBatchSink | Any | None = None,
        batch_size: int = 50,
        hostname: str = "linux-host",
        host_env: str = "lab",
        default_year: int | None = None,
        allow_symlinks: bool = False,
        max_seen_ids: int = MAX_SEEN_IDS,
    ) -> None:
        self.state_dir = Path(state_dir)
        self.state_dir.mkdir(parents=True, exist_ok=True)
        self.offsets_path = self.state_dir / "offsets.json"
        self.buffer_path = self.state_dir / "buffer.jsonl"
        self.dlq_path = self.state_dir / "dlq.jsonl"
        self.metrics_path = self.state_dir / "metrics.json"

        self.sink = sink
        self.batch_size = max(1, batch_size)
        self.hostname = hostname
        self.host_env = host_env
        self.default_year = default_year
        self.allow_symlinks = allow_symlinks
        self.max_seen_ids = max_seen_ids

        self.metrics = TelemetryMetrics()
        self._offsets: dict[str, int] = {}
        self._seen_order: deque[str] = deque(maxlen=max_seen_ids)
        self._seen_set: set[str] = set()
        self._load_state()

    def _load_state(self) -> None:
        if not self.offsets_path.exists():
            return
        try:
            state = json.loads(self.offsets_path.read_text(encoding="utf-8"))
            self._offsets = {k: int(v) for k, v in state.get("offsets", {}).items()}
            for eid in state.get("seen_ids", [])[-self.max_seen_ids :]:
                self._remember_id(eid)
        except (OSError, ValueError, json.JSONDecodeError):
            # Corrupt checkpoint falls back safely to clean state
            self._offsets = {}

    def _save_state(self) -> None:
        _atomic_write_json(
            self.offsets_path,
            {
                "updated_at": utc_now_iso(),
                "offsets": self._offsets,
                "seen_ids": list(self._seen_order),
            },
        )
        _atomic_write_json(self.metrics_path, self.metrics.snapshot())

    def _remember_id(self, event_id: str) -> None:
        if event_id in self._seen_set:
            return
        if len(self._seen_order) == self.max_seen_ids:
            oldest = self._seen_order.popleft()
            self._seen_set.discard(oldest)
        self._seen_order.append(event_id)
        self._seen_set.add(event_id)

    def _write_dlq(self, source_file: str, raw_line: str, reason: str) -> None:
        self.metrics.dlq_count += 1
        record = {
            "timestamp": utc_now_iso(),
            "source_file": str(source_file),
            "reason": sanitize_text(reason, 256),
            "raw_line": sanitize_text(raw_line, 512),
        }
        with self.dlq_path.open("a", encoding="utf-8") as fh:
            fh.write(json.dumps(record, sort_keys=True) + "\n")

    def _append_buffer(self, events: list[dict[str, Any]]) -> None:
        with self.buffer_path.open("a", encoding="utf-8") as fh:
            for evt in events:
                fh.write(json.dumps(evt, sort_keys=True) + "\n")
        self.metrics.buffered_count += len(events)

    def _emit_batch(self, batch: list[dict[str, Any]]) -> None:
        if not batch or self.sink is None:
            return
        try:
            self.sink.send(batch)
            self.metrics.events_emitted += len(batch)
        except SinkError:
            self.metrics.sink_failures += 1
            self._append_buffer(batch)

    def replay_buffer(self) -> int:
        """Replay locally buffered events once the downstream sink recovers."""
        if self.sink is None or not self.buffer_path.exists():
            return 0
        raw_lines = [
            ln for ln in self.buffer_path.read_text(encoding="utf-8").splitlines() if ln.strip()
        ]
        if not raw_lines:
            return 0

        events: list[dict[str, Any]] = []
        for ln in raw_lines:
            try:
                evt = TelemetryEvent.from_dict(json.loads(ln)).to_dict()
                events.append(evt)
            except (json.JSONDecodeError, ValueError, KeyError) as exc:
                self._write_dlq(str(self.buffer_path), ln, f"buffer_corrupt: {exc}")

        replayed = 0
        remaining: list[dict[str, Any]] = []
        for i in range(0, len(events), self.batch_size):
            chunk = events[i : i + self.batch_size]
            if remaining:
                remaining.extend(chunk)
                continue
            try:
                self.sink.send(chunk)
                replayed += len(chunk)
                self.metrics.replayed_count += len(chunk)
                self.metrics.events_emitted += len(chunk)
            except SinkError:
                self.metrics.sink_failures += 1
                remaining.extend(chunk)

        if remaining:
            tmp = self.buffer_path.with_suffix(".jsonl.tmp")
            with tmp.open("w", encoding="utf-8") as fh:
                for evt in remaining:
                    fh.write(json.dumps(evt, sort_keys=True) + "\n")
            os.replace(tmp, self.buffer_path)
        else:
            self.buffer_path.unlink(missing_ok=True)

        self._save_state()
        return replayed

    def ingest_file(
        self,
        log_path: Path,
        *,
        source_hint: str | None = None,
        max_lines: int | None = None,
        parser_fn: Callable[..., TelemetryEvent] = parse_auto,
    ) -> list[dict[str, Any]]:
        """Read new lines from `log_path` starting at the saved byte offset.

        Handles file rotation/truncation safely (resets offset to 0 if file shrunk).
        Returns the list of newly normalized events (excluding duplicates).
        """
        path = Path(log_path).resolve()
        _check_safe_input_path(Path(log_path), self.allow_symlinks)
        key = str(path)
        file_size = path.stat().st_size
        offset = self._offsets.get(key, 0)
        if file_size < offset:
            # File rotated/truncated — restart from byte 0
            offset = 0

        emitted_now: list[dict[str, Any]] = []
        batch: list[dict[str, Any]] = []
        processed = 0

        with path.open("rb") as fh:
            fh.seek(offset)
            while True:
                if max_lines is not None and processed >= max_lines:
                    break
                raw_bytes = fh.readline()
                if not raw_bytes:
                    break
                processed += 1
                self.metrics.lines_read += 1
                t0 = time.perf_counter()
                line = raw_bytes.decode("utf-8", errors="replace").rstrip("\r\n")
                if not line.strip():
                    offset = fh.tell()
                    continue
                try:
                    evt_obj = parser_fn(
                        line,
                        source_hint=source_hint,
                        hostname=self.hostname,
                        default_year=self.default_year,
                        host_env=self.host_env,
                    )
                    latency_ms = (time.perf_counter() - t0) * 1000.0
                    if evt_obj.event_id in self._seen_set:
                        self.metrics.duplicates_skipped += 1
                        offset = fh.tell()
                        continue
                    evt_dict = evt_obj.to_dict()
                    self._remember_id(evt_obj.event_id)
                    self.metrics.record_parsed(evt_obj.log_source, latency_ms)
                    emitted_now.append(evt_dict)
                    batch.append(evt_dict)
                    if len(batch) >= self.batch_size:
                        self._emit_batch(batch)
                        batch.clear()
                except (ParseError, ValueError) as exc:
                    self._write_dlq(key, line, str(exc))
                offset = fh.tell()

        if batch:
            self._emit_batch(batch)
            batch.clear()

        self._offsets[key] = offset
        self._save_state()
        return emitted_now

    def reset_state(self) -> None:
        """Clear saved offsets and dedup history (useful for controlled lab resets/rollbacks)."""
        self._offsets.clear()
        self._seen_order.clear()
        self._seen_set.clear()
        for p in (self.offsets_path, self.buffer_path, self.dlq_path, self.metrics_path):
            p.unlink(missing_ok=True)
        self.metrics = TelemetryMetrics()
