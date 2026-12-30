"""Normalized Linux telemetry event schema and security sanitization helpers.

Designed as an ECS-aligned JSON contract shared across Group 01:
- Imran (Windows telemetry) -> uses the same top-level envelope with source_os='windows'
- Anusha (Correlation engine) -> consumes normalized events keyed by deterministic event_id
- Dany (Threat enrichment) -> enriches network.src_ip / network.dst_ip / file.hash / user.name
- Anju (Incident workflow) -> consumes correlated alerts carrying event_id references & mitre_hints
- Deepika (Dashboard / OpenSearch) -> indexes directly into OpenSearch via bulk API
- Pratik (Validation & resilience) -> validates timestamps, latency fields, and replay dedup
"""

from __future__ import annotations

from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
import hashlib
import ipaddress
import re
from typing import Any

SCHEMA_VERSION = "1.0.0"
MAX_RAW_LINE_LEN = 4096
MAX_FIELD_LEN = 1024

# Control characters except tab/space (prevents log-injection / ANSI terminal spoofing)
_CTRL_CHARS_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")

VALID_LOG_SOURCES = frozenset({"auth", "auditd", "firewall", "wazuh", "syslog"})
VALID_OUTCOMES = frozenset({"success", "failure", "unknown"})
VALID_CATEGORIES = frozenset(
    {
        "authentication",
        "authorization",
        "process",
        "file",
        "network",
        "iam",
        "persistence",
        "tampering",
        "malware",
        "other",
    }
)


def sanitize_text(value: str | None, max_len: int = MAX_FIELD_LEN) -> str:
    """Strip unsafe control characters and cap length to prevent log injection/DoS."""
    if value is None:
        return ""
    cleaned = _CTRL_CHARS_RE.sub("", str(value)).replace("\r", " ").replace("\n", " ")
    cleaned = cleaned.strip()
    if len(cleaned) > max_len:
        return cleaned[: max_len - 3] + "..."
    return cleaned


def utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format with millisecond precision."""
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def normalize_timestamp(ts: str | datetime) -> str:
    """Normalize a datetime or ISO-8601 string into canonical UTC ISO-8601 ('...Z')."""
    if isinstance(ts, datetime):
        dt = ts if ts.tzinfo else ts.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")
    text = str(ts).strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    dt = datetime.fromisoformat(text)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def validate_ip(value: str | None) -> str | None:
    """Return canonical IP string if valid IPv4/IPv6, else None."""
    if not value:
        return None
    candidate = str(value).strip()
    try:
        return str(ipaddress.ip_address(candidate))
    except ValueError:
        return None


def compute_event_id(
    *,
    timestamp: str,
    hostname: str,
    log_source: str,
    raw_line: str,
    extra_key: str = "",
) -> str:
    """Compute a deterministic SHA-256 event ID for idempotent ingestion & replay dedup.

    Same log line from the same host at the same timestamp always hashes to the
    same event_id, so restarting the collector or replaying buffered events never
    creates duplicate records in the correlation engine or OpenSearch.
    """
    payload = "|".join([hostname, log_source, timestamp, extra_key, raw_line])
    digest = hashlib.sha256(payload.encode("utf-8", errors="replace")).hexdigest()
    return f"lnx-{digest[:24]}"


@dataclass
class TelemetryEvent:
    """Normalized Linux security event envelope (ECS-aligned)."""

    event_id: str
    timestamp: str
    ingested_at: str
    log_source: str
    host: dict[str, Any]
    event: dict[str, Any]
    user: dict[str, Any] = field(default_factory=dict)
    process: dict[str, Any] = field(default_factory=dict)
    network: dict[str, Any] = field(default_factory=dict)
    file: dict[str, Any] = field(default_factory=dict)
    tags: list[str] = field(default_factory=list)
    mitre_hints: list[str] = field(default_factory=list)
    schema_version: str = SCHEMA_VERSION
    source_os: str = "linux"
    collector: str = "group01-linux-telemetry"

    def validate(self) -> None:
        """Validate required fields and value domains before emitting to any sink."""
        if not self.event_id or not isinstance(self.event_id, str):
            raise ValueError("event_id must be a non-empty string")
        if self.log_source not in VALID_LOG_SOURCES:
            raise ValueError(f"Unsupported log_source: {self.log_source}")
        # Validate timestamps parse cleanly
        normalize_timestamp(self.timestamp)
        normalize_timestamp(self.ingested_at)
        if not self.host.get("hostname"):
            raise ValueError("host.hostname is required")
        category = self.event.get("category", "other")
        if category not in VALID_CATEGORIES:
            raise ValueError(f"Invalid event.category: {category}")
        outcome = self.event.get("outcome", "unknown")
        if outcome not in VALID_OUTCOMES:
            raise ValueError(f"Invalid event.outcome: {outcome}")
        severity = self.event.get("severity_hint", 1)
        if not isinstance(severity, int) or not (1 <= severity <= 10):
            raise ValueError(f"event.severity_hint must be int 1..10, got {severity!r}")
        for ip_key in ("src_ip", "dst_ip"):
            if ip_key in self.network and self.network[ip_key] is not None:
                if validate_ip(self.network[ip_key]) is None:
                    raise ValueError(f"Invalid IP address in network.{ip_key}: {self.network[ip_key]!r}")

    def to_dict(self) -> dict[str, Any]:
        """Serialize to a clean JSON-compatible dictionary."""
        self.validate()
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "TelemetryEvent":
        """Reconstruct and validate a TelemetryEvent from a dictionary."""
        evt = cls(
            event_id=data["event_id"],
            timestamp=normalize_timestamp(data["timestamp"]),
            ingested_at=normalize_timestamp(data.get("ingested_at", utc_now_iso())),
            log_source=data["log_source"],
            host=dict(data["host"]),
            event=dict(data["event"]),
            user=dict(data.get("user", {})),
            process=dict(data.get("process", {})),
            network=dict(data.get("network", {})),
            file=dict(data.get("file", {})),
            tags=list(data.get("tags", [])),
            mitre_hints=list(data.get("mitre_hints", [])),
            schema_version=data.get("schema_version", SCHEMA_VERSION),
            source_os=data.get("source_os", "linux"),
            collector=data.get("collector", "group01-linux-telemetry"),
        )
        evt.validate()
        return evt
