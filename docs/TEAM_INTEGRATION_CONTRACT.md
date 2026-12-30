# Group 01 – Team Integration Contract

This document defines the exact JSON envelope and integration touchpoints between **Rocky Tipan Fernandes (Linux Telemetry)** and every other Group 01 member.

## 1. Shared Normalized Event Envelope (`schema_version: "1.0.0"`)

```json
{
  "schema_version": "1.0.0",
  "event_id": "lnx-a1b2c3d4e5f6789012345678",
  "timestamp": "2026-12-19T08:15:23.000Z",
  "ingested_at": "2026-12-19T08:15:23.012Z",
  "source_os": "linux",
  "collector": "group01-linux-telemetry",
  "log_source": "auth",
  "host": {"hostname": "web-lnx-01", "env": "lab"},
  "event": {
    "category": "authentication",
    "action": "ssh_login",
    "outcome": "failure",
    "severity_hint": 4,
    "message": "Failed password for invalid user admin from 203.0.113.42 port 55210 ssh2",
    "raw_line": "2026-12-19T08:15:23Z web-lnx-01 sshd[1234]: Failed password ..."
  },
  "user": {"name": "admin"},
  "process": {"name": "sshd", "pid": 1234},
  "network": {"src_ip": "203.0.113.42", "src_port": 55210, "dst_port": 22, "protocol": "tcp"},
  "file": {},
  "tags": ["linux", "auth", "ssh_failed", "invalid_user"],
  "mitre_hints": ["T1110.001"]
}
```

## 2. Teammate Handoff Matrix

| Intern ID | Teammate | Ownership | Integration Contract with Linux Telemetry |
| :--- | :--- | :--- | :--- |
| `2401` | imran gulam kadir khan | Windows telemetry | Reuse the same top-level keys (`event_id`, `timestamp`, `host`, `event`, `user`, `process`, `network`, `file`, `tags`, `mitre_hints`) with `source_os: "windows"` and prefix `win-` on `event_id`. |
| `2413` | Anusha Manjrekar | Correlation engine | Subscribe to `normalized_events.jsonl` or expose `POST /api/v1/events/ingest` accepting `{"events": [...]}`. Deduplicate by `event_id`. Import the 8 rules from `rules/linux_detection_rules.json` (plus `correlation_hint` windowing). |
| `2419` | Dany Geo Johnson | Threat enrichment | Enrich `network.src_ip`, `network.dst_ip`, `user.name`, and `file.sha256` (populated on Wazuh FIM events). Keep `event_id` unchanged when writing back enriched records. |
| `2427` | Anju Anju | Incident workflow | Use each rule's `recommended_action` (e.g., `approval_gated_block_src_ip`, `approval_gated_isolate_host`) as input to approval-gated containment playbooks. Never auto-isolate without analyst sign-off. |
| `2438` | Deepika S | Dashboard / API | Point `HttpBatchSink` with `--opensearch-index group01-linux-telemetry` at OpenSearch (`_bulk` uses `event_id` as `_id`). Also ingest `state/metrics.json` for collector health panels (EPS, DLQ, p50/p95/p99 latency). |
| `2442` | Pratik Prakash Chile | Validation and resilience | Combine Rocky's **420 labelled Linux events** (`ground_truth.jsonl`, `seed=2407`) with Imran's Windows + network events to exceed the **1,000-event** acceptance criterion. Run kill/restart & outage tests against `LinuxTelemetryCollector` (`offsets.json`, `buffer.jsonl`, `dlq.jsonl`). |

## 3. Target Contribution Toward Group 01 Acceptance Criteria

| Group 01 Criterion | Target | Rocky's Contribution (Linux Telemetry) |
| :--- | :--- | :--- |
| Detection rules | 20 total | **8 rules** (`LNX-001`–`LNX-008` in JSON + Wazuh XML `100101`–`100108`) |
| Labelled synthetic events | 1,000 total | **420 events** (`seed=2407`, reproducible via CLI) |
| Incident scenarios | 10 total | **8 Linux scenarios** ready for multi-step correlation |
| Precision / recall & latency | Required | Automated reporter in `health.py` & `detector_preview.py` (`p50/p95/p99`) |
| Restart recovery & rollback | Required | Atomic `offsets.json` checkpointing, `buffer.jsonl` replay, `reset_state()` rollback |
