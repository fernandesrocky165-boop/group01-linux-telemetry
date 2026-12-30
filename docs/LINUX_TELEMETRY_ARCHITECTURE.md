# Linux Telemetry Architecture & Threat Model

**Owner:** Rocky Tipan Fernandes (Intern ID: `2407`)  
**Group:** Group 01 – Security Operations Centre & Automated Incident Response Platform  
**Schema Version:** `1.0.0`

## 1. Data Flow Diagram

```mermaid
flowchart LR
    A["Linux Lab Sources<br/>auth.log / auditd / UFW / Wazuh JSON"] --> B["Path & Size Checks<br/>+ Sanitizer"]
    B --> C["Source Parsers<br/>(auth / auditd / fw / wazuh)"]
    C -->|Valid| D["ECS-Aligned Schema<br/>+ SHA-256 event_id"]
    C -->|Malformed| E["DLQ<br/>(state/dlq.jsonl)"]
    D --> F["Dedup Ring Buffer<br/>+ Atomic Offsets"]
    F --> G{"Downstream Sink<br/>Healthy?"}
    G -->|Yes| H["JSONL / Correlation API<br/>/ OpenSearch _bulk"]
    G -->|No| I["Offline Buffer<br/>(state/buffer.jsonl)"]
    I -->|On Recovery| H
```

## 2. Design Decisions & Reasoning

1. **Deterministic `event_id` (`lnx-<sha256[:24]>`):**
   Computed from `hostname | log_source | timestamp | extra_key | raw_line`. Allows idempotent ingestion across collector restarts, buffer replays, and OpenSearch `_bulk` (`_id = event_id`) without duplicating incidents.
2. **Pure Python Standard Library Core:**
   Eliminates dependency drift across Windows/Linux teammates and makes every parsing and resilience mechanism auditable during the viva.
3. **Atomic Checkpoint Persistence (`offsets.json.tmp` → `os.replace()`):**
   Prevents partial/corrupt checkpoint files if the process is terminated mid-write.
4. **File Rotation Handling:**
   If `file_size < saved_offset`, the collector assumes `logrotate`/truncation occurred and safely restarts reading from byte `0`.
5. **Hex-Encoded `auditd` Decoding:**
   Real Linux `auditd` often hex-encodes `PROCTITLE` and `EXECVE` arguments containing spaces or special characters. `_decode_audit_hex()` decodes NUL-separated argv strings safely before running MITRE keyword hints.
6. **Separation of Ground Truth:**
   `ground_truth.jsonl` is stored separately from raw log files so parsers and detection rules never cheat by reading labels.

## 3. Threat Model & Implemented Security Controls

| Threat | Mitigation Implemented |
| :--- | :--- |
| **Log injection / ANSI terminal spoofing** | `sanitize_text()` strips control chars (`\x00-\x1f`, `\x7f`), collapses `\r`/`\n`, and caps field length. |
| **Oversized log line DoS / memory exhaustion** | `MAX_RAW_LINE_LEN = 4096` rejects abusive lines straight to DLQ; seen-ID buffer is bounded (`maxlen=10,000`). |
| **Symlink following / arbitrary file read** | `_check_safe_input_path()` refuses symlinks by default (`allow_symlinks=False`). |
| **Hardcoded credentials in GitHub** | `HttpBatchSink` reads bearer tokens strictly from env var (`SOC_API_TOKEN`); `.env` is gitignored. |
| **Event loss during collector crash or sink outage** | Atomic `offsets.json` + durable `buffer.jsonl` + `replay_buffer()`. |
| **Alert tampering / duplicate replay flooding** | Deterministic SHA-256 `event_id` deduplicates replayed events locally and at OpenSearch `_bulk`. |

## 4. Known Limitations & Future Improvements

1. **Single-host tailing & bounded dedup window:** `seen_ids` holds the most recent 10,000 IDs in JSON; high-volume fleets should migrate state to SQLite/WAL or Redis.
2. **No live `journald` native C-binding reader yet:** Current deployment exports `journald` via `rsyslog`/Wazuh or reads flat log files.
3. **Rule evaluation is stateless locally:** Threshold/sequence correlation (e.g., 5 SSH failures within 120s followed by 1 success) is intentionally delegated to Anusha Manjrekar's correlation engine.
4. **TLS verification for `rsyslog` forwarding:** `configs/rsyslog_forward.conf` provides a lab template; production deployment must add mutual TLS (`gtls`).
5. **Synthetic precision/recall ceiling:** Synthetic tests verify contract correctness (1.00 F1 on canonical inputs) and must be supplemented with noisy red-team/benign lab logs for Meeting 3 (29 Dec 2026).
