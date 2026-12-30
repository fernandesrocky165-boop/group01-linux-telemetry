# Meeting 2 (20 December 2026) – Demo Script & Viva Cheat Sheet

**Presenter:** Rocky Tipan Fernandes (`2407`) — Group 01 Linux Telemetry  
**Target Duration:** ~3–4 minutes

## 1. Live Demo Flow (Terminal Commands)

Run inside `group01-linux-telemetry/`:

```powershell
# Step 1: Show automated tests passing (13/13)
py -m unittest discover -s tests -v

# Step 2: Run the end-to-end live demo
py scripts/run_demo.py
```

**What to point out as each step prints:**
1. **Synthetic Dataset (`420` events):** Generated with `seed=2407`, covering `auth.log`, `auditd.log`, `firewall.log`, and `wazuh_alerts.jsonl` — zero real credentials or malware, labels kept separate in `ground_truth.jsonl`.
2. **Crash / Restart Recovery:** Ingested first `40` lines of `auth.log`, created a brand-new collector instance simulating restart, ingested remaining `50` lines → `90 == 90`, zero loss, zero duplicates. *(Note: the final JSON `events_emitted: 383` is the counter for the **restarted** instance; adding the `40` from Phase A gives `423` total records written to `normalized_events.jsonl`: 420 synthetic + 2 outage replay + 1 sanitized.)*
3. **Offline Buffering & Replay:** Simulated HTTP 503 outage → `2` events saved to `state/buffer.jsonl` → sink recovered → `2` events replayed automatically and buffer cleared.
4. **Security Hardening (DLQ + Sanitization):** Malformed line isolated to `state/dlq.jsonl` instead of crashing; ANSI escape `\x1b[31m` stripped cleanly.
5. **Metrics & Rule Evaluation:** Throughput `1,213 eps`, parse latency `p50=0.134ms / p95=0.179ms / p99=0.282ms`, all 8 Linux rules (`LNX-001`–`LNX-008`) triggered accurately.

---

## 2. Likely Viva Questions & Crisp Answers

**Q1: Why compute a deterministic SHA-256 `event_id` instead of using a random UUID?**  
A: Random UUIDs break idempotency on restart or replay — the same log line would look like a brand-new event and create duplicate alerts. Hashing `(hostname, log_source, timestamp, extra_key, raw_line)` guarantees retries, restarts, and OpenSearch `_bulk` (`_id = event_id`) deduplicate safely.

**Q2: How do you prevent losing data or corrupting state if the collector crashes mid-write?**  
A: `offsets.json` is written atomically via temp file + `os.replace()`. Byte offsets advance per line, and if the downstream sink raises `SinkError`, events spill to `buffer.jsonl` for `replay_buffer()` once connectivity returns.

**Q3: What happens when Linux `logrotate` truncates `auth.log`?**  
A: In `collector.py`, if `file_size < saved_offset`, the collector detects the file shrunk and resets offset to `0` rather than getting stuck past EOF.

**Q4: Why is `precision = 1.0, recall = 1.0` not the whole story?**  
A: Those numbers are measured against canonical synthetic fixtures (`seed=2407`) to prove our parsers, normalization, and rules work end-to-end. On real/noisy Linux traffic (authorized `sudo`, maintenance cron edits, internal scans), false positives will appear until tuned with allowlists and Anusha's stateful correlation engine.

**Q5: How do you protect against log injection or malicious log files?**  
A: `sanitize_text()` strips control chars (`\x00-\x1f`, `\x7f`), flattens `\r`/`\n`, and caps field length; `MAX_RAW_LINE_LEN = 4096` sends oversized lines to DLQ; symlinks are refused by default; API tokens come strictly from env vars (`SOC_API_TOKEN`).

**Q6: How could someone ask you to modify the code live during the viva?**
- **Add a new suspicious command keyword:** Edit `_SUSPICIOUS_CMD_KEYWORDS` in `linux_telemetry/parsers.py` (e.g., add `("whoami", "T1033")`).
- **Add a new sensitive path:** Edit `_SENSITIVE_PATHS` in `linux_telemetry/parsers.py` (e.g., add `"/etc/passwd": ("T1087.001", 6, "discovery")`).
- **Change SSH brute-force severity or rule match:** Edit `LNX-001` in `rules/linux_detection_rules.json` and re-run `py scripts/run_demo.py`.
- **Change the synthetic dataset size/ratio:** Pass `--count 600` to `py -m linux_telemetry.cli generate` or adjust `benign_target = int(total_events * 0.70)` in `synthetic_generator.py`.
