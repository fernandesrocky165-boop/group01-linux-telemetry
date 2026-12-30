# Individual Contribution Log – Rocky Tipan Fernandes

- **Intern Name:** Rocky Tipan Fernandes
- **Intern ID:** `2407`
- **Group:** Group 01 – Security Operations Centre & Automated Incident Response Platform
- **Assigned Ownership:** Linux Telemetry
- **Target Branch in Team Repo:** `feat/linux-telemetry`

## Completed Deliverables (as of 19 December 2026)

| File / Artifact | Purpose | Verification |
| :--- | :--- | :--- |
| `linux_telemetry/schema.py` | ECS-aligned normalized event contract, sanitizer, IP/timestamp validation, deterministic SHA-256 `event_id` | Covered by `test_linux_telemetry.py` |
| `linux_telemetry/parsers.py` | Parsers for `auth.log`, `auditd` (with hex `PROCTITLE` decoding), UFW/iptables firewall, Wazuh JSON | 9 parser tests passed |
| `linux_telemetry/collector.py` | Incremental tailer, atomic checkpointing, dedup ring buffer, offline buffering/replay, DLQ, OpenSearch/HTTP sinks | 4 resilience tests passed |
| `linux_telemetry/health.py` | Throughput (EPS), parse success rate, DLQ count, p50/p95/p99 latency tracker | Verified via `run_demo.py` |
| `linux_telemetry/synthetic_generator.py` | Deterministic 420-event harmless synthetic Linux log generator (`seed=2407`) + separate `ground_truth.jsonl` | Verified reproducible |
| `linux_telemetry/detector_preview.py` | Local rule evaluation harness for Precision/Recall/F1 scoring | `1.0000` on canonical synthetic set |
| `linux_telemetry/cli.py` | CLI (`generate`, `collect`, `evaluate`) | Verified end-to-end |
| `rules/linux_detection_rules.json` + `configs/wazuh_linux_rules.xml` | 8 Linux detection rules mapped to MITRE ATT&CK | Mapped 1:1 |
| `configs/auditd_linux_telemetry.rules`, `rsyslog_forward.conf`, `wazuh_localfile_snippet.xml` | Ready-to-deploy lab VM telemetry configs | Reviewed |
| `scripts/run_demo.py` | One-command Meeting 2 demo script | Executed cleanly |
| `docs/*` | Architecture, threat model, team integration contracts, Meeting 2 script | Complete |

## Recommended Git Commit Sequence (Use Your Own GitHub Account!)

> **Reminder from RedKross Task 4 rubric:** Do NOT dump everything in one giant commit from one account. Commit cleanly on your own branch (`feat/linux-telemetry`) and open a Pull Request into `main` so your individual GitHub contribution score (10 marks) is clearly evidenced!

```bash
git checkout -b feat/linux-telemetry

git add linux_telemetry/__init__.py linux_telemetry/schema.py
git commit -m "feat(linux-telemetry): add ECS-aligned normalized event schema and sanitizer"

git add linux_telemetry/parsers.py
git commit -m "feat(linux-telemetry): add auth, auditd, firewall, and Wazuh JSON parsers"

git add linux_telemetry/collector.py linux_telemetry/health.py linux_telemetry/cli.py
git commit -m "feat(linux-telemetry): add checkpointed collector with buffering, replay, and DLQ"

git add linux_telemetry/synthetic_generator.py linux_telemetry/detector_preview.py rules/ configs/
git commit -m "feat(linux-telemetry): add synthetic generator, 8 detection rules, and VM configs"

git add tests/ scripts/run_demo.py README.md requirements.txt .env.example .gitignore docs/
git commit -m "test(linux-telemetry): add unit/resilience tests, demo runner, and documentation"

git push -u origin feat/linux-telemetry
```

## Remaining Milestones

- **20 Dec 2026 (Meeting 2):** Demo `scripts/run_demo.py`, align `POST /api/v1/events/ingest` with Anusha & OpenSearch index mapping with Deepika.
- **29 Dec 2026 (Meeting 3):** Integrate with live isolated Linux VM (`auditd` + Wazuh agent), test noisy benign events to measure realistic false positives, and run joint restart/rollback drills with Pratik.
- **5 Jan 2027 (Final Submission):** Record Rocky's 3–4 minute section of the 20–30 minute group video and verify final commit/PR attribution before repo handover.
