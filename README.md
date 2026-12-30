# Group 01 – Linux Telemetry Subsystem

**Project:** Security Operations Centre & Automated Incident Response Platform (RedKross Research Foundation – Task 4 Capstone)  
**Component Owner:** Rocky Tipan Fernandes (Intern ID: `2407`)  
**Scope:** Linux log ingestion, schema normalization, deterministic deduplication, resilient buffering/recovery, synthetic dataset generation, and starter Linux detection rules (Wazuh-aligned).

> **Safety Notice:** All scripts and datasets operate exclusively on harmless synthetic data using RFC 5737 documentation IPs (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) and RFC 1918 lab ranges (`10.10.0.0/16`). Zero real credentials, production targets, or malware are used.

---

## Features

- **4 Linux Log Parsers** ([parsers.py](linux_telemetry/parsers.py)):
  - `auth.log` / `secure` (SSH failed/invalid/accepted, `sudo`, `useradd`, `usermod`, `su`, `passwd`) — supports RFC 3164 and ISO-8601 headers
  - `auditd` (`SYSCALL`, `EXECVE`, `PATH`, `PROCTITLE`, including hex-encoded command decoding)
  - Firewall (`UFW`, `iptables`, `nftables` `BLOCK`/`ALLOW`/`DROP`/`ACCEPT`)
  - Wazuh agent JSON (`alerts.json` / `archives.json` Linux subset)
- **ECS-Aligned Shared Schema** ([schema.py](linux_telemetry/schema.py)): Strict validation, canonical UTC timestamps, IPv4/IPv6 validation, control-character sanitization, and deterministic SHA-256 `event_id` (`lnx-<24-hex>`) for idempotent ingestion.
- **Resilient Collector** ([collector.py](linux_telemetry/collector.py)):
  - Atomic checkpointing (`offsets.json`) for zero-loss, zero-duplicate **crash/restart recovery**
  - Local offline buffering (`buffer.jsonl`) and automatic replay when downstream HTTP/OpenSearch sinks recover
  - Dead-letter queue (`dlq.jsonl`) for malformed/oversized lines
  - File rotation/truncation detection, symlink safety check, and env-var-only auth (`SOC_API_TOKEN`)
- **Synthetic Labelled Generator** ([synthetic_generator.py](linux_telemetry/synthetic_generator.py)): Deterministic generator (`seed=2407`) producing **420 labelled Linux events** across 8 MITRE ATT&CK scenarios + benign baseline (with separate `ground_truth.jsonl` so labels never leak into logs).
- **8 Linux Detection Rules** ([linux_detection_rules.json](rules/linux_detection_rules.json) & [wazuh_linux_rules.xml](configs/wazuh_linux_rules.xml)): Contributes 8 of Group 01's 20-rule target, with approval-gated response hints.
- **Zero Mandatory External Dependencies:** Runs purely on Python 3.10+ standard library.

---

## Quick Start

Requires Python 3.10+ (verified on Python 3.15.2).

```powershell
# 1. Run unit & integration tests (13 tests)
py -m unittest discover -s tests -v

# 2. Run the full end-to-end Meeting 2 demo
py scripts/run_demo.py
```

### CLI Usage

```powershell
# Generate 420 labelled synthetic Linux logs
py -m linux_telemetry.cli generate --out demo_output/logs --count 420 --seed 2407

# Ingest a Linux log file incrementally into JSONL
py -m linux_telemetry.cli collect --input demo_output/logs/auth.log --source auth --state-dir state --out-jsonl state/events.jsonl

# Ingest directly to an OpenSearch bulk endpoint (credentials read from SOC_API_TOKEN env var)
py -m linux_telemetry.cli collect --input demo_output/logs/auditd.log --source auditd --sink-url http://127.0.0.1:9200 --opensearch-index group01-linux-telemetry

# Evaluate normalized events against ground truth
py -m linux_telemetry.cli evaluate --events state/events.jsonl --truth demo_output/logs/ground_truth.jsonl --rules rules/linux_detection_rules.json
```

---

## Verified Results (Latest Run)

From `py scripts/run_demo.py` (`seed=2407`, 420 synthetic events):

| Metric | Value |
| :--- | :--- |
| Total synthetic events | `420` (`294` benign, `126` malicious) |
| Sources | `auth`: 90, `auditd`: 154, `firewall`: 88, `wazuh`: 88 |
| Crash / restart recovery | `40 + 50 = 90` (`0` lost, `0` duplicated) |
| Offline buffer & replay | `2` buffered during outage, `2` replayed cleanly |
| DLQ isolation | `1` malformed line captured; ANSI injection stripped |
| Throughput (post-restart batch) | `1,213.29` events/sec |
| Parse latency (`p50` / `p95` / `p99`) | `0.134 ms` / `0.179 ms` / `0.282 ms` |
| Synthetic baseline Precision / Recall / F1 | `1.0000` / `1.0000` / `1.0000` *(see note below)* |

> **Honest Limitation Note:** Perfect precision/recall on synthetic canonical fixtures verifies parser accuracy and rule alignment — NOT real-world detection accuracy. Real enterprise Linux traffic (e.g., authorized `sudo`, cron deployments, internal scanners) requires baseline allowlisting and stateful multi-event correlation (owned by Anusha Manjrekar).

---

## Repository Layout

- `linux_telemetry/` — Core Python package (`schema`, `parsers`, `collector`, `synthetic_generator`, `detector_preview`, `health`, `cli`)
- `rules/linux_detection_rules.json` — 8 Linux detection rules mapped to MITRE ATT&CK
- `configs/` — Real lab configs for `auditd`, `rsyslog`, Wazuh agent `ossec.conf` snippet, and Wazuh custom XML rules
- `scripts/run_demo.py` — One-command live demo script
- `tests/test_linux_telemetry.py` — 13 `unittest` / `pytest`-compatible tests
- `docs/` — Architecture, threat model, team integration contracts, contribution log, and Meeting 2 demo script

## Documentation

- [Architecture & Threat Model](docs/LINUX_TELEMETRY_ARCHITECTURE.md)
- [Team Integration Contract (All 7 Members)](docs/TEAM_INTEGRATION_CONTRACT.md)
- [Rocky's Contribution Log & GitHub Commit Plan](docs/ROCKY_CONTRIBUTION_LOG.md)
- [Meeting 2 Demo Script & Viva Q&A](docs/MEETING2_DEMO_SCRIPT.md)
