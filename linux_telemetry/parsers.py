"""Parsers for Linux security telemetry sources.

Supported formats:
1. auth.log / secure (rsyslog or RFC 3164/5424-style syslog lines):
   - SSH failed password, invalid user, accepted publickey/password, disconnect
   - sudo command execution, sudo auth failure
   - useradd / usermod / passwd / su session activity
2. auditd (/var/log/audit/audit.log):
   - SYSCALL, EXECVE, PATH, PROCTITLE (with hex-encoded string decoding)
   - Key tags such as shadow_access, sudoers_mod, cron_mod, ssh_keys_mod,
     audit_tamper, priv_esc, suspicious_exec
3. Firewall logs (UFW / iptables / nftables kernel messages):
   - BLOCK / ALLOW with SRC, DST, PROTO, SPT, DPT, IN/OUT
4. Wazuh agent JSON alerts (alerts.json / archives.json subset for Linux)
"""

from __future__ import annotations

from datetime import datetime, timezone
import json
import re
from typing import Any

from .schema import (
    MAX_RAW_LINE_LEN,
    TelemetryEvent,
    compute_event_id,
    normalize_timestamp,
    sanitize_text,
    utc_now_iso,
    validate_ip,
)


class ParseError(ValueError):
    """Raised when a raw log line cannot be parsed safely into a TelemetryEvent."""


# Syslog RFC 3164: "Dec 19 10:15:23 web-01 sshd[1234]: message"
_SYSLOG_3164_RE = re.compile(
    r"^(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+"
    r"(?P<host>[\w.\-]+)\s+(?P<proc>[\w./\-]+?)(?:\[(?P<pid>\d+)\])?:\s+(?P<msg>.*)$"
)
# Syslog ISO-8601: "2026-12-19T10:15:23.123Z web-01 sshd[1234]: message"
_SYSLOG_ISO_RE = re.compile(
    r"^(?P<ts>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2}))\s+"
    r"(?P<host>[\w.\-]+)\s+(?P<proc>[\w./\-]+?)(?:\[(?P<pid>\d+)\])?:\s+(?P<msg>.*)$"
)

# SSH patterns
_SSH_FAILED_RE = re.compile(
    r"Failed\s+(?P<method>\S+)\s+for\s+(?:(?P<invalid>invalid user)\s+)?(?P<user>\S+)\s+"
    r"from\s+(?P<src_ip>\S+)\s+port\s+(?P<src_port>\d+)"
)
_SSH_ACCEPTED_RE = re.compile(
    r"Accepted\s+(?P<method>\S+)\s+for\s+(?P<user>\S+)\s+"
    r"from\s+(?P<src_ip>\S+)\s+port\s+(?P<src_port>\d+)"
)
_SSH_INVALID_RE = re.compile(
    r"Invalid user\s+(?P<user>\S+)\s+from\s+(?P<src_ip>\S+)\s+port\s+(?P<src_port>\d+)"
)

# sudo patterns
_SUDO_CMD_RE = re.compile(
    r"^\s*(?P<user>\S+)\s*:\s*(?:TTY=(?P<tty>\S+)\s*;\s*)?"
    r"PWD=(?P<pwd>\S+)\s*;\s*USER=(?P<target_user>\S+)\s*;\s*COMMAND=(?P<cmd>.+)$"
)
_SUDO_FAIL_RE = re.compile(
    r"^\s*(?P<user>\S+)\s*:\s*(?P<attempts>\d+)\s+incorrect password attempts.*COMMAND=(?P<cmd>.+)$"
)

# IAM / account patterns
_USERADD_RE = re.compile(r"new user:\s*name=(?P<user>[^,\s]+),\s*UID=(?P<uid>\d+)")
_USERMOD_RE = re.compile(r"add\s+'(?P<user>[^']+)'\s+to\s+(?:shadow\s+)?group\s+'(?P<group>[^']+)'")
_SU_RE = re.compile(
    r"\(to\s+(?P<target_user>\S+)\)\s+(?P<user>\S+)\s+on\s+\S+"
)
_PASSWD_RE = re.compile(r"password changed for\s+(?P<user>\S+)")

# auditd header + key/value tokens
_AUDIT_HEADER_RE = re.compile(
    r"^type=(?P<type>[A-Z0-9_]+)\s+msg=audit\((?P<epoch>\d+(?:\.\d+)?):(?P<serial>\d+)\):\s*(?P<body>.*)$"
)
_KV_RE = re.compile(r'(?P<k>[a-zA-Z0-9_]+)=(?:"(?P<dq>[^"]*)"|(?P<uq>\S+))')
_HEX_RE = re.compile(r"^[0-9A-Fa-f]{6,}$")

# Firewall (UFW / iptables / nftables)
_FW_ACTION_RE = re.compile(r"\[(?:UFW\s+)?(?P<action>BLOCK|ALLOW|AUDIT|DROP|REJECT|ACCEPT)[^\]]*\]")
_FW_HOST_HINT_RE = re.compile(r"\bIN=(?P<iface>\S*)")
_FW_KV_RE = re.compile(r"\b(?P<k>SRC|DST|PROTO|SPT|DPT|LEN)=(?P<v>\S+)")

_MONTH_MAP = {
    "Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4, "May": 5, "Jun": 6,
    "Jul": 7, "Aug": 8, "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12,
}

# Sensitive Linux paths for MITRE hints / severity boosting
_SENSITIVE_PATHS = {
    "/etc/shadow": ("T1003.008", 8, "credential_access"),
    "/etc/gshadow": ("T1003.008", 8, "credential_access"),
    "/etc/sudoers": ("T1548.003", 8, "privilege_escalation"),
    "/etc/ssh/sshd_config": ("T1098", 7, "persistence"),
    "/etc/crontab": ("T1053.003", 7, "persistence"),
    "/var/log/auth.log": ("T1070.002", 8, "defense_evasion"),
    "/var/log/audit/audit.log": ("T1070.002", 9, "defense_evasion"),
}

_SUSPICIOUS_CMD_KEYWORDS = (
    ("curl ", "T1059.004"),
    ("wget ", "T1059.004"),
    ("base64 -d", "T1027"),
    ("nc -e", "T1059.004"),
    ("ncat ", "T1059.004"),
    ("/dev/tcp/", "T1059.004"),
    ("python3 -c", "T1059.006"),
    ("python -c", "T1059.006"),
    ("chmod +s", "T1548.001"),
    ("auditctl -D", "T1070.002"),
    ("authorized_keys", "T1098.004"),
    ("truncate -s 0 /var/log", "T1070.002"),
    ("rm -rf /var/log", "T1070.002"),
    ("cat /etc/shadow", "T1003.008"),
    ("visudo", "T1548.003"),
    ("crontab -e", "T1053.003"),
    ("crontab -l", "T1053.003"),
    ("echo", None),
)


def _decode_audit_hex(value: str) -> str:
    """Decode auditd hex-encoded strings (e.g., proctitle or argv) safely."""
    if len(value) % 2 == 0 and _HEX_RE.match(value):
        try:
            raw = bytes.fromhex(value)
            # auditd joins proctitle argv elements with NUL bytes
            return sanitize_text(raw.replace(b"\x00", b" ").decode("utf-8", errors="replace"))
        except ValueError:
            return sanitize_text(value)
    return sanitize_text(value)


def _parse_syslog_header(line: str, default_year: int | None = None) -> tuple[str, str, str, int | None, str]:
    """Parse ISO or RFC 3164 syslog header into (timestamp_iso, host, proc, pid, msg)."""
    m_iso = _SYSLOG_ISO_RE.match(line)
    if m_iso:
        ts = normalize_timestamp(m_iso.group("ts"))
        pid = int(m_iso.group("pid")) if m_iso.group("pid") else None
        return ts, sanitize_text(m_iso.group("host"), 128), sanitize_text(m_iso.group("proc"), 128), pid, m_iso.group("msg")

    m_3164 = _SYSLOG_3164_RE.match(line)
    if m_3164:
        year = default_year or datetime.now(timezone.utc).year
        month = _MONTH_MAP[m_3164.group("month")]
        day = int(m_3164.group("day"))
        hour, minute, second = (int(x) for x in m_3164.group("time").split(":"))
        dt = datetime(year, month, day, hour, minute, second, tzinfo=timezone.utc)
        pid = int(m_3164.group("pid")) if m_3164.group("pid") else None
        return (
            normalize_timestamp(dt),
            sanitize_text(m_3164.group("host"), 128),
            sanitize_text(m_3164.group("proc"), 128),
            pid,
            m_3164.group("msg"),
        )
    raise ParseError("Unrecognized syslog header")


def _extract_cmd_mitre_hints(cmd: str) -> list[str]:
    lower = cmd.lower()
    hints: list[str] = []
    for needle, technique in _SUSPICIOUS_CMD_KEYWORDS:
        if technique and needle.lower() in lower and technique not in hints:
            hints.append(technique)
    if ("curl " in lower or "wget " in lower) and ("| sh" in lower or "| bash" in lower):
        if "T1105" not in hints:
            hints.append("T1105")
    return hints


def parse_auth_log(
    raw_line: str,
    *,
    default_year: int | None = None,
    host_env: str = "lab",
) -> TelemetryEvent:
    """Parse a Linux auth.log / secure line into a normalized TelemetryEvent."""
    if not raw_line or not raw_line.strip():
        raise ParseError("Empty auth log line")
    if len(raw_line) > MAX_RAW_LINE_LEN:
        raise ParseError(f"Line exceeds max length ({MAX_RAW_LINE_LEN})")

    safe_raw = sanitize_text(raw_line, MAX_RAW_LINE_LEN)
    ts, hostname, proc, pid, msg = _parse_syslog_header(safe_raw, default_year=default_year)

    category = "other"
    action = "syslog_message"
    outcome = "unknown"
    severity = 1
    user_info: dict[str, Any] = {}
    process_info: dict[str, Any] = {"name": proc}
    if pid is not None:
        process_info["pid"] = pid
    network_info: dict[str, Any] = {}
    tags: list[str] = ["linux", "auth"]
    mitre: list[str] = []

    if proc.endswith("sshd"):
        m_fail = _SSH_FAILED_RE.search(msg)
        m_ok = _SSH_ACCEPTED_RE.search(msg)
        m_inv = _SSH_INVALID_RE.search(msg)
        if m_fail:
            category, action, outcome = "authentication", "ssh_login", "failure"
            severity = 4 if m_fail.group("invalid") else 3
            user_info = {"name": sanitize_text(m_fail.group("user"), 64)}
            src_ip = validate_ip(m_fail.group("src_ip"))
            if src_ip:
                network_info = {
                    "src_ip": src_ip,
                    "src_port": int(m_fail.group("src_port")),
                    "protocol": "tcp",
                    "dst_port": 22,
                }
            tags.append("ssh_failed")
            if m_fail.group("invalid"):
                tags.append("invalid_user")
            mitre.append("T1110.001")
        elif m_ok:
            category, action, outcome = "authentication", "ssh_login", "success"
            severity = 2 if m_ok.group("user") != "root" else 5
            user_info = {"name": sanitize_text(m_ok.group("user"), 64)}
            src_ip = validate_ip(m_ok.group("src_ip"))
            if src_ip:
                network_info = {
                    "src_ip": src_ip,
                    "src_port": int(m_ok.group("src_port")),
                    "protocol": "tcp",
                    "dst_port": 22,
                }
            tags.append("ssh_accepted")
            if user_info["name"] == "root":
                tags.append("root_login")
                mitre.append("T1078")
        elif m_inv:
            category, action, outcome = "authentication", "ssh_invalid_user", "failure"
            severity = 4
            user_info = {"name": sanitize_text(m_inv.group("user"), 64)}
            src_ip = validate_ip(m_inv.group("src_ip"))
            if src_ip:
                network_info = {
                    "src_ip": src_ip,
                    "src_port": int(m_inv.group("src_port")),
                    "protocol": "tcp",
                    "dst_port": 22,
                }
            tags.extend(["ssh_failed", "invalid_user"])
            mitre.append("T1110.003")
        else:
            category, action, outcome = "authentication", "ssh_event", "unknown"

    elif proc == "sudo":
        m_fail = _SUDO_FAIL_RE.search(msg)
        m_cmd = _SUDO_CMD_RE.search(msg)
        if m_fail:
            cmd = sanitize_text(m_fail.group("cmd"))
            category, action, outcome = "authorization", "sudo_failure", "failure"
            severity = 6
            user_info = {"name": sanitize_text(m_fail.group("user"), 64)}
            process_info["cmdline"] = cmd
            tags.extend(["sudo", "auth_failure"])
            mitre.extend(["T1548.003"])
            mitre.extend(h for h in _extract_cmd_mitre_hints(cmd) if h not in mitre)
        elif m_cmd:
            cmd = sanitize_text(m_cmd.group("cmd"))
            target = sanitize_text(m_cmd.group("target_user"), 64)
            category, action, outcome = "authorization", "sudo_exec", "success"
            user_info = {"name": sanitize_text(m_cmd.group("user"), 64), "target_user": target}
            process_info["cmdline"] = cmd
            process_info["cwd"] = sanitize_text(m_cmd.group("pwd"), 256)
            tags.append("sudo")
            cmd_hints = _extract_cmd_mitre_hints(cmd)
            if cmd_hints:
                mitre.extend(cmd_hints)
                severity = 8 if any(t in ("T1070.002", "T1003.008", "T1059.004", "T1098.004", "T1105") for t in cmd_hints) else 6
                tags.append("suspicious_sudo")
            else:
                severity = 3 if target == "root" else 2
        else:
            category, action = "authorization", "sudo_event"

    elif proc in ("useradd", "adduser"):
        m_u = _USERADD_RE.search(msg)
        if m_u:
            category, action, outcome = "iam", "user_created", "success"
            severity = 5
            user_info = {"target_user": sanitize_text(m_u.group("user"), 64), "uid": int(m_u.group("uid"))}
            tags.extend(["iam", "account_creation"])
            mitre.append("T1136.001")

    elif proc == "usermod":
        m_g = _USERMOD_RE.search(msg)
        if m_g:
            grp = sanitize_text(m_g.group("group"), 64)
            category, action, outcome = "iam", "group_membership_change", "success"
            is_priv = grp in ("sudo", "wheel", "root", "admin", "docker")
            severity = 7 if is_priv else 4
            user_info = {"target_user": sanitize_text(m_g.group("user"), 64), "group": grp}
            tags.extend(["iam", "priv_group"] if is_priv else ["iam"])
            if is_priv:
                mitre.append("T1098")

    elif proc == "su":
        m_su = _SU_RE.search(msg)
        if m_su:
            category, action = "authorization", "su_switch"
            outcome = "failure" if "FAILED" in msg else "success"
            severity = 6 if outcome == "failure" or m_su.group("target_user") == "root" else 3
            user_info = {
                "name": sanitize_text(m_su.group("user"), 64),
                "target_user": sanitize_text(m_su.group("target_user"), 64),
            }
            tags.append("su")
            mitre.append("T1548.003")

    elif proc == "passwd":
        m_pw = _PASSWD_RE.search(msg)
        if m_pw:
            category, action, outcome = "iam", "password_changed", "success"
            severity = 4
            user_info = {"target_user": sanitize_text(m_pw.group("user"), 64)}
            tags.append("iam")

    evt = TelemetryEvent(
        event_id=compute_event_id(timestamp=ts, hostname=hostname, log_source="auth", raw_line=safe_raw),
        timestamp=ts,
        ingested_at=utc_now_iso(),
        log_source="auth",
        host={"hostname": hostname, "env": host_env},
        event={
            "category": category,
            "action": action,
            "outcome": outcome,
            "severity_hint": severity,
            "message": sanitize_text(msg),
            "raw_line": safe_raw,
        },
        user=user_info,
        process=process_info,
        network=network_info,
        tags=tags,
        mitre_hints=mitre,
    )
    evt.validate()
    return evt


def parse_auditd_log(
    raw_line: str,
    *,
    hostname: str = "linux-host",
    host_env: str = "lab",
) -> TelemetryEvent:
    """Parse a Linux auditd record (SYSCALL, EXECVE, PATH, PROCTITLE, etc.)."""
    if not raw_line or not raw_line.strip():
        raise ParseError("Empty auditd line")
    if len(raw_line) > MAX_RAW_LINE_LEN:
        raise ParseError(f"Line exceeds max length ({MAX_RAW_LINE_LEN})")

    safe_raw = sanitize_text(raw_line, MAX_RAW_LINE_LEN)
    m = _AUDIT_HEADER_RE.match(safe_raw)
    if not m:
        raise ParseError("Invalid auditd header format")

    rec_type = m.group("type")
    epoch = float(m.group("epoch"))
    serial = m.group("serial")
    body = m.group("body")

    ts = normalize_timestamp(datetime.fromtimestamp(epoch, tz=timezone.utc))
    fields: dict[str, str] = {}
    for kv in _KV_RE.finditer(body):
        val = kv.group("dq") if kv.group("dq") is not None else kv.group("uq")
        fields[kv.group("k")] = val

    host = sanitize_text(fields.get("node", hostname), 128)
    audit_key = sanitize_text(fields.get("key", ""), 64)
    if audit_key == "(null)":
        audit_key = ""

    category = "process" if rec_type in ("EXECVE", "SYSCALL", "PROCTITLE") else "other"
    action = f"auditd_{rec_type.lower()}"
    outcome = "unknown"
    if "success" in fields:
        outcome = "success" if fields["success"].lower() in ("yes", "1", "true") else "failure"
    elif "res" in fields:
        outcome = "success" if fields["res"].lower() == "success" else "failure"

    severity = 2
    tags = ["linux", "auditd", rec_type.lower()]
    if audit_key:
        tags.append(f"key:{audit_key}")
    mitre: list[str] = []

    user_info: dict[str, Any] = {}
    if "uid" in fields:
        user_info["uid"] = fields["uid"]
    if "auid" in fields and fields["auid"] != "4294967295":
        user_info["auid"] = fields["auid"]
    if "acct" in fields:
        user_info["name"] = sanitize_text(fields["acct"], 64)

    process_info: dict[str, Any] = {"audit_serial": serial}
    if "pid" in fields and fields["pid"].isdigit():
        process_info["pid"] = int(fields["pid"])
    if "ppid" in fields and fields["ppid"].isdigit():
        process_info["ppid"] = int(fields["ppid"])
    if "comm" in fields:
        process_info["name"] = sanitize_text(fields["comm"], 128)
    if "exe" in fields:
        process_info["exe"] = sanitize_text(fields["exe"], 256)
    if "syscall" in fields:
        process_info["syscall"] = sanitize_text(fields["syscall"], 64)

    # Reconstruct EXECVE or PROCTITLE command line (with hex decoding)
    if rec_type == "EXECVE":
        argc_args = sorted(
            ((int(k[1:]), v) for k, v in fields.items() if k.startswith("a") and k[1:].isdigit()),
            key=lambda item: item[0],
        )
        if argc_args:
            cmdline = " ".join(_decode_audit_hex(v) for _, v in argc_args)
            process_info["cmdline"] = sanitize_text(cmdline)
            hints = _extract_cmd_mitre_hints(cmdline)
            mitre.extend(hints)
            if hints:
                severity = 8
                tags.append("suspicious_exec")
    elif rec_type == "PROCTITLE" and "proctitle" in fields:
        cmdline = _decode_audit_hex(fields["proctitle"])
        process_info["cmdline"] = cmdline
        hints = _extract_cmd_mitre_hints(cmdline)
        mitre.extend(hints)
        if hints:
            severity = 8
            tags.append("suspicious_exec")

    file_info: dict[str, Any] = {}
    if "name" in fields and rec_type in ("PATH", "SYSCALL"):
        path = sanitize_text(fields["name"], 512)
        file_info["path"] = path
        if "mode" in fields:
            file_info["mode"] = sanitize_text(fields["mode"], 32)
        category = "file"
        for sensitive_path, (tech, sev, tag) in _SENSITIVE_PATHS.items():
            if path == sensitive_path or path.startswith(sensitive_path):
                severity = max(severity, sev)
                if tech not in mitre:
                    mitre.append(tech)
                if tag not in tags:
                    tags.append(tag)
        if "authorized_keys" in path:
            severity = max(severity, 8)
            if "T1098.004" not in mitre:
                mitre.append("T1098.004")
            tags.append("persistence")

    # Key-driven semantic tagging
    key_map = {
        "shadow_access": ("file", "T1003.008", 8),
        "sudoers_mod": ("persistence", "T1548.003", 8),
        "cron_mod": ("persistence", "T1053.003", 7),
        "ssh_keys_mod": ("persistence", "T1098.004", 8),
        "audit_tamper": ("tampering", "T1070.002", 9),
        "priv_esc": ("authorization", "T1548.003", 7),
        "suspicious_exec": ("process", "T1059.004", 8),
    }
    if audit_key in key_map:
        cat_override, tech, sev = key_map[audit_key]
        category = cat_override
        severity = max(severity, sev)
        if tech not in mitre:
            mitre.append(tech)

    evt = TelemetryEvent(
        event_id=compute_event_id(
            timestamp=ts,
            hostname=host,
            log_source="auditd",
            raw_line=safe_raw,
            extra_key=f"{rec_type}:{serial}",
        ),
        timestamp=ts,
        ingested_at=utc_now_iso(),
        log_source="auditd",
        host={"hostname": host, "env": host_env},
        event={
            "category": category,
            "action": action,
            "outcome": outcome,
            "severity_hint": severity,
            "audit_key": audit_key or None,
            "raw_line": safe_raw,
        },
        user=user_info,
        process=process_info,
        file=file_info,
        tags=tags,
        mitre_hints=mitre,
    )
    evt.validate()
    return evt


def parse_firewall_log(
    raw_line: str,
    *,
    default_year: int | None = None,
    host_env: str = "lab",
) -> TelemetryEvent:
    """Parse Linux UFW / iptables / nftables kernel firewall log lines."""
    if not raw_line or not raw_line.strip():
        raise ParseError("Empty firewall log line")
    if len(raw_line) > MAX_RAW_LINE_LEN:
        raise ParseError(f"Line exceeds max length ({MAX_RAW_LINE_LEN})")

    safe_raw = sanitize_text(raw_line, MAX_RAW_LINE_LEN)
    ts, hostname, proc, pid, msg = _parse_syslog_header(safe_raw, default_year=default_year)

    m_act = _FW_ACTION_RE.search(msg)
    if not m_act:
        raise ParseError("Not a recognized firewall log line")

    fw_action = m_act.group("action").upper()
    outcome = "failure" if fw_action in ("BLOCK", "DROP", "REJECT") else "success"
    kv = {m.group("k"): m.group("v") for m in _FW_KV_RE.finditer(msg)}
    iface_m = _FW_HOST_HINT_RE.search(msg)

    network_info: dict[str, Any] = {}
    src_ip = validate_ip(kv.get("SRC"))
    dst_ip = validate_ip(kv.get("DST"))
    if src_ip:
        network_info["src_ip"] = src_ip
    if dst_ip:
        network_info["dst_ip"] = dst_ip
    if "PROTO" in kv:
        network_info["protocol"] = kv["PROTO"].lower()
    if "SPT" in kv and kv["SPT"].isdigit():
        network_info["src_port"] = int(kv["SPT"])
    if "DPT" in kv and kv["DPT"].isdigit():
        network_info["dst_port"] = int(kv["DPT"])
    if iface_m and iface_m.group("iface"):
        network_info["interface"] = sanitize_text(iface_m.group("iface"), 32)

    dst_port = network_info.get("dst_port")
    severity = 1
    mitre: list[str] = []
    tags = ["linux", "firewall", fw_action.lower()]
    if outcome == "failure":
        severity = 3
        if dst_port in (22, 23, 3389, 445, 5432, 3306, 6379, 9200):
            severity = 5
            mitre.append("T1046")
            tags.append("sensitive_port_probe")
        elif dst_port in (4444, 5555, 1337, 9001):
            severity = 7
            mitre.append("T1071")
            tags.append("suspicious_c2_port")

    process_info: dict[str, Any] = {"name": proc}
    if pid is not None:
        process_info["pid"] = pid

    evt = TelemetryEvent(
        event_id=compute_event_id(timestamp=ts, hostname=hostname, log_source="firewall", raw_line=safe_raw),
        timestamp=ts,
        ingested_at=utc_now_iso(),
        log_source="firewall",
        host={"hostname": hostname, "env": host_env},
        event={
            "category": "network",
            "action": f"firewall_{fw_action.lower()}",
            "outcome": outcome,
            "severity_hint": severity,
            "raw_line": safe_raw,
        },
        process=process_info,
        network=network_info,
        tags=tags,
        mitre_hints=mitre,
    )
    evt.validate()
    return evt


def parse_wazuh_json(raw_line: str, *, host_env: str = "lab") -> TelemetryEvent:
    """Parse a Wazuh manager alerts.json / archives.json Linux agent event."""
    if not raw_line or not raw_line.strip():
        raise ParseError("Empty Wazuh JSON line")
    if len(raw_line) > MAX_RAW_LINE_LEN * 2:
        raise ParseError("Wazuh JSON line exceeds max length")

    try:
        doc = json.loads(raw_line)
    except json.JSONDecodeError as exc:
        raise ParseError(f"Malformed Wazuh JSON: {exc}") from exc

    if not isinstance(doc, dict) or "timestamp" not in doc:
        raise ParseError("Wazuh JSON missing required 'timestamp' field")

    rule = doc.get("rule") or {}
    agent = doc.get("agent") or {}
    data = doc.get("data") or {}
    mitre_obj = rule.get("mitre") or {}

    ts = normalize_timestamp(doc["timestamp"])
    hostname = sanitize_text(agent.get("name", doc.get("manager", {}).get("name", "wazuh-agent")), 128)
    agent_ip = validate_ip(agent.get("ip"))

    # Wazuh rule levels are 0..15; map proportionally to 1..10
    wazuh_level = int(rule.get("level", 3))
    severity = max(1, min(10, round((wazuh_level / 15) * 10) or 1))

    groups = [sanitize_text(g, 64) for g in (rule.get("groups") or [])]
    category = "other"
    if any(g in ("authentication_failed", "authentication_success", "sshd", "pam") for g in groups):
        category = "authentication"
    elif any(g in ("sudo", "privilege_escalation") for g in groups):
        category = "authorization"
    elif any(g in ("syscheck", "fim", "file_integrity") for g in groups):
        category = "file"
    elif any(g in ("firewall", "iptables", "ufw", "web") for g in groups):
        category = "network"
    elif any(g in ("rootcheck", "malware", "exploit") for g in groups):
        category = "malware"

    outcome = "failure" if any("fail" in g for g in groups) else "unknown"
    if any("success" in g for g in groups):
        outcome = "success"

    mitre_ids = [sanitize_text(i, 32) for i in (mitre_obj.get("id") or [])]
    network_info: dict[str, Any] = {}
    src_ip = validate_ip(data.get("srcip") or data.get("src_ip"))
    dst_ip = validate_ip(data.get("dstip") or data.get("dst_ip"))
    if src_ip:
        network_info["src_ip"] = src_ip
    if dst_ip:
        network_info["dst_ip"] = dst_ip
    if str(data.get("srcport", "")).isdigit():
        network_info["src_port"] = int(data["srcport"])
    if str(data.get("dstport", "")).isdigit():
        network_info["dst_port"] = int(data["dstport"])

    user_info: dict[str, Any] = {}
    if data.get("srcuser") or data.get("dstuser"):
        user_info["name"] = sanitize_text(data.get("dstuser") or data.get("srcuser"), 64)
        if data.get("srcuser") and data.get("dstuser"):
            user_info["sudo_user"] = sanitize_text(data.get("srcuser"), 64)

    file_info: dict[str, Any] = {}
    syscheck = doc.get("syscheck") or {}
    if syscheck.get("path"):
        file_info["path"] = sanitize_text(syscheck["path"], 512)
        if syscheck.get("event"):
            file_info["change_type"] = sanitize_text(syscheck["event"], 32)
        if syscheck.get("sha256_after"):
            file_info["sha256"] = sanitize_text(syscheck["sha256_after"], 64)

    raw_safe = sanitize_text(doc.get("full_log") or json.dumps(rule), MAX_RAW_LINE_LEN)
    wazuh_id = str(doc.get("id", ""))

    host_obj: dict[str, Any] = {"hostname": hostname, "env": host_env}
    if agent_ip:
        host_obj["ip"] = agent_ip
    if agent.get("id"):
        host_obj["agent_id"] = sanitize_text(agent["id"], 32)

    evt = TelemetryEvent(
        event_id=compute_event_id(
            timestamp=ts,
            hostname=hostname,
            log_source="wazuh",
            raw_line=raw_safe,
            extra_key=f"{rule.get('id', '')}:{wazuh_id}",
        ),
        timestamp=ts,
        ingested_at=utc_now_iso(),
        log_source="wazuh",
        host=host_obj,
        event={
            "category": category,
            "action": f"wazuh_rule_{sanitize_text(rule.get('id', 'unknown'), 32)}",
            "outcome": outcome,
            "severity_hint": severity,
            "wazuh_level": wazuh_level,
            "message": sanitize_text(rule.get("description", "")),
            "raw_line": raw_safe,
        },
        user=user_info,
        network=network_info,
        file=file_info,
        tags=["linux", "wazuh"] + groups[:8],
        mitre_hints=mitre_ids,
    )
    evt.validate()
    return evt


def parse_auto(
    raw_line: str,
    *,
    source_hint: str | None = None,
    hostname: str = "linux-host",
    default_year: int | None = None,
    host_env: str = "lab",
) -> TelemetryEvent:
    """Dispatch a raw log line to the appropriate parser based on hint or format."""
    stripped = raw_line.strip()
    if not stripped:
        raise ParseError("Empty log line")

    if source_hint == "wazuh" or (source_hint is None and stripped.startswith("{")):
        return parse_wazuh_json(stripped, host_env=host_env)
    if source_hint == "auditd" or (source_hint is None and stripped.startswith("type=")):
        return parse_auditd_log(stripped, hostname=hostname, host_env=host_env)
    if source_hint == "firewall" or (source_hint is None and _FW_ACTION_RE.search(stripped)):
        return parse_firewall_log(stripped, default_year=default_year, host_env=host_env)
    if source_hint == "auth" or source_hint is None:
        return parse_auth_log(stripped, default_year=default_year, host_env=host_env)
    raise ParseError(f"Unsupported source_hint: {source_hint}")
