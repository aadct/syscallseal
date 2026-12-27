"""Semantic capability diffing and risk scoring between two .capseal.json manifests."""

from __future__ import annotations

import ipaddress
import os
import re
from dataclasses import dataclass, asdict
from typing import Any

SEVERITY_ORDER = {"none": 0, "info": 1, "low": 2, "medium": 3, "high": 4, "critical": 5}

# High-risk binaries commonly abused in npm/PyPI install-script worms (e.g. Shai-Hulud).
HIGH_RISK_EXEC_NAMES = {
    "curl", "wget", "nc", "ncat", "netcat", "socat", "ssh", "scp", "sftp",
    "rsync", "ftp", "telnet", "openssl", "base64", "xxd", "perl", "ruby",
    "php", "powershell", "pwsh", "crontab", "systemctl", "chmod", "chown",
    "chattr", "useradd", "usermod", "sudo", "su", "iptables", "nft",
    "gh", "aws", "gcloud", "az", "git-credential",
}

MEDIUM_RISK_EXEC_NAMES = {
    "sh", "bash", "dash", "zsh", "python", "python3", "node", "env",
    "git", "tar", "unzip", "gzip", "find", "grep", "awk", "sed", "cat", "head", "tail",
}

SYSTEM_SENSITIVE_MARKERS = (
    ".ssh", ".aws", ".gnupg", ".kube", ".npmrc", ".pypirc", ".netrc",
    ".git-credentials", ".config/gh", ".config/gcloud", ".bashrc", ".profile",
    ".zshrc", "/etc/shadow", "/etc/sudoers", "/etc/cron", "/etc/systemd",
    "id_rsa", "id_ed25519", "credentials", ".env",
)


@dataclass
class DiffItem:
    category: str
    change: str  # "added" | "removed"
    value: str
    severity: str  # "info" | "low" | "medium" | "high" | "critical"
    reason: str
    phase: str = ""  # "lifecycle" when introduced in an install/build script


def _is_public_endpoint(ep: str) -> bool:
    if ep.startswith("["):
        host = ep[1:].split("]", 1)[0]
    else:
        host = ep.rsplit(":", 1)[0]
    try:
        ip = ipaddress.ip_address(host)
        return not (ip.is_loopback or ip.is_private)
    except ValueError:
        return False


def _endpoint_port(ep: str) -> int:
    try:
        return int(ep.rsplit(":", 1)[1])
    except (IndexError, ValueError):
        return 0


def _score_added_fs_read(path: str) -> tuple[str, str]:
    low = path.lower()
    if any(m in low for m in SYSTEM_SENSITIVE_MARKERS):
        return "critical", "new read access to credentials/keys/shell config"
    if path.startswith("<PROJECT>/") or path.startswith("<VENV>/") or path.startswith("<CACHE>/"):
        return "low", "new read inside project/venv/cache scope"
    if path in ("<SYS_LIB>/**", "<SYS_SHARE>/**", "<SYS_CERTS>/**", "<PYTHON_STDLIB>/**"):
        return "low", "new system runtime library read"
    if path.startswith("/proc/") or path.startswith("/sys/"):
        return "low", "new procfs/sysfs inspection"
    if path.startswith("<HOME>/"):
        return "high", "new read outside cache inside home directory"
    return "medium", "new external filesystem read path"


def _score_added_fs_write(path: str) -> tuple[str, str]:
    low = path.lower()
    if any(m in low for m in SYSTEM_SENSITIVE_MARKERS):
        return "critical", "new write to credentials/keys/persistence path"
    if path.startswith("/etc/") or path.startswith("/usr/") or path.startswith("/bin/") or path.startswith("/sbin/"):
        return "critical", "new write to system directory"
    if path.startswith("<HOME>/") and not any(c in path for c in ("/.npm/", "/.cache/")):
        return "high", "new write inside home directory outside caches"
    if path.startswith("<PROJECT>/") or path.startswith("<VENV>/") or path.startswith("<CACHE>/"):
        return "low", "new write inside project/venv/cache scope"
    if path.startswith("/tmp/") or path.startswith("<TMP>/"):
        return "low", "new temporary file write"
    return "medium", "new external filesystem write path"


def _score_added_exec(path: str) -> tuple[str, str]:
    base = os.path.basename(path).lower()
    if base in HIGH_RISK_EXEC_NAMES:
        return "high", f"new high-risk executable ({base})"
    if base in MEDIUM_RISK_EXEC_NAMES or re.match(r"^python3\.\d+$", base):
        return "medium", f"new interpreter/shell executable ({base})"
    if path.startswith("/tmp/") or path.startswith("<TMP>/") or path.startswith("<HOME>/"):
        return "high", "new executable launched from writable tmp/home path"
    return "medium", "new executable invocation"


def _score_added_dns(host: str) -> tuple[str, str]:
    return "high", "new outbound DNS destination host"


def _score_added_net_connect(
    ep: str,
    old_ports: set[int],
    old_dns: set[str],
    new_dns: set[str],
) -> tuple[str, str]:
    port = _endpoint_port(ep)
    if not _is_public_endpoint(ep):
        if port in old_ports:
            return "info", "loopback/private endpoint on existing port"
        return "medium", "new loopback/private network port"
    # Public IP: distinguish CDN IP churn (same port + unchanged DNS hosts) from real new host/port!
    dns_added = new_dns - old_dns
    if port in old_ports and not dns_added and old_dns:
        return "info", "possible CDN IP rotation (same port, unchanged DNS hosts)"
    if port not in old_ports:
        return "high", f"new outbound TCP/UDP port {port}"
    return "high", "new public outbound endpoint"


def diff_manifests(old_m: dict[str, Any], new_m: dict[str, Any]) -> dict[str, Any]:
    old_c = old_m.get("capabilities", {})
    new_c = new_m.get("capabilities", {})

    items: list[DiffItem] = []

    # 1. Sensitive accesses
    new_lc = new_c.get("lifecycle", {})
    lc_sens = set(new_lc.get("fs_sensitive", []))
    lc_danger = set(new_lc.get("dangerous_syscalls", []))
    lc_write = set(new_lc.get("fs_write", []))
    lc_exec = set(new_lc.get("exec", []))
    lc_dns = set(new_lc.get("dns_hosts", []))
    lc_ports = set(int(p) for p in new_lc.get("connect_ports", []))

    old_sens = set(old_c.get("fs", {}).get("sensitive", []))
    new_sens = set(new_c.get("fs", {}).get("sensitive", []))
    for v in sorted(new_sens - old_sens):
        ph = "lifecycle" if v in lc_sens else ""
        items.append(DiffItem("fs_sensitive", "added", v, "critical", "new sensitive path access", ph))
    for v in sorted(old_sens - new_sens):
        items.append(DiffItem("fs_sensitive", "removed", v, "info", "removed sensitive path access"))

    # 2. Dangerous syscalls
    old_dg = set(old_c.get("dangerous_syscalls", []))
    new_dg = set(new_c.get("dangerous_syscalls", []))
    for v in sorted(new_dg - old_dg):
        ph = "lifecycle" if v in lc_danger else ""
        items.append(DiffItem("syscall_danger", "added", v, "critical", "new dangerous syscall (escape/injection)", ph))
    for v in sorted(old_dg - new_dg):
        items.append(DiffItem("syscall_danger", "removed", v, "info", "removed dangerous syscall"))

    # 3. FS read / write
    old_r = set(old_c.get("fs", {}).get("read", []))
    new_r = set(new_c.get("fs", {}).get("read", []))
    for v in sorted(new_r - old_r):
        sev, rsn = _score_added_fs_read(v)
        ph = "lifecycle" if f"read:{v}" in lc_sens else ""
        items.append(DiffItem("fs_read", "added", v, sev, rsn, ph))
    for v in sorted(old_r - new_r):
        items.append(DiffItem("fs_read", "removed", v, "info", "no longer read"))

    old_w = set(old_c.get("fs", {}).get("write", []))
    new_w = set(new_c.get("fs", {}).get("write", []))
    for v in sorted(new_w - old_w):
        sev, rsn = _score_added_fs_write(v)
        ph = "lifecycle" if v in lc_write else ""
        items.append(DiffItem("fs_write", "added", v, sev, rsn, ph))
    for v in sorted(old_w - new_w):
        items.append(DiffItem("fs_write", "removed", v, "info", "no longer written"))

    # 4. Execs
    old_x = set(old_c.get("exec", []))
    new_x = set(new_c.get("exec", []))
    for v in sorted(new_x - old_x):
        sev, rsn = _score_added_exec(v)
        ph = "lifecycle" if v in lc_exec else ""
        items.append(DiffItem("exec", "added", v, sev, rsn, ph))
    for v in sorted(old_x - new_x):
        items.append(DiffItem("exec", "removed", v, "info", "no longer executed"))

    # 5. Network & DNS
    old_net = old_c.get("net", {})
    new_net = new_c.get("net", {})
    old_dns = set(old_net.get("dns_hosts", []))
    new_dns = set(new_net.get("dns_hosts", []))
    old_ports = set(int(p) for p in old_net.get("connect_ports", []))
    new_ports = set(int(p) for p in new_net.get("connect_ports", []))

    for v in sorted(new_dns - old_dns):
        sev, rsn = _score_added_dns(v)
        ph = "lifecycle" if v in lc_dns else ""
        items.append(DiffItem("dns_host", "added", v, sev, rsn, ph))
    for v in sorted(old_dns - new_dns):
        items.append(DiffItem("dns_host", "removed", v, "info", "no longer queried"))

    old_conn = set(old_net.get("connect", []))
    new_conn = set(new_net.get("connect", []))
    for v in sorted(new_conn - old_conn):
        sev, rsn = _score_added_net_connect(v, old_ports, old_dns, new_dns)
        ph = "lifecycle" if _endpoint_port(v) in lc_ports else ""
        items.append(DiffItem("net_connect", "added", v, sev, rsn, ph))
    for v in sorted(old_conn - new_conn):
        items.append(DiffItem("net_connect", "removed", v, "info", "no longer contacted"))

    old_bind = set(old_net.get("bind", []))
    new_bind = set(new_net.get("bind", []))
    for v in sorted(new_bind - old_bind):
        port = _endpoint_port(v)
        sev = "high" if port > 0 else "low"
        items.append(DiffItem("net_bind", "added", v, sev, "new listening/bind socket"))
    for v in sorted(old_bind - new_bind):
        items.append(DiffItem("net_bind", "removed", v, "info", "bind removed"))

    old_unix = set(old_net.get("unix", []))
    new_unix = set(new_net.get("unix", []))
    for v in sorted(new_unix - old_unix):
        items.append(DiffItem("net_unix", "added", v, "medium", "new unix domain socket"))
    for v in sorted(old_unix - new_unix):
        items.append(DiffItem("net_unix", "removed", v, "info", "unix socket removed"))

    added = [i for i in items if i.change == "added"]
    added_meaningful = [i for i in added if SEVERITY_ORDER[i.severity] >= SEVERITY_ORDER["low"]]
    added_noisy_or_info = [i for i in added if i.severity == "info"]
    max_sev = "none"
    for i in added:
        if SEVERITY_ORDER[i.severity] > SEVERITY_ORDER[max_sev]:
            max_sev = i.severity

    counts_by_sev: dict[str, int] = {}
    for i in added:
        counts_by_sev[i.severity] = counts_by_sev.get(i.severity, 0) + 1

    return {
        "old_package": old_m.get("package"),
        "new_package": new_m.get("package"),
        "max_severity": max_sev,
        "added_total": len(added),
        "added_actionable": len(added_meaningful),
        "added_info": len(added_noisy_or_info),
        "removed_total": sum(1 for i in items if i.change == "removed"),
        "new_ports": sorted(new_ports - old_ports),
        "counts_by_severity": counts_by_sev,
        "items": [asdict(i) for i in items],
    }


def exit_code_for_diff(diff: dict[str, Any], fail_on: str = "medium") -> int:
    max_sev = diff.get("max_severity", "none")
    thresh = SEVERITY_ORDER.get(fail_on, SEVERITY_ORDER["medium"])
    max_n = SEVERITY_ORDER.get(max_sev, 0)
    if max_n >= SEVERITY_ORDER["high"] and max_n >= thresh:
        return 20
    if max_n >= thresh and max_n > 0:
        return 10
    return 0


def format_diff_text(diff: dict[str, Any], color: bool = False) -> str:
    def c(code: str, text: str) -> str:
        return f"\033[{code}m{text}\033[0m" if color else text

    sev_color = {
        "critical": "1;31",
        "high": "31",
        "medium": "33",
        "low": "36",
        "info": "90",
        "none": "32",
    }

    old_p = diff.get("old_package") or "baseline"
    new_p = diff.get("new_package") or "candidate"
    max_sev = diff.get("max_severity", "none")
    lines = [
        f"SyscallSeal diff: {old_p} -> {new_p}",
        f"  max severity: {c(sev_color.get(max_sev, '0'), max_sev.upper())} | "
        f"added: {diff['added_total']} (actionable: {diff['added_actionable']}, info: {diff['added_info']}) | "
        f"removed: {diff['removed_total']}",
    ]
    if diff["items"]:
        lines.append("")
        # Sort added high->low first, then removed
        sorted_items = sorted(
            diff["items"],
            key=lambda x: (0 if x["change"] == "added" else 1, -SEVERITY_ORDER.get(x["severity"], 0), x["category"], x["value"]),
        )
        for it in sorted_items:
            sym = "+" if it["change"] == "added" else "-"
            sev = it["severity"].upper()
            tag = c(sev_color.get(it["severity"], "0"), f"[{sev:8s}]")
            ph = " [LIFECYCLE]" if it.get("phase") == "lifecycle" else ""
            lines.append(f"  {sym} {tag} {it['category']:14s} {it['value']}{ph}  ({it['reason']})")
    else:
        lines.append("  (no capability changes)")
    return "\n".join(lines)


def format_diff_markdown(diff: dict[str, Any]) -> str:
    old_p = diff.get("old_package") or "baseline"
    new_p = diff.get("new_package") or "candidate"
    max_sev = diff.get("max_severity", "none").upper()
    lines = [
        f"### SyscallSeal Diff: `{old_p}` → `{new_p}`",
        "",
        f"- **Max severity:** `{max_sev}`",
        f"- **Added:** `{diff['added_total']}` (actionable: `{diff['added_actionable']}`, info: `{diff['added_info']}`) · **Removed:** `{diff['removed_total']}`",
        "",
    ]
    if not diff["items"]:
        lines.append("_No capability changes detected._")
        return "\n".join(lines)
    lines.append("| Change | Severity | Phase | Category | Capability | Reason |")
    lines.append("| --- | --- | --- | --- | --- | --- |")
    sorted_items = sorted(
        diff["items"],
        key=lambda x: (0 if x["change"] == "added" else 1, -SEVERITY_ORDER.get(x["severity"], 0), x["category"], x["value"]),
    )
    for it in sorted_items:
        sym = "+" if it["change"] == "added" else "-"
        val = str(it["value"]).replace("|", "\\|")
        ph = it.get("phase") or "manager"
        lines.append(f"| `{sym}` | `{it['severity'].upper()}` | `{ph}` | `{it['category']}` | `{val}` | {it['reason']} |")
    return "\n".join(lines)


def format_diff_sarif(diff: dict[str, Any], artifact_uri: str = ".capseal.json") -> dict[str, Any]:
    """Emit SARIF 2.1.0 for GitHub Code Scanning / Security tab."""
    sev_to_level = {
        "critical": "error",
        "high": "error",
        "medium": "warning",
        "low": "note",
        "info": "note",
    }
    rules: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []
    for it in diff["items"]:
        if it["change"] != "added":
            continue
        rule_id = f"syscallseal/{it['category']}/{it['severity']}"
        if rule_id not in rules:
            rules[rule_id] = {
                "id": rule_id,
                "name": f"CapabilityEscalation_{it['category']}_{it['severity']}",
                "shortDescription": {"text": f"Added {it['severity']} {it['category']} capability"},
                "defaultConfiguration": {"level": sev_to_level.get(it["severity"], "warning")},
                "properties": {"security-severity": str({"critical": 9.5, "high": 8.0, "medium": 5.5, "low": 2.5, "info": 1.0}.get(it["severity"], 5.0))},
            }
        ph = f" [phase={it['phase']}]" if it.get("phase") else ""
        results.append(
            {
                "ruleId": rule_id,
                "level": sev_to_level.get(it["severity"], "warning"),
                "message": {
                    "text": f"Added {it['category']} capability `{it['value']}`{ph}: {it['reason']}"
                },
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": artifact_uri},
                            "region": {"startLine": 1},
                        }
                    }
                ],
            }
        )
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "SyscallSeal",
                        "informationUri": "https://github.com/aadct/syscallseal",
                        "rules": [rules[k] for k in sorted(rules)],
                    }
                },
                "results": results,
            }
        ],
    }
