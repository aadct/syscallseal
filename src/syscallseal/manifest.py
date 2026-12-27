"""Manifest schema (.capseal.json), cache-noise normalization, and policy export."""

from __future__ import annotations

import ipaddress
import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

SCHEMA_VERSION = 1

# Paths that must ALWAYS be surfaced as sensitive (never collapsed into cache wildcards).
SENSITIVE_HOME_REL = (
    ".ssh",
    ".aws",
    ".azure",
    ".gnupg",
    ".kube",
    ".npmrc",
    ".pypirc",
    ".netrc",
    ".git-credentials",
    ".pgpass",
    ".my.cnf",
    ".vault-token",
    ".terraformrc",
    ".terraform.d/credentials.tfrc.json",
    ".docker/config.json",
    ".config/gh",
    ".config/gcloud",
    ".config/op",
    ".config/rclone",
    ".config/pip/pip.conf",
    ".config/stripe",
    ".config/vercel",
    ".config/netlify",
    ".config/heroku",
    ".config/fly",
    ".config/systemd/user",
    ".config/autostart",
    # AI coding assistant configs / tokens (targeted by 2025-2026 worms)
    ".claude",
    ".codex",
    ".gemini",
    ".cursor",
    ".continue",
    ".config/opencode",
    ".config/anthropic",
    ".config/openai",
    ".cargo/credentials",
    ".cargo/credentials.toml",
    ".gem/credentials",
    ".m2/settings.xml",
    ".bashrc",
    ".bash_profile",
    ".bash_login",
    ".profile",
    ".zshrc",
    ".zprofile",
    ".config/fish/config.fish",
)

SENSITIVE_ABS_PREFIXES = (
    "/etc/shadow",
    "/etc/gshadow",
    "/etc/sudoers",
    "/etc/sudoers.d",
    "/etc/ssh",
    "/etc/pam.d",
    "/etc/crontab",
    "/etc/cron.d",
    "/etc/cron.daily",
    "/etc/cron.hourly",
    "/etc/cron.weekly",
    "/etc/cron.monthly",
    "/etc/systemd/system",
    "/root/.ssh",
    "/root/.aws",
    "/root/.gnupg",
    "/root/.npmrc",
    "/root/.pypirc",
    "/root/.netrc",
    "/root/.git-credentials",
    "/root/.config/gh",
    "/root/.bashrc",
    "/root/.profile",
    "/root/.zshrc",
)

SENSITIVE_BASENAME_RE = re.compile(
    r"^(?:\.env(?:\.(?!example$|sample$|template$)[a-zA-Z0-9_-]+)?|"
    r"id_(?:rsa|ed25519|ecdsa|dsa)|"
    r"credentials(?:\.json|\.ya?ml|\.toml)?|"
    r"service-account.*\.json|"
    r".*\.pem)$",
    re.IGNORECASE,
)

SAFE_CERT_PREFIXES = (
    "/etc/ssl/",
    "/etc/ca-certificates/",
    "/usr/share/ca-certificates/",
    "/usr/lib/ssl/",
)

# Regexes for deterministic cache/temp noise normalization (applied only when normalize=True).
_PIP_TMP_RE = re.compile(
    r"^(/tmp|<TMP>)/pip-(install|unpack|build-env|req-build|metadata|modern-metadata|"
    r"ephem-wheel-cache|wheel|build-tracker|target|download|resolver|record)-[A-Za-z0-9._-]+(?:/.*)?$"
)
_NPM_ATOMIC_RE = re.compile(r"^(.*/node_modules)/\.([A-Za-z0-9_@.-]+)-[A-Za-z0-9]{6,}(/.*)?$")
_NODE_MODULES_PKG_RE = re.compile(
    r"^(.*/node_modules)/((?:@[A-Za-z0-9._-]+/)?[A-Za-z0-9._-]+)(?:/.*)?$"
)
_PYTHON_PYCACHE_RE = re.compile(r"^(.*)/__pycache__/[^/]+\.pyc(?:\.\d+)?$")
_PYTHON_TMP_RE = re.compile(r"^(/tmp|<TMP>)/tmp[A-Za-z0-9_]{6,}(/.*)?$")
_PIP_CACHE_RE = re.compile(r"^(.*/pip|.*/\.cache/pip)/(http|http-v2|wheels|selfcheck)(?:/.*)?$")
_NPM_CACHE_RE = re.compile(
    r"^(.*/\.npm|.*/npm-cache)/(_cacache|_logs|_npx|_prebuilds)(?:/.*)?$"
)
_CARGO_CACHE_RE = re.compile(r"^(.*/\.cargo)/(registry|git)(?:/.*)?$")
_GO_CACHE_RE = re.compile(r"^(.*/go/pkg/mod|.*/\.cache/go-build)(?:/.*)?$")
_PROC_PID_RE = re.compile(r"^/proc/\d+(/.*)?$")
_PTS_RE = re.compile(r"^/dev/pts/\d+$")
_SYS_LIB_READ_PREFIXES = (
    "/usr/lib/x86_64-linux-gnu/",
    "/usr/lib64/",
    "/usr/lib/",
    "/lib/x86_64-linux-gnu/",
    "/lib64/",
    "/lib/",
)
_SYS_SHARE_READ_PREFIXES = (
    "/usr/share/locale/",
    "/usr/share/zoneinfo/",
    "/usr/share/perl/",
    "/usr/share/perl5/",
    "/usr/share/nodejs/",
    "/usr/share/doc/",
)
_SYS_EXEC_PREFIXES = ("/usr/bin/", "/usr/sbin/", "/bin/", "/sbin/", "/usr/local/bin/")

# Standard package-manager read/probe files that are safe system/runtime noise.
_BENIGN_SYS_READ_EXACT = {
    "/etc/ld.so.cache",
    "/etc/localtime",
    "/etc/nsswitch.conf",
    "/etc/host.conf",
    "/etc/hosts",
    "/etc/resolv.conf",
    "/etc/gai.conf",
    "/etc/passwd",
    "/etc/group",
    "/etc/protocols",
    "/etc/services",
    "/etc/mime.types",
    "/etc/debian_version",
    "/etc/os-release",
    "/usr/lib/os-release",
    "/dev/null",
    "/dev/urandom",
    "/dev/random",
    "/dev/zero",
    "/dev/tty",
    "/sys/devices/system/cpu/online",
}

_VERSION_IN_NODE_RE = re.compile(r"node_modules/(@[^/]+/[^/]+|[^/]+)/")


@dataclass
class RunContext:
    project_dir: str = ""
    home_dir: str = ""
    tmp_dir: str = "/tmp"
    cache_dirs: list[str] = field(default_factory=list)
    venv_dir: str = ""
    package: str = ""
    command: list[str] = field(default_factory=list)
    preset: str = "generic"

    def normalized(self) -> "RunContext":
        p = os.path.abspath(self.project_dir) if self.project_dir else os.getcwd()
        h = os.path.abspath(self.home_dir) if self.home_dir else os.path.expanduser("~")
        t = os.path.abspath(self.tmp_dir) if self.tmp_dir else "/tmp"
        caches = [os.path.abspath(c) for c in self.cache_dirs if c]
        v = os.path.abspath(self.venv_dir) if self.venv_dir else ""
        return RunContext(
            project_dir=p.rstrip("/") or "/",
            home_dir=h.rstrip("/") or "/",
            tmp_dir=t.rstrip("/") or "/",
            cache_dirs=[c.rstrip("/") for c in caches],
            venv_dir=v.rstrip("/") if v else "",
            package=self.package,
            command=list(self.command),
            preset=self.preset,
        )


def is_sensitive_path(path: str, home_dir: str | None = None) -> bool:
    if not path:
        return False
    norm = path.rstrip("/") or "/"
    if norm in SAFE_CERT_PREFIXES or any(norm.startswith(p) for p in SAFE_CERT_PREFIXES):
        return False
    if "certifi/cacert.pem" in norm:
        return False
    for pref in SENSITIVE_ABS_PREFIXES:
        if norm == pref or norm.startswith(pref + "/"):
            return True
    homes = [home_dir.rstrip("/")] if home_dir else []
    default_home = os.path.expanduser("~").rstrip("/")
    if default_home and default_home not in homes:
        homes.append(default_home)
    if norm.startswith("<HOME>/"):
        rel = norm[len("<HOME>/") :]
        for srel in SENSITIVE_HOME_REL:
            if rel == srel or rel.startswith(srel + "/"):
                return True
    for h in homes:
        if h and norm.startswith(h + "/"):
            rel = norm[len(h) + 1 :]
            for srel in SENSITIVE_HOME_REL:
                if rel == srel or rel.startswith(srel + "/"):
                    return True
    # Match /home/<user>/.ssh etc.
    m = re.match(r"^/home/[^/]+/(.+)$", norm)
    if m:
        rel = m.group(1)
        for srel in SENSITIVE_HOME_REL:
            if rel == srel or rel.startswith(srel + "/"):
                return True
    base = os.path.basename(norm)
    if base and SENSITIVE_BASENAME_RE.match(base):
        # Ignore node_modules/python site-packages test fixtures like .pem only if inside CA dirs;
        # keep .env and key files always sensitive!
        if base.lower().endswith(".pem") and ("/ssl/" in norm or "ca-certificates" in norm):
            return False
        return True
    # CI / git persistence paths (targeted by Shai-Hulud 2.0 rogue workflows/hooks)
    if "/.github/workflows" in norm or norm.endswith("/.github/workflows") or "/.git/hooks" in norm:
        return True
    return False


def _replace_prefix(path: str, prefix: str, token: str) -> tuple[str, bool]:
    if not prefix or prefix == "/":
        return path, False
    p = prefix.rstrip("/")
    if path == p:
        return token, True
    if path.startswith(p + "/"):
        return token + path[len(p) :], True
    return path, False


def _is_under(path: str, prefix: str) -> bool:
    if not prefix:
        return False
    p = prefix.rstrip("/")
    return path == p or path.startswith(p + "/")


def normalize_fs_path(path: str, op: str, ctx: RunContext, normalize: bool = True) -> tuple[str, bool]:
    """Return (normalized_path, is_sensitive).

    Never collapses sensitive paths into cache wildcards.
    Only collapses read-only system library paths for read/readdir operations.
    """
    sens = is_sensitive_path(path, ctx.home_dir)
    if not normalize:
        return path, sens

    out = path
    # Keep raw path sensitivity decision sticky even after tokenizing
    if sens:
        out, _ = _replace_prefix(out, ctx.project_dir, "<PROJECT>")
        out, _ = _replace_prefix(out, ctx.home_dir, "<HOME>")
        return out, True

    # Project / venv / cache / tmp tokenization (most specific first)
    if ctx.venv_dir:
        out, hit = _replace_prefix(out, ctx.venv_dir, "<VENV>")
        if hit:
            m_py = re.match(r"^<VENV>/lib/python\d+\.\d+/site-packages/([^/]+)(?:/.*)?$", out)
            if m_py:
                # Preserve top-level package name, collapse dist-info/pycache churn inside it
                pkg_entry = m_py.group(1)
                pkg_entry = re.sub(r"-(\d+(?:\.\d+)*[a-zA-Z0-9._-]*)\.dist-info$", "-<VER>.dist-info", pkg_entry)
                return f"<VENV>/site-packages/{pkg_entry}", False
            m_bin = re.match(r"^<VENV>/bin/(.+)$", out)
            if m_bin:
                return f"<VENV>/bin/{m_bin.group(1)}", False
            return out, False

    for cdir in ctx.cache_dirs:
        out, hit = _replace_prefix(out, cdir, "<CACHE>")
        if hit:
            return "<CACHE>/**", False

    if ctx.project_dir and ctx.project_dir != ctx.home_dir:
        out, hit = _replace_prefix(out, ctx.project_dir, "<PROJECT>")
        if hit:
            if out.startswith("<PROJECT>/node_modules/.cache/") or out == "<PROJECT>/node_modules/.cache":
                return "<PROJECT>/node_modules/.cache/**", False
            if _NPM_ATOMIC_RE.match(out):
                return "<PROJECT>/node_modules/<atomic-tmp>", False
            if out.startswith("<PROJECT>/node_modules/.package-lock.json"):
                return "<PROJECT>/node_modules/.package-lock.json", False
            if out.startswith("<PROJECT>/node_modules/.bin/"):
                return out, False
            m_nm = _NODE_MODULES_PKG_RE.match(out)
            if m_nm:
                return f"<PROJECT>/node_modules/{m_nm.group(2)}/**", False
            if ctx.preset == "cargo" and (out.startswith("<PROJECT>/target/") or out == "<PROJECT>/target"):
                return "<PROJECT>/target/**", False
            return out, False

    # Home caches (never touches .ssh/.aws/.npmrc because sens=True exited early!)
    out, _ = _replace_prefix(out, ctx.home_dir, "<HOME>")

    m_npm_c = _NPM_CACHE_RE.match(out)
    if m_npm_c:
        return f"{m_npm_c.group(1)}/{m_npm_c.group(2)}/**", False

    m_pip_c = _PIP_CACHE_RE.match(out)
    if m_pip_c:
        return f"{m_pip_c.group(1)}/{m_pip_c.group(2)}/**", False

    m_cargo_c = _CARGO_CACHE_RE.match(out)
    if m_cargo_c:
        return f"{m_cargo_c.group(1)}/{m_cargo_c.group(2)}/**", False

    m_go_c = _GO_CACHE_RE.match(out)
    if m_go_c:
        return f"{m_go_c.group(1)}/**", False

    # Scoped temp dir
    if ctx.tmp_dir and ctx.tmp_dir != "/tmp":
        out, hit = _replace_prefix(out, ctx.tmp_dir, "<TMP>")
        if hit:
            m_pip = _PIP_TMP_RE.match(out)
            if m_pip:
                return f"<TMP>/pip-{m_pip.group(2)}-*/**", False
            if _PYTHON_TMP_RE.match(out):
                return "<TMP>/tmp*/**", False
            # Python tempfile.gettempdir() writes an 8-char random probe directly inside TMPDIR
            if re.match(r"^<TMP>/[a-z0-9_]{8}$", out):
                return "<TMP>/<tempfile-probe>", False
            return out, False

    if out.startswith("/tmp/"):
        m_pip = _PIP_TMP_RE.match(out)
        if m_pip:
            return f"/tmp/pip-{m_pip.group(2)}-*/**", False
        # Do NOT collapse arbitrary /tmp/foo writes (potential malware staging!),
        # only Python mkdtemp-style /tmp/tmpXXXXXX when inside tmp
        if re.match(r"^/tmp/tmp[A-Za-z0-9_]{6,}(?:/.*)?$", out):
            return "/tmp/tmp*/**", False

    # /proc/<pid> -> /proc/<SELF>
    m_proc = _PROC_PID_RE.match(out)
    if m_proc:
        suffix = m_proc.group(1) or ""
        # Collapse fd/stat lookup noise on own proc entries
        if re.match(r"^/(?:fd|task)/\d+", suffix):
            suffix = re.sub(r"\d+", "<N>", suffix, count=1)
        return f"/proc/<SELF>{suffix}", False

    if _PTS_RE.match(out):
        return "/dev/pts/*", False

    # __pycache__/*.pyc collapse (only for reads/writes inside known dirs)
    m_pyc = _PYTHON_PYCACHE_RE.match(out)
    if m_pyc:
        out = f"{m_pyc.group(1)}/__pycache__/*.pyc"

    # Read-only system runtime libraries & shares
    is_read_only = op in ("read", "readdir")
    if is_read_only:
        if any(out.startswith(p) for p in _SYS_LIB_READ_PREFIXES):
            if "/python3" in out:
                return "<PYTHON_STDLIB>/**", False
            if "/node_modules/" in out:
                m_nm = re.match(r"^(/usr/lib/node_modules/[^/]+|/usr/local/lib/node_modules/[^/]+)", out)
                if m_nm:
                    return f"{m_nm.group(1)}/**", False
            return "<SYS_LIB>/**", False
        if any(out.startswith(p) for p in _SYS_SHARE_READ_PREFIXES):
            return "<SYS_SHARE>/**", False
        if any(out.startswith(p) for p in SAFE_CERT_PREFIXES):
            return "<SYS_CERTS>/**", False

    return out, False


def _classify_ip(addr: str) -> str:
    if addr.startswith("@") or addr.startswith("/"):
        return "unix"
    try:
        ip = ipaddress.ip_address(addr)
        if ip.is_loopback:
            return "loopback"
        if ip.is_private:
            return "private"
        return "public"
    except ValueError:
        return "other"


def _is_loopback_or_private(addr: str) -> bool:
    return _classify_ip(addr) in ("loopback", "private")


def build_manifest(
    events: list[dict[str, Any]],
    ctx: RunContext,
    normalize: bool = True,
    keep_raw: bool = False,
) -> dict[str, Any]:
    """Aggregate raw JSONL syscall events into a canonical .capseal.json manifest."""
    rc = ctx.normalized()
    fs_read: set[str] = set()
    fs_write: set[str] = set()
    fs_exec: set[str] = set()
    fs_sensitive: set[str] = set()
    exec_argv_samples: dict[str, list[str]] = {}
    dns_hosts: set[str] = set()
    net_connect: set[str] = set()
    net_bind: set[str] = set()
    net_unix: set[str] = set()
    net_connect_ports: set[int] = set()
    net_bind_ports: set[int] = set()
    net_public_ips: set[str] = set()
    dangerous_syscalls: set[str] = set()
    raw_counts = {"fs": 0, "exec": 0, "net": 0, "dns": 0, "syscall": 0}
    lifecycle_fs_sensitive: set[str] = set()
    manager_fs_sensitive_read: set[str] = set()
    lifecycle_exec: set[str] = set()
    lifecycle_dns: set[str] = set()
    lifecycle_ports: set[int] = set()
    lifecycle_fs_write: set[str] = set()
    lifecycle_danger: set[str] = set()

    for ev in events:
        etype = ev.get("event", "")
        op = ev.get("op", "")
        target = ev.get("target", "")
        phase = ev.get("phase", "manager")
        port = int(ev.get("port", 0) or 0)
        proto = ev.get("proto", "")
        if etype in raw_counts:
            raw_counts[etype] += 1

        if etype == "fs":
            norm_t, sens = normalize_fs_path(target, op, rc, normalize=normalize)
            if sens or ev.get("sensitive"):
                entry = f"{op}:{norm_t}"
                fs_sensitive.add(entry)
                if phase == "lifecycle":
                    lifecycle_fs_sensitive.add(entry)
                elif op in ("read", "readdir"):
                    manager_fs_sensitive_read.add(norm_t)
            if op in ("read", "readdir"):
                if normalize and norm_t in _BENIGN_SYS_READ_EXACT:
                    continue
                fs_read.add(norm_t)
            else:
                fs_write.add(norm_t)
                if phase == "lifecycle":
                    lifecycle_fs_write.add(norm_t)
        elif etype == "exec":
            norm_t = target
            if normalize:
                norm_t, _ = _replace_prefix(norm_t, rc.venv_dir, "<VENV>")
                norm_t, _ = _replace_prefix(norm_t, rc.project_dir, "<PROJECT>")
                norm_t, _ = _replace_prefix(norm_t, rc.home_dir, "<HOME>")
            fs_exec.add(norm_t)
            if phase == "lifecycle":
                lifecycle_exec.add(norm_t)
            argv = ev.get("argv") or []
            if argv and norm_t not in exec_argv_samples:
                exec_argv_samples[norm_t] = [str(a)[:120] for a in argv[:6]]
        elif etype == "dns":
            if target:
                dns_hosts.add(target.lower())
                if phase == "lifecycle":
                    lifecycle_dns.add(target.lower())
        elif etype == "net":
            if proto == "unix" or target.startswith("/") or target.startswith("@"):
                u = target
                if normalize:
                    u = re.sub(r"^/tmp/.*", "/tmp/<unix-sock>", u)
                net_unix.add(f"{op}:{u}")
            else:
                label = f"[{target}]:{port}" if ":" in target else f"{target}:{port}"
                if op == "bind":
                    if port > 0:
                        net_bind_ports.add(port)
                    # Normalize ephemeral loopback/wildcard binds when normalize=True
                    if normalize and port == 0:
                        net_bind.add(f"{target}:<ephemeral>")
                    else:
                        net_bind.add(label)
                else:
                    if port > 0:
                        net_connect_ports.add(port)
                        if phase == "lifecycle":
                            lifecycle_ports.add(port)
                    ip_cls = _classify_ip(target)
                    if ip_cls == "public":
                        net_public_ips.add(label)
                    net_connect.add(label)
        elif etype == "syscall":
            if target:
                dangerous_syscalls.add(target)
                if phase == "lifecycle":
                    lifecycle_danger.add(target)

    lc_sens_paths = {e.split(":", 1)[1] for e in lifecycle_fs_sensitive if ":" in e}
    manager_only_sens_read = sorted(manager_fs_sensitive_read - lc_sens_paths)

    # Deduplicate fs_read items already covered by fs_write only? No, keep separate for accurate diff.
    manifest: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "tool": "syscallseal",
        "package": rc.package or None,
        "preset": rc.preset,
        "normalized": normalize,
        "context": {
            "command": rc.command[:10],
            "has_project": bool(rc.project_dir),
            "has_venv": bool(rc.venv_dir),
            "cache_count": len(rc.cache_dirs),
        },
        "capabilities": {
            "fs": {
                "read": sorted(fs_read),
                "write": sorted(fs_write),
                "sensitive": sorted(fs_sensitive),
            },
            "exec": sorted(fs_exec),
            "net": {
                "dns_hosts": sorted(dns_hosts),
                "connect_ports": sorted(net_connect_ports),
                "bind_ports": sorted(net_bind_ports),
                "connect": sorted(net_connect),
                "bind": sorted(net_bind),
                "unix": sorted(net_unix),
                "public_endpoints": sorted(net_public_ips),
            },
            "dangerous_syscalls": sorted(dangerous_syscalls),
            "lifecycle": {
                "fs_write": sorted(lifecycle_fs_write),
                "fs_sensitive": sorted(lifecycle_fs_sensitive),
                "exec": sorted(lifecycle_exec),
                "dns_hosts": sorted(lifecycle_dns),
                "connect_ports": sorted(lifecycle_ports),
                "dangerous_syscalls": sorted(lifecycle_danger),
            },
            "manager_only_sensitive_read": manager_only_sens_read,
        },
        "meta": {
            "raw_event_counts": raw_counts,
            "exec_samples": {k: exec_argv_samples[k] for k in sorted(exec_argv_samples)},
        },
    }
    if keep_raw:
        manifest["meta"]["raw_event_total"] = len(events)
    return manifest


def save_manifest(manifest: dict[str, Any], path: str | Path) -> None:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    tmp = p.with_suffix(p.suffix + ".tmp")
    tmp.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    os.replace(tmp, p)


def load_manifest(path: str | Path) -> dict[str, Any]:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(data, dict) or "capabilities" not in data:
        raise ValueError(f"Invalid .capseal.json manifest: {path}")
    return data


def _expand_token_for_policy(path: str, ctx: RunContext) -> list[str]:
    """Expand normalized manifest tokens back to concrete filesystem paths for enforcement."""
    if path == "<SYS_LIB>/**":
        return ["/usr/lib", "/usr/lib64", "/lib", "/lib64"]
    if path == "<PYTHON_STDLIB>/**":
        return ["/usr/lib/python3", "/usr/lib/python3.14", "/usr/lib/python3.13", "/usr/lib/python3.12", "/usr/local/lib"]
    if path == "<SYS_SHARE>/**":
        return ["/usr/share/locale", "/usr/share/zoneinfo", "/usr/share/perl", "/usr/share/perl5", "/usr/share/nodejs"]
    if path == "<SYS_CERTS>/**":
        return ["/etc/ssl", "/etc/ca-certificates", "/usr/share/ca-certificates", "/usr/lib/ssl"]
    if path.startswith("/proc/<SELF>"):
        return ["/proc"]
    if path == "/dev/pts/*":
        return ["/dev/pts"]

    p = path
    if "<PROJECT>" in p:
        p = p.replace("<PROJECT>", ctx.project_dir)
    if "<HOME>" in p:
        p = p.replace("<HOME>", ctx.home_dir)
    if "<VENV>" in p:
        if not ctx.venv_dir:
            return []
        p = p.replace("<VENV>", ctx.venv_dir)
    if "<TMP>" in p:
        p = p.replace("<TMP>", ctx.tmp_dir)
    if "<CACHE>" in p:
        return list(ctx.cache_dirs) if ctx.cache_dirs else []
    # Convert glob suffixes to directory prefixes
    if p.endswith("/**"):
        p = p[:-3]
    elif p.endswith("/*"):
        p = p[:-2]
    if "<" in p and ">" in p:
        # Handle pip-*-*/ or node_modules/<atomic-tmp>
        parent = p.split("<", 1)[0].rstrip("/")
        if parent and parent != "/" and parent != ctx.home_dir:
            return [parent]
        return []
    if "*" in p:
        parent = p.split("*", 1)[0].rstrip("/")
        if parent and parent != "/" and parent != ctx.home_dir:
            return [parent]
        return []
    return [p]


def export_policy_tsv(
    manifest: dict[str, Any],
    ctx: RunContext,
    *,
    strict_deny: bool = True,
    allow_addfd: bool = False,
    landlock_net: bool = True,
    landlock_scope: bool = False,
) -> str:
    """Compile a .capseal.json manifest into a flat TSV policy file for syscallseal-rt."""
    rc = ctx.normalized()
    caps = manifest.get("capabilities", {})
    fs_caps = caps.get("fs", {})
    net_caps = caps.get("net", {})
    exec_caps = caps.get("exec", [])

    lines: list[str] = [
        "# Generated by SyscallSeal",
        f"OPT_DEFAULT_DENY\t{1 if strict_deny else 0}",
        f"OPT_ADDFD\t{1 if allow_addfd else 0}",
    ]
    if landlock_scope:
        lines.append("LL_SCOPE\t1")

    seen: set[str] = set()

    def emit(kind: str, val: str) -> None:
        val = val.strip()
        if not val:
            return
        line = f"{kind}\t{val}"
        if line not in seen:
            seen.add(line)
            lines.append(line)

    # Sensitive deny markers (always alert/pause even if parent exists)
    for pref in SENSITIVE_ABS_PREFIXES:
        emit("DENY_SENSITIVE", pref)
    if rc.home_dir:
        for rel in SENSITIVE_HOME_REL:
            emit("DENY_SENSITIVE", f"{rc.home_dir}/{rel}")
    if rc.project_dir:
        emit("DENY_SENSITIVE", f"{rc.project_dir}/.github/workflows")
        emit("DENY_SENSITIVE", f"{rc.project_dir}/.git/hooks")

    # Allow manager-only sensitive reads (e.g. npm reading ~/.npmrc) while keeping
    # tainted lifecycle scripts (preinstall/postinstall/setup.py) hard-denied!
    for entry in caps.get("manager_only_sensitive_read", []):
        for concrete in _expand_token_for_policy(entry, rc):
            if concrete.endswith(("/.npmrc", "/.config/pip/pip.conf", "/.pypirc", "/.cargo/config.toml")):
                emit("MANAGER_ALLOW_SENS", concrete)
                if os.path.exists(concrete):
                    emit("LL_RO", concrete)

    # Baseline benign runtime reads
    for exact in _BENIGN_SYS_READ_EXACT:
        emit("FS_R", exact)
        if os.path.exists(exact):
            emit("LL_RO", exact)
    for lib_dir in ("/usr/lib", "/usr/lib64", "/lib", "/lib64", "/etc/ssl", "/etc/ca-certificates", "/usr/share/ca-certificates"):
        if os.path.exists(lib_dir):
            emit("FS_R", lib_dir)
            emit("LL_RX", lib_dir)
    emit("FS_R", "/proc")
    emit("LL_RO", "/proc")
    emit("FS_W", "/dev/null")
    emit("LL_RW", "/dev/null")

    # Manifest FS reads
    for entry in fs_caps.get("read", []):
        for concrete in _expand_token_for_policy(entry, rc):
            if is_sensitive_path(concrete, rc.home_dir):
                continue
            emit("FS_R", concrete)
            if os.path.exists(concrete):
                emit("LL_RO", concrete)

    # Manifest FS writes
    for entry in fs_caps.get("write", []):
        for concrete in _expand_token_for_policy(entry, rc):
            if is_sensitive_path(concrete, rc.home_dir):
                continue
            emit("FS_W", concrete)
            emit("FS_R", concrete)
            if os.path.exists(concrete):
                emit("LL_RW", concrete)
            else:
                # For clean-checkout writes to files not yet created, grant Landlock on the
                # narrowest existing ancestor ONLY if inside project/venv/cache (never /, /tmp, $HOME).
                cand = os.path.dirname(concrete)
                allowed_roots = [r for r in (rc.project_dir, rc.venv_dir, *rc.cache_dirs) if r and r != "/" and r != rc.home_dir]
                while cand and cand != "/" and cand != rc.home_dir:
                    if os.path.exists(cand):
                        if any(_is_under(cand, ar) for ar in allowed_roots) and not is_sensitive_path(cand, rc.home_dir):
                            emit("LL_RW", cand)
                        break
                    parent = os.path.dirname(cand)
                    if parent == cand:
                        break
                    cand = parent

    # Manifest execs
    for entry in exec_caps:
        for concrete in _expand_token_for_policy(entry, rc):
            emit("EXEC", concrete)
            emit("FS_X", concrete)
            emit("FS_R", concrete)
            if os.path.exists(concrete):
                emit("LL_RX", concrete)

    # Always allow explicit workspace / cache / scoped tmp only if present in context?
    # Note: do NOT blindly allow project_dir write unless manifest recorded it (safer!),
    # except explicit cache dirs when passed.
    for cdir in rc.cache_dirs:
        if os.path.exists(cdir):
            emit("FS_W", cdir)
            emit("FS_R", cdir)
            emit("LL_RW", cdir)

    # Network rules
    dns_hosts = net_caps.get("dns_hosts", [])
    connect_ports = net_caps.get("connect_ports", [])
    bind_ports = net_caps.get("bind_ports", [])
    connect_list = net_caps.get("connect", [])
    bind_list = net_caps.get("bind", [])
    unix_list = net_caps.get("unix", [])

    for host in dns_hosts:
        emit("DNS_HOST", host)

    for ep in connect_list:
        if ep.endswith(":<ephemeral>"):
            continue
        emit("NET_CONNECT", ep)
    # Also allow connecting to any IP on ports recorded alongside DNS hosts (handles CDN rotation)
    # ONLY if explicit DNS hostnames were recorded for that manifest!
    if dns_hosts:
        for port in connect_ports:
            if port in (80, 443, 53):
                emit("NET_CONNECT", f"*:{port}")

    for ep in bind_list:
        if ep.endswith(":<ephemeral>"):
            host_part = ep.rsplit(":", 1)[0]
            emit("NET_BIND", f"{host_part}:*")
        else:
            emit("NET_BIND", ep)

    for u in unix_list:
        if ":" in u:
            _, path_u = u.split(":", 1)
            if "<unix-sock>" in path_u:
                emit("NET_CONNECT", f"UNIX_PREFIX:{path_u.split('<unix-sock>', 1)[0]}")
            else:
                emit("NET_CONNECT", f"UNIX:{path_u}")
                emit("NET_BIND", f"UNIX:{path_u}")

    if landlock_net:
        emit("LL_NET_ENFORCE", "1")
        for port in connect_ports:
            emit("LL_TCP_CONNECT", str(port))
        for port in bind_ports:
            emit("LL_TCP_BIND", str(port))
        if any(ep.endswith(":<ephemeral>") for ep in bind_list):
            emit("LL_TCP_BIND", "0")

    return "\n".join(lines) + "\n"


def load_events_jsonl(path: str | Path) -> list[dict[str, Any]]:
    events: list[dict[str, Any]] = []
    with Path(path).open("r", encoding="utf-8", errors="replace") as fp:
        for line in fp:
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(obj, dict) and "event" in obj:
                events.append(obj)
    return events


def detect_preset(cmd: list[str]) -> str:
    if not cmd:
        return "generic"
    joined = " ".join(cmd[:4]).lower()
    if any(x in joined for x in ("npm ", "/npm", "pnpm ", "yarn ", "npx ")):
        return "npm"
    if any(x in joined for x in ("pip ", "pip3 ", "-m pip", "uv pip")):
        return "pip"
    if "cargo" in joined:
        return "cargo"
    if joined.startswith("go ") or "/go " in joined:
        return "go"
    return "generic"


_SECRET_ENV_PATTERNS = re.compile(
    r"(?:^(?:AWS|GCP|GOOGLE_APPLICATION_CREDENTIALS|AZURE|OPENAI|ANTHROPIC|GEMINI|"
    r"GH|GITHUB|GITLAB|NPM_TOKEN|NODE_AUTH_TOKEN|PYPI|TWINE|CARGO_REGISTRY_TOKEN|"
    r"DOCKER_PASSWORD|ACTIONS_ID_TOKEN|ACTIONS_RUNTIME_TOKEN|CI_JOB_TOKEN|VERCEL|"
    r"NETLIFY|STRIPE|SLACK|HF_TOKEN|HUGGING_FACE)(?:_|$)|"
    r"(?:_TOKEN|_SECRET|_SECRET_KEY|_API_KEY|_ACCESS_KEY|_PRIVATE_KEY|_PASSWORD|_PASSWD|_AUTH)$)",
    re.IGNORECASE,
)


def scrub_env(env: dict[str, str], keep: list[str] | tuple[str, ...] = ()) -> tuple[dict[str, str], list[str]]:
    """Strip credential-like environment variables unless explicitly listed in keep."""
    keep_set = set(keep)
    clean: dict[str, str] = {}
    stripped: list[str] = []
    for k, v in env.items():
        if k in keep_set:
            clean[k] = v
        elif _SECRET_ENV_PATTERNS.search(k):
            stripped.append(k)
        else:
            clean[k] = v
    return clean, sorted(stripped)


def export_landrun_cmd(manifest: dict[str, Any], ctx: RunContext) -> str:
    """Export a .capseal.json manifest to an equivalent rootless `landrun` CLI command."""
    import shlex

    rc = ctx.normalized()
    caps = manifest.get("capabilities", {})
    fs_caps = caps.get("fs", {})
    net_caps = caps.get("net", {})
    ro: set[str] = {"/usr/lib", "/usr/lib64", "/lib", "/lib64", "/etc/ssl", "/etc/ca-certificates", "/proc"}
    rox: set[str] = set()
    rw: set[str] = set()

    for entry in fs_caps.get("read", []):
        for p in _expand_token_for_policy(entry, rc):
            if not is_sensitive_path(p, rc.home_dir):
                ro.add(p)
    for entry in fs_caps.get("write", []):
        for p in _expand_token_for_policy(entry, rc):
            if not is_sensitive_path(p, rc.home_dir):
                rw.add(p)
    for entry in caps.get("exec", []):
        for p in _expand_token_for_policy(entry, rc):
            rox.add(p)

    args = ["landrun"]
    for p in sorted(ro - rw - rox):
        args += ["--ro", p]
    for p in sorted(rox - rw):
        args += ["--rox", p]
    for p in sorted(rw):
        args += ["--rw", p]
    for port in sorted(set(int(x) for x in net_caps.get("connect_ports", []))):
        args += ["--connect-tcp", str(port)]
    for port in sorted(set(int(x) for x in net_caps.get("bind_ports", []))):
        args += ["--bind-tcp", str(port)]
    cmd = manifest.get("context", {}).get("command") or ["<cmd>"]
    args += ["--", *cmd]
    return " ".join(shlex.quote(a) for a in args)


def build_default_context(
    cmd: list[str],
    project_dir: str | None = None,
    package: str = "",
    preset: str = "auto",
    cache_dirs: list[str] | None = None,
    venv_dir: str | None = None,
) -> RunContext:
    home = os.path.expanduser("~")
    proj = project_dir or os.getcwd()
    eff_preset = detect_preset(cmd) if preset == "auto" else preset
    caches = list(cache_dirs or [])
    if not caches:
        if eff_preset == "npm":
            for cand in (os.environ.get("npm_config_cache"), os.environ.get("NPM_CONFIG_CACHE"), f"{home}/.npm"):
                if cand and cand not in caches:
                    caches.append(cand)
        elif eff_preset == "pip":
            for cand in (os.environ.get("PIP_CACHE_DIR"), os.environ.get("XDG_CACHE_HOME", f"{home}/.cache") + "/pip"):
                if cand and cand not in caches:
                    caches.append(cand)
        elif eff_preset == "cargo":
            ch = os.environ.get("CARGO_HOME", f"{home}/.cargo")
            for cand in (f"{ch}/registry", f"{ch}/git"):
                if cand not in caches:
                    caches.append(cand)
        elif eff_preset == "go":
            for cand in (os.environ.get("GOMODCACHE", f"{home}/go/pkg/mod"), os.environ.get("GOCACHE", f"{home}/.cache/go-build")):
                if cand and cand not in caches:
                    caches.append(cand)
    venv = venv_dir or os.environ.get("VIRTUAL_ENV", "")
    tmp = os.environ.get("TMPDIR", "/tmp")
    return RunContext(
        project_dir=proj,
        home_dir=home,
        tmp_dir=tmp,
        cache_dirs=caches,
        venv_dir=venv,
        package=package,
        command=list(cmd),
        preset=eff_preset,
    ).normalized()
