"""Runtime launcher for syscallseal-rt with IPC pause-and-prompt handling."""

from __future__ import annotations

import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
from pathlib import Path
from typing import Any, Callable

from .manifest import (
    RunContext,
    build_manifest,
    export_policy_tsv,
    load_events_jsonl,
    normalize_fs_path,
    save_manifest,
    scrub_env,
)

def find_rt_binary() -> str:
    env_bin = os.environ.get("SYSCALLSEAL_RT")
    if env_bin and os.access(env_bin, os.X_OK):
        return env_bin
    # Local repo build takes priority during development
    repo_build = Path(__file__).resolve().parents[2] / "build" / "syscallseal-rt"
    if repo_build.is_file() and os.access(repo_build, os.X_OK):
        return str(repo_build)
    found = shutil.which("syscallseal-rt")
    if found:
        return found
    raise FileNotFoundError(
        "syscallseal-rt binary not found. Run `make && sudo make install` in the repository root or set SYSCALLSEAL_RT."
    )


def probe_capabilities() -> dict[str, Any]:
    rt = find_rt_binary()
    res = subprocess.run([rt, "--mode", "check"], capture_output=True, text=True, check=False)
    data = json.loads(res.stdout.strip()) if res.stdout.strip() else {"error": res.stderr.strip()}
    data["rt_binary"] = rt
    data["exit_code"] = res.returncode
    return data


def record_command(
    cmd: list[str],
    ctx: RunContext,
    *,
    output_manifest: str | Path | None = None,
    raw_events_path: str | Path | None = None,
    normalize: bool = True,
    cwd: str | None = None,
    allow_io_uring: bool = False,
    do_scrub_env: bool = False,
    keep_env: list[str] | None = None,
    verbose: bool = False,
    env: dict[str, str] | None = None,
) -> tuple[int, dict[str, Any], list[dict[str, Any]]]:
    rt = find_rt_binary()
    eff_env = dict(os.environ if env is None else env)
    stripped_env: list[str] = []
    if do_scrub_env:
        eff_env, stripped_env = scrub_env(eff_env, keep=keep_env or ())
    cleanup_raw = False
    if raw_events_path:
        raw_path = Path(raw_events_path)
        raw_path.parent.mkdir(parents=True, exist_ok=True)
    else:
        fd, tmp_name = tempfile.mkstemp(prefix="syscallseal-events-", suffix=".jsonl")
        os.close(fd)
        raw_path = Path(tmp_name)
        cleanup_raw = True

    rt_cmd = [rt, "--mode", "record", "--output", str(raw_path), "--landlock", "off"]
    if cwd:
        rt_cmd += ["--cwd", cwd]
    if allow_io_uring:
        rt_cmd += ["--allow-io-uring"]
    if verbose:
        rt_cmd += ["--verbose"]
    rt_cmd += ["--", *cmd]

    try:
        proc = subprocess.run(rt_cmd, env=eff_env, check=False)
        events = load_events_jsonl(raw_path)
    finally:
        if cleanup_raw and raw_path.exists():
            raw_path.unlink(missing_ok=True)

    manifest = build_manifest(events, ctx, normalize=normalize, keep_raw=True)
    if stripped_env:
        manifest.setdefault("meta", {})["scrubbed_env_keys"] = stripped_env
    if output_manifest:
        save_manifest(manifest, output_manifest)
    return proc.returncode, manifest, events


def _default_tty_prompt(prompt: dict[str, Any], landlock_mode: str) -> dict[str, Any]:
    event = prompt.get("event", "")
    op = prompt.get("op", "")
    target = prompt.get("target", "")
    port = prompt.get("port", 0)
    proto = prompt.get("proto", "")
    sens = prompt.get("sensitive", False)
    can_addfd = prompt.get("can_addfd", False)
    argv = prompt.get("argv") or []

    disp_target = f"{target}:{port}" if port else target
    phase = prompt.get("phase", "manager")
    badge = "\033[1;31mSENSITIVE\033[0m " if sens else ""
    ph_badge = "\033[1;35m[LIFECYCLE]\033[0m " if phase == "lifecycle" else ""
    extra = f" argv={argv}" if argv else ""
    proto_s = f" [{proto}]" if proto else ""

    sys.stderr.write(
        f"\n\033[1;33m[SyscallSeal PAUSED pid={prompt.get('pid')}]\033[0m "
        f"{ph_badge}{badge}{event}.{op}{proto_s} -> {disp_target}{extra}\n"
    )
    if can_addfd and landlock_mode == "strict":
        sys.stderr.write("  [a] Allow once (ADDFD)  [s] Allow & save  [d] Deny (EACCES)  [k] Kill tree > ")
    elif landlock_mode == "strict":
        sys.stderr.write("  (Note: Landlock strict may still block non-open syscalls)\n")
        sys.stderr.write("  [a] Allow once  [s] Allow & save  [d] Deny (EACCES)  [k] Kill tree > ")
    else:
        sys.stderr.write("  [a] Allow once  [s] Allow & save  [d] Deny (EACCES)  [k] Kill tree > ")
    sys.stderr.flush()

    try:
        choice = input().strip().lower()
    except (EOFError, KeyboardInterrupt):
        return {"action": "deny", "errno": 13}

    if choice in ("a", "allow"):
        return {"action": "allow_addfd" if can_addfd else "allow", "remember": True}
    if choice in ("s", "save"):
        return {"action": "allow_addfd" if can_addfd else "allow", "remember": True, "_save": True}
    if choice in ("k", "kill"):
        return {"action": "kill"}
    return {"action": "deny", "errno": 13}


def _record_decision_into_manifest(manifest: dict[str, Any], prompt: dict[str, Any], ctx: RunContext) -> None:
    caps = manifest.setdefault("capabilities", {})
    ev = prompt.get("event", "")
    op = prompt.get("op", "")
    target = prompt.get("target", "")
    port = int(prompt.get("port", 0) or 0)
    proto = prompt.get("proto", "")
    if ev == "fs":
        norm_t, sens = normalize_fs_path(target, op, ctx, normalize=True)
        key = "read" if op in ("read", "readdir") else "write"
        arr = caps.setdefault("fs", {}).setdefault(key, [])
        if norm_t not in arr:
            arr.append(norm_t)
            arr.sort()
        if sens:
            sarr = caps.setdefault("fs", {}).setdefault("sensitive", [])
            entry = f"{op}:{norm_t}"
            if entry not in sarr:
                sarr.append(entry)
                sarr.sort()
    elif ev == "exec":
        arr = caps.setdefault("exec", [])
        if target not in arr:
            arr.append(target)
            arr.sort()
    elif ev == "dns":
        arr = caps.setdefault("net", {}).setdefault("dns_hosts", [])
        h = target.lower()
        if h not in arr:
            arr.append(h)
            arr.sort()
    elif ev == "net":
        net = caps.setdefault("net", {})
        if proto == "unix":
            u = f"{op}:{target}"
            arr = net.setdefault("unix", [])
            if u not in arr:
                arr.append(u)
                arr.sort()
        else:
            ep = f"[{target}]:{port}" if ":" in target else f"{target}:{port}"
            k = "bind" if op == "bind" else "connect"
            arr = net.setdefault(k, [])
            if ep not in arr:
                arr.append(ep)
                arr.sort()
            pk = "bind_ports" if op == "bind" else "connect_ports"
            parr = net.setdefault(pk, [])
            if port > 0 and port not in parr:
                parr.append(port)
                parr.sort()


def enforce_command(
    cmd: list[str],
    manifest: dict[str, Any],
    ctx: RunContext,
    *,
    mode: str = "strict",  # "strict" | "interactive" | "audit"
    landlock_mode: str = "strict",  # "strict" | "off"
    landlock_net: bool = True,
    landlock_scope: bool = False,
    manifest_path: str | Path | None = None,
    save_updates: bool = False,
    allow_io_uring: bool = False,
    do_scrub_env: bool = False,
    keep_env: list[str] | None = None,
    verbose: bool = False,
    cwd: str | None = None,
    env: dict[str, str] | None = None,
    prompt_handler: Callable[[dict[str, Any], str], dict[str, Any]] | None = None,
) -> tuple[int, dict[str, Any]]:
    """Run cmd under Landlock + seccomp-unotify enforcing manifest capabilities."""
    rt = find_rt_binary()
    eff_env = dict(os.environ if env is None else env)
    stripped_env: list[str] = []
    if do_scrub_env:
        eff_env, stripped_env = scrub_env(eff_env, keep=keep_env or ())
    allow_addfd = (mode == "interactive")
    policy_text = export_policy_tsv(
        manifest,
        ctx,
        strict_deny=(mode != "audit"),
        allow_addfd=allow_addfd,
        landlock_net=landlock_net if landlock_mode == "strict" else False,
        landlock_scope=landlock_scope,
    )

    pfd, policy_path = tempfile.mkstemp(prefix="syscallseal-policy-", suffix=".tsv")
    with os.fdopen(pfd, "w", encoding="utf-8") as fp:
        fp.write(policy_text)

    parent_sock, child_sock = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
    os.set_inheritable(child_sock.fileno(), True)

    rt_cmd = [
        rt,
        "--mode", "enforce",
        "--policy", policy_path,
        "--ipc-fd", str(child_sock.fileno()),
        "--landlock", landlock_mode,
        "--new-pgid",
    ]
    if mode == "strict":
        rt_cmd += ["--strict-deny"]
    if cwd:
        rt_cmd += ["--cwd", cwd]
    if allow_io_uring:
        rt_cmd += ["--allow-io-uring"]
    if verbose:
        rt_cmd += ["--verbose"]
    rt_cmd += ["--", *cmd]

    violations: list[dict[str, Any]] = []
    stats: dict[str, Any] = {}
    updated_manifest = False

    def ipc_worker() -> None:
        nonlocal updated_manifest
        try:
            with (
                parent_sock.makefile("r", encoding="utf-8", newline="\n") as rfp,
                parent_sock.makefile("w", encoding="utf-8", newline="\n") as wfp,
            ):
                for line in rfp:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        msg = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    mtype = msg.get("type")
                    if mtype == "done":
                        stats.update(msg)
                        break
                    if mtype == "prompt":
                        if mode == "audit":
                            violations.append({**msg, "decision": "audit_allow"})
                            resp = {"action": "allow", "remember": True}
                        elif mode == "strict":
                            violations.append({**msg, "decision": "deny"})
                            resp = {"action": "deny", "errno": 13}
                        else:
                            handler = prompt_handler or _default_tty_prompt
                            resp = handler(msg, landlock_mode)
                            should_save = bool(resp.pop("_save", False)) or (
                                save_updates and resp.get("action") in ("allow", "allow_addfd")
                            )
                            violations.append({**msg, "decision": resp.get("action", "deny")})
                            if should_save:
                                _record_decision_into_manifest(manifest, msg, ctx)
                                updated_manifest = True
                        try:
                            wfp.write(json.dumps(resp) + "\n")
                            wfp.flush()
                        except BrokenPipeError:
                            break
        finally:
            try:
                parent_sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

    worker = threading.Thread(target=ipc_worker, daemon=True)
    worker.start()

    try:
        proc = subprocess.Popen(
            rt_cmd,
            pass_fds=(child_sock.fileno(),),
            env=eff_env,
            close_fds=True,
        )
        child_sock.close()
        rc = proc.wait()
        worker.join(timeout=5.0)
    finally:
        try:
            child_sock.close()
        except OSError:
            pass
        try:
            parent_sock.close()
        except OSError:
            pass
        Path(policy_path).unlink(missing_ok=True)

    if updated_manifest and manifest_path:
        save_manifest(manifest, manifest_path)

    report = {
        "exit_code": rc,
        "mode": mode,
        "landlock_mode": landlock_mode,
        "violations": violations,
        "stats": stats,
        "manifest_updated": updated_manifest,
        "scrubbed_env_keys": stripped_env,
    }
    return rc, report
