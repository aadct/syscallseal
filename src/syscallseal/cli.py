"""Command-line interface for SyscallSeal."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .diff import (
    diff_manifests,
    exit_code_for_diff,
    format_diff_markdown,
    format_diff_sarif,
    format_diff_text,
)
from .engine import enforce_command, probe_capabilities, record_command
from .manifest import (
    build_default_context,
    build_manifest,
    export_landrun_cmd,
    load_events_jsonl,
    load_manifest,
    save_manifest,
)


def _split_cmd(argv: list[str]) -> tuple[list[str], list[str]]:
    if "--" in argv:
        idx = argv.index("--")
        return argv[:idx], argv[idx + 1 :]
    return argv, []


def _cmd_check(args: argparse.Namespace) -> int:
    info = probe_capabilities()
    if args.json:
        print(json.dumps(info, indent=2))
    else:
        print(f"SyscallSeal {__version__}")
        print(f"  runtime:            {info.get('rt_binary')}")
        print(f"  Landlock ABI:       {info.get('landlock_abi')} (errata=0x{info.get('landlock_errata', 0):x})")
        print(f"  seccomp_unotify:    {info.get('seccomp_user_notif')}")
        print(f"  euid:               {info.get('euid')}")
        print(f"  rootless_ready:     {info.get('rootless_ready')}")
    return int(info.get("exit_code", 1))


def _cmd_record(args: argparse.Namespace, cmd: list[str]) -> int:
    if not cmd:
        print("Error: missing command after `--`", file=sys.stderr)
        return 2
    ctx = build_default_context(
        cmd,
        project_dir=args.project_dir,
        package=args.package or "",
        preset=args.preset,
        cache_dirs=args.cache_dir,
        venv_dir=args.venv_dir,
    )
    rc, manifest, events = record_command(
        cmd,
        ctx,
        output_manifest=args.output,
        raw_events_path=args.raw_events,
        normalize=not args.no_normalize,
        cwd=args.cwd,
        allow_io_uring=args.allow_io_uring,
        do_scrub_env=args.scrub_env,
        keep_env=args.keep_env,
        verbose=args.verbose,
    )
    caps = manifest["capabilities"]
    summary = (
        f"[syscallseal] recorded {len(events)} events -> {args.output} "
        f"(read={len(caps['fs']['read'])}, write={len(caps['fs']['write'])}, "
        f"exec={len(caps['exec'])}, dns={len(caps['net']['dns_hosts'])}, "
        f"ports={caps['net']['connect_ports']}, sens={len(caps['fs']['sensitive'])})"
    )
    print(summary, file=sys.stderr)
    return rc


def _cmd_normalize(args: argparse.Namespace) -> int:
    events = load_events_jsonl(args.raw_jsonl)
    ctx = build_default_context(
        [],
        project_dir=args.project_dir,
        package=args.package or "",
        preset=args.preset,
        cache_dirs=args.cache_dir,
        venv_dir=args.venv_dir,
    )
    manifest = build_manifest(events, ctx, normalize=not args.no_normalize, keep_raw=True)
    save_manifest(manifest, args.output)
    print(f"[syscallseal] normalized {len(events)} events -> {args.output}", file=sys.stderr)
    return 0


def _cmd_diff(args: argparse.Namespace) -> int:
    old_m = load_manifest(args.old_manifest)
    new_m = load_manifest(args.new_manifest)
    d = diff_manifests(old_m, new_m)
    fmt = "json" if args.json else args.format
    if fmt == "json":
        rendered = json.dumps(d, indent=2)
    elif fmt == "md":
        rendered = format_diff_markdown(d)
    elif fmt == "sarif":
        rendered = json.dumps(format_diff_sarif(d, artifact_uri=args.new_manifest), indent=2)
    else:
        rendered = format_diff_text(d, color=(sys.stdout.isatty() and not args.no_color and not args.out))
    if args.out:
        out_p = Path(args.out)
        out_p.parent.mkdir(parents=True, exist_ok=True)
        out_p.write_text(rendered + "\n", encoding="utf-8")
    else:
        print(rendered)
    return exit_code_for_diff(d, fail_on=args.fail_on)


def _cmd_export_landrun(args: argparse.Namespace) -> int:
    manifest = load_manifest(args.manifest)
    ctx = build_default_context(
        manifest.get("context", {}).get("command") or [],
        project_dir=args.project_dir,
        package=manifest.get("package") or "",
        preset=args.preset if args.preset != "auto" else manifest.get("preset", "auto"),
        cache_dirs=args.cache_dir,
        venv_dir=args.venv_dir,
    )
    print(export_landrun_cmd(manifest, ctx))
    return 0


def _cmd_enforce(args: argparse.Namespace, cmd: list[str]) -> int:
    if not cmd:
        print("Error: missing command after `--`", file=sys.stderr)
        return 2
    manifest = load_manifest(args.manifest)
    ctx = build_default_context(
        cmd,
        project_dir=args.project_dir,
        package=manifest.get("package") or "",
        preset=args.preset if args.preset != "auto" else manifest.get("preset", "auto"),
        cache_dirs=args.cache_dir,
        venv_dir=args.venv_dir,
    )
    eff_mode = args.mode
    if eff_mode == "auto":
        eff_mode = "interactive" if (sys.stdin.isatty() and sys.stderr.isatty()) else "strict"

    rc, report = enforce_command(
        cmd,
        manifest,
        ctx,
        mode=eff_mode,
        landlock_mode=args.landlock,
        landlock_net=not args.no_landlock_net,
        landlock_scope=args.landlock_scope,
        manifest_path=args.manifest,
        save_updates=args.update,
        allow_io_uring=args.allow_io_uring,
        do_scrub_env=args.scrub_env,
        keep_env=args.keep_env,
        verbose=args.verbose,
        cwd=args.cwd,
    )
    if args.json:
        print(json.dumps(report, indent=2), file=sys.stderr)
    elif report["violations"]:
        print(
            f"[syscallseal] {len(report['violations'])} policy escalation(s) intercepted "
            f"(mode={eff_mode}, landlock={args.landlock}):",
            file=sys.stderr,
        )
        for v in report["violations"][:20]:
            ep = f":{v['port']}" if v.get("port") else ""
            badge = " SENSITIVE" if v.get("sensitive") else ""
            ph = " LIFECYCLE" if v.get("phase") == "lifecycle" else ""
            print(
                f"  [{v['decision']}{ph}{badge}] {v['event']}.{v['op']} -> {v['target']}{ep}",
                file=sys.stderr,
            )
    return rc


def _cmd_inspect(args: argparse.Namespace) -> int:
    m = load_manifest(args.manifest)
    if args.json:
        print(json.dumps(m, indent=2))
        return 0
    c = m["capabilities"]
    print(f"Manifest: {args.manifest} (package={m.get('package')}, normalized={m.get('normalized')})")
    print(f"  fs.read ({len(c['fs']['read'])})")
    print(f"  fs.write ({len(c['fs']['write'])})")
    print(f"  fs.sensitive ({len(c['fs']['sensitive'])})")
    for s in c["fs"]["sensitive"][:10]:
        print(f"    ! {s}")
    print(f"  exec ({len(c['exec'])})")
    for e in c["exec"][:15]:
        print(f"    $ {e}")
    print(f"  net.dns_hosts ({len(c['net']['dns_hosts'])}): {', '.join(c['net']['dns_hosts'][:10])}")
    print(f"  net.connect_ports: {c['net']['connect_ports']}")
    print(f"  net.bind_ports:    {c['net']['bind_ports']}")
    if c.get("dangerous_syscalls"):
        print(f"  dangerous_syscalls: {c['dangerous_syscalls']}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="syscallseal",
        description="Rootless Landlock + seccomp-unotify capability manifests and diffing for install scripts.",
    )
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = p.add_subparsers(dest="subcmd", required=True)

    pc = sub.add_parser("check", help="Probe kernel Landlock ABI and seccomp-unotify support")
    pc.add_argument("--json", action="store_true")

    pr = sub.add_parser("record", help="Run a command and record its .capseal.json capability manifest")
    pr.add_argument("-o", "--output", default=".capseal.json")
    pr.add_argument("--raw-events", default=None, help="Also save deduplicated raw JSONL events")
    pr.add_argument("--package", default=None, help="Package label (e.g. chalk@5.3.0)")
    pr.add_argument("--preset", choices=["auto", "npm", "pip", "cargo", "go", "generic"], default="auto")
    pr.add_argument("--project-dir", default=None)
    pr.add_argument("--venv-dir", default=None)
    pr.add_argument("--cache-dir", action="append", default=[])
    pr.add_argument("--cwd", default=None)
    pr.add_argument("--no-normalize", action="store_true")
    pr.add_argument("--allow-io-uring", action="store_true")
    pr.add_argument("--scrub-env", action="store_true", help="Strip secret-like env vars before exec")
    pr.add_argument("--keep-env", action="append", default=[], help="Keep specific env var when --scrub-env is set")
    pr.add_argument("--verbose", action="store_true")

    pn = sub.add_parser("normalize", help="Rebuild a .capseal.json manifest from raw JSONL events")
    pn.add_argument("raw_jsonl")
    pn.add_argument("-o", "--output", default=".capseal.json")
    pn.add_argument("--package", default=None)
    pn.add_argument("--preset", choices=["auto", "npm", "pip", "cargo", "go", "generic"], default="auto")
    pn.add_argument("--project-dir", default=None)
    pn.add_argument("--venv-dir", default=None)
    pn.add_argument("--cache-dir", action="append", default=[])
    pn.add_argument("--no-normalize", action="store_true")

    pd = sub.add_parser("diff", help="Compare two .capseal.json manifests (v1 -> v2)")
    pd.add_argument("old_manifest")
    pd.add_argument("new_manifest")
    pd.add_argument("--format", choices=["text", "json", "md", "sarif"], default="text")
    pd.add_argument("--json", action="store_true", help="Alias for --format json")
    pd.add_argument("--out", default=None, help="Write formatted diff output to file")
    pd.add_argument("--no-color", action="store_true")
    pd.add_argument("--fail-on", choices=["info", "low", "medium", "high", "critical"], default="medium")

    pe = sub.add_parser("enforce", help="Enforce a .capseal.json manifest with Landlock + seccomp-unotify")
    pe.add_argument("-m", "--manifest", default=".capseal.json")
    pe.add_argument("--mode", choices=["auto", "strict", "interactive", "audit"], default="auto")
    pe.add_argument("--landlock", choices=["strict", "off"], default="strict")
    pe.add_argument("--no-landlock-net", action="store_true")
    pe.add_argument("--landlock-scope", action="store_true", help="Enable Landlock ABI 6+ signal/abstract-unix scope")
    pe.add_argument("--update", action="store_true", help="Save interactively approved capabilities to manifest")
    pe.add_argument("--preset", choices=["auto", "npm", "pip", "cargo", "go", "generic"], default="auto")
    pe.add_argument("--project-dir", default=None)
    pe.add_argument("--venv-dir", default=None)
    pe.add_argument("--cache-dir", action="append", default=[])
    pe.add_argument("--cwd", default=None)
    pe.add_argument("--allow-io-uring", action="store_true")
    pe.add_argument("--scrub-env", action="store_true", help="Strip secret-like env vars before exec")
    pe.add_argument("--keep-env", action="append", default=[], help="Keep specific env var when --scrub-env is set")
    pe.add_argument("--json", action="store_true")
    pe.add_argument("--verbose", action="store_true")

    pl = sub.add_parser("export-landrun", help="Export a .capseal.json manifest to equivalent landrun CLI flags")
    pl.add_argument("manifest")
    pl.add_argument("--preset", choices=["auto", "npm", "pip", "cargo", "go", "generic"], default="auto")
    pl.add_argument("--project-dir", default=None)
    pl.add_argument("--venv-dir", default=None)
    pl.add_argument("--cache-dir", action="append", default=[])

    pi = sub.add_parser("inspect", help="Summarize a .capseal.json manifest")
    pi.add_argument("manifest")
    pi.add_argument("--json", action="store_true")
    return p


def main(argv: list[str] | None = None) -> None:
    raw = sys.argv[1:] if argv is None else list(argv)
    opt_part, cmd_part = _split_cmd(raw)
    args = build_parser().parse_args(opt_part)

    if args.subcmd == "check":
        raise SystemExit(_cmd_check(args))
    if args.subcmd == "record":
        raise SystemExit(_cmd_record(args, cmd_part))
    if args.subcmd == "normalize":
        raise SystemExit(_cmd_normalize(args))
    if args.subcmd == "diff":
        raise SystemExit(_cmd_diff(args))
    if args.subcmd == "enforce":
        raise SystemExit(_cmd_enforce(args, cmd_part))
    if args.subcmd == "export-landrun":
        raise SystemExit(_cmd_export_landrun(args))
    if args.subcmd == "inspect":
        raise SystemExit(_cmd_inspect(args))
    raise SystemExit(2)


if __name__ == "__main__":
    main()
