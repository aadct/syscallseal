#!/usr/bin/env python3
"""Real-world v1 -> v2 install kill-test for SyscallSeal (npm + PyPI).

Measures raw vs normalized .capseal.json diff noise across real package upgrades
with ZERO manual per-package rule edits.
"""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from syscallseal.diff import diff_manifests
from syscallseal.engine import record_command
from syscallseal.manifest import RunContext, build_manifest

CASES = [
    ("npm", "chalk", "5.2.0", "5.3.0"),
    ("npm", "commander", "11.0.0", "11.1.0"),
    ("npm", "dotenv", "16.3.1", "16.4.5"),
    ("npm", "esbuild", "0.24.0", "0.24.2"),
    ("pip", "click", "8.1.6", "8.1.7"),
    ("pip", "requests", "2.31.0", "2.32.3"),
]


def run_one(eco: str, name: str, ver: str, base: Path, *, strip_proxy: bool = False) -> dict:
    run_dir = base / f"{eco}_{name}_{ver}"
    proj = run_dir / "proj"
    cache = run_dir / "cache"
    tmp = run_dir / "tmp"
    proj.mkdir(parents=True)
    cache.mkdir(parents=True)
    tmp.mkdir(parents=True)

    env = dict(os.environ)
    if strip_proxy:
        for k in ("http_proxy", "https_proxy", "HTTP_PROXY", "HTTPS_PROXY", "all_proxy", "ALL_PROXY"):
            env.pop(k, None)
    env["TMPDIR"] = str(tmp)
    venv = ""

    if eco == "npm":
        (proj / "package.json").write_text(
            json.dumps({"name": f"kt-{name}", "version": "1.0.0", "private": True}),
            encoding="utf-8",
        )
        env["npm_config_cache"] = str(cache)
        env["npm_config_update_notifier"] = "false"
        env["npm_config_fund"] = "false"
        env["npm_config_audit"] = "false"
        cmd = ["npm", "install", "--no-audit", "--no-fund", f"{name}@{ver}"]
    else:
        venv_dir = run_dir / "venv"
        subprocess.run([sys.executable, "-m", "venv", "--without-pip", str(venv_dir)], check=True)
        # Use system pip with --target or venv python? Actually full venv has pip copies -> isolate with --target!
        venv = str(venv_dir)
        env["PIP_CACHE_DIR"] = str(cache)
        env["PIP_DISABLE_PIP_VERSION_CHECK"] = "1"
        cmd = [
            sys.executable, "-m", "pip", "install",
            "--no-input",
            "--target", str(venv_dir / "lib" / f"python{sys.version_info.major}.{sys.version_info.minor}" / "site-packages"),
            f"{name}=={ver}",
        ]

    ctx = RunContext(
        project_dir=str(proj),
        home_dir=os.path.expanduser("~"),
        tmp_dir=str(tmp),
        cache_dirs=[str(cache)],
        venv_dir=venv,
        package=f"{name}@{ver}",
        command=cmd,
        preset=eco,
    ).normalized()

    t0 = time.monotonic()
    rc, norm_m, events = record_command(cmd, ctx, normalize=True, cwd=str(proj), env=env)
    elapsed = time.monotonic() - t0
    raw_m = build_manifest(events, ctx, normalize=False, keep_raw=True)
    return {
        "rc": rc,
        "elapsed": round(elapsed, 2),
        "events": len(events),
        "raw": raw_m,
        "norm": norm_m,
    }


def main() -> None:
    strip_proxy = "--no-proxy" in sys.argv
    results = []
    with tempfile.TemporaryDirectory(prefix="ss-killtest-") as td:
        base = Path(td)
        for eco, name, v1, v2 in CASES:
            print(f"[killtest] {eco}: {name} {v1} -> {v2} (no_proxy={strip_proxy}) ...", flush=True)
            r1 = run_one(eco, name, v1, base, strip_proxy=strip_proxy)
            r2 = run_one(eco, name, v2, base, strip_proxy=strip_proxy)
            d_raw = diff_manifests(r1["raw"], r2["raw"])
            d_norm = diff_manifests(r1["norm"], r2["norm"])
            # Actionable noise = added items with severity >= medium (would trip default CI gate / pause user)
            med_plus = [
                it for it in d_norm["items"]
                if it["change"] == "added" and it["severity"] in ("medium", "high", "critical")
            ]
            row = {
                "eco": eco,
                "pkg": name,
                "v1": v1,
                "v2": v2,
                "rc1": r1["rc"],
                "rc2": r2["rc"],
                "t1": r1["elapsed"],
                "t2": r2["elapsed"],
                "events_v1": r1["events"],
                "events_v2": r2["events"],
                "raw_added": d_raw["added_total"],
                "norm_added_total": d_norm["added_total"],
                "norm_added_actionable": d_norm["added_actionable"],
                "norm_added_med_plus": len(med_plus),
                "norm_max_sev": d_norm["max_severity"],
                "med_plus_items": med_plus,
                "low_info_items": [
                    it for it in d_norm["items"]
                    if it["change"] == "added" and it["severity"] in ("low", "info")
                ],
                "dns_v1": r1["norm"]["capabilities"]["net"]["dns_hosts"],
                "dns_v2": r2["norm"]["capabilities"]["net"]["dns_hosts"],
                "exec_v1": r1["norm"]["capabilities"]["exec"],
                "exec_v2": r2["norm"]["capabilities"]["exec"],
                "lifecycle_exec_v2": r2["norm"]["capabilities"].get("lifecycle", {}).get("exec", []),
                "sens_v2": r2["norm"]["capabilities"]["fs"]["sensitive"],
                "manager_only_sens_v2": r2["norm"]["capabilities"].get("manager_only_sensitive_read", []),
            }
            results.append(row)
            print(
                f"  rc={r1['rc']}/{r2['rc']} t={r1['elapsed']}s/{r2['elapsed']}s "
                f"events={r1['events']}/{r2['events']} "
                f"raw_diff=+{d_raw['added_total']} "
                f"norm_diff=+{d_norm['added_total']} (med+=+{len(med_plus)}, max={d_norm['max_severity']})",
                flush=True,
            )
            for it in med_plus[:12]:
                print(f"    ! [{it['severity'].upper()}] {it['category']}: {it['value']} ({it['reason']})", flush=True)

    out_path = Path(__file__).resolve().parent / "killtest_results.json"
    out_path.write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")
    print(f"\nSaved full results -> {out_path}")


if __name__ == "__main__":
    main()
