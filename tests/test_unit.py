"""Unit tests for SyscallSeal manifest normalization, sensitivity, and diffing."""

from __future__ import annotations

import json
import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from syscallseal.diff import (
    diff_manifests,
    exit_code_for_diff,
    format_diff_markdown,
    format_diff_sarif,
    format_diff_text,
)
from syscallseal.manifest import (
    RunContext,
    build_manifest,
    export_landrun_cmd,
    export_policy_tsv,
    is_sensitive_path,
    normalize_fs_path,
    scrub_env,
)


class TestManifestAndDiff(unittest.TestCase):
    def setUp(self) -> None:
        self.ctx = RunContext(
            project_dir="/tmp/work/proj",
            home_dir="/home/dev",
            tmp_dir="/tmp/sstmp",
            cache_dirs=["/home/dev/.npm", "/home/dev/.cache/pip"],
            venv_dir="/tmp/work/venv",
            package="demo@1.0.0",
            command=["npm", "install"],
            preset="npm",
        ).normalized()

    def test_sensitive_never_collapsed(self) -> None:
        for p in (
            "/home/dev/.ssh/id_rsa",
            "/home/dev/.npmrc",
            "/home/dev/.pypirc",
            "/home/dev/.aws/credentials",
            "/home/dev/.config/gh/hosts.yml",
            "/home/dev/.bashrc",
            "/etc/shadow",
            "/tmp/work/proj/.env",
            "/tmp/work/proj/.env.production",
            "/root/.ssh/id_ed25519",
        ):
            self.assertTrue(is_sensitive_path(p, "/home/dev"), f"expected sensitive: {p}")
            norm, sens = normalize_fs_path(p, "read", self.ctx, normalize=True)
            self.assertTrue(sens, f"normalization dropped sensitivity for {p} -> {norm}")
            self.assertNotIn("**", norm)

        # System certs and .env.example are not flagged
        self.assertFalse(is_sensitive_path("/etc/ssl/certs/ca-certificates.crt", "/home/dev"))
        self.assertFalse(is_sensitive_path("/tmp/work/proj/.env.example", "/home/dev"))
        self.assertFalse(is_sensitive_path("/tmp/work/venv/lib/python3.14/site-packages/certifi/cacert.pem", "/home/dev"))

    def test_cache_and_tmp_normalization(self) -> None:
        n1, s1 = normalize_fs_path("/home/dev/.npm/_cacache/content-v2/sha512/aa/bb/1234", "write", self.ctx)
        n2, s2 = normalize_fs_path("/home/dev/.npm/_cacache/content-v2/sha512/cc/dd/5678", "write", self.ctx)
        self.assertEqual(n1, "<CACHE>/**")
        self.assertEqual(n1, n2)
        self.assertFalse(s1 or s2)

        t1, _ = normalize_fs_path("/tmp/pip-install-abc123/pkg/setup.py", "read", self.ctx)
        t2, _ = normalize_fs_path("/tmp/pip-install-xyz987/pkg/setup.py", "read", self.ctx)
        self.assertEqual(t1, t2)

        a1, _ = normalize_fs_path("/tmp/work/proj/node_modules/.chalk-AbCdEf12/index.js", "write", self.ctx)
        a2, _ = normalize_fs_path("/tmp/work/proj/node_modules/.chalk-ZyXwVu98/index.js", "write", self.ctx)
        self.assertEqual(a1, a2)

        # Arbitrary /tmp drop is NOT collapsed (catches malware staging!)
        drop, _ = normalize_fs_path("/tmp/.xmrig_payload", "write", self.ctx)
        self.assertEqual(drop, "/tmp/.xmrig_payload")

        # Write to /usr/lib is NOT collapsed to <SYS_LIB>/**
        usr_w, _ = normalize_fs_path("/usr/lib/evil.so", "write", self.ctx)
        self.assertEqual(usr_w, "/usr/lib/evil.so")
        usr_r, _ = normalize_fs_path("/usr/lib/x86_64-linux-gnu/libc.so.6", "read", self.ctx)
        self.assertEqual(usr_r, "<SYS_LIB>/**")

    def test_diff_detects_supply_chain_escalation(self) -> None:
        v1 = build_manifest(
            [
                {"event": "exec", "op": "exec", "target": "/usr/bin/node"},
                {"event": "fs", "op": "write", "target": "/tmp/work/proj/node_modules/chalk/index.js"},
                {"event": "dns", "op": "query", "target": "registry.npmjs.org", "port": 53, "proto": "udp"},
                {"event": "net", "op": "connect", "target": "104.16.25.34", "port": 443, "proto": "ip4"},
            ],
            self.ctx,
        )
        v2_benign_cdn = build_manifest(
            [
                {"event": "exec", "op": "exec", "target": "/usr/bin/node"},
                {"event": "fs", "op": "write", "target": "/tmp/work/proj/node_modules/chalk/source/index.js"},
                {"event": "dns", "op": "query", "target": "registry.npmjs.org", "port": 53, "proto": "udp"},
                {"event": "net", "op": "connect", "target": "104.16.30.99", "port": 443, "proto": "ip4"},
            ],
            self.ctx,
        )
        d_cdn = diff_manifests(v1, v2_benign_cdn)
        self.assertEqual(d_cdn["max_severity"], "info")
        self.assertEqual(exit_code_for_diff(d_cdn, fail_on="medium"), 0)

        v2_evil = build_manifest(
            [
                {"event": "exec", "op": "exec", "target": "/usr/bin/node"},
                {"event": "exec", "op": "exec", "target": "/usr/bin/curl"},
                {"event": "fs", "op": "read", "target": "/home/dev/.ssh/id_rsa", "sensitive": True},
                {"event": "fs", "op": "write", "target": "/home/dev/.bashrc", "sensitive": True},
                {"event": "dns", "op": "query", "target": "exfil.evil.invalid", "port": 53, "proto": "udp"},
                {"event": "net", "op": "connect", "target": "198.51.100.42", "port": 8443, "proto": "ip4"},
                {"event": "syscall", "op": "danger", "target": "memfd_create", "sensitive": True},
            ],
            self.ctx,
        )
        d_evil = diff_manifests(v1, v2_evil)
        self.assertEqual(d_evil["max_severity"], "critical")
        self.assertEqual(exit_code_for_diff(d_evil, fail_on="medium"), 20)
        txt = format_diff_text(d_evil)
        self.assertIn("CRITICAL", txt)
        self.assertIn("/usr/bin/curl", txt)
        self.assertIn("exfil.evil.invalid", txt)
        self.assertIn("memfd_create", txt)

    def test_policy_export_never_emits_sensitive_allow(self) -> None:
        m = build_manifest(
            [
                {"event": "fs", "op": "read", "target": "/home/dev/.ssh/id_rsa", "sensitive": True},
                {"event": "fs", "op": "write", "target": "/tmp/work/proj/node_modules/chalk/index.js"},
                {"event": "dns", "op": "query", "target": "registry.npmjs.org", "port": 53, "proto": "udp"},
                {"event": "net", "op": "connect", "target": "104.16.25.34", "port": 443, "proto": "ip4"},
                {"event": "exec", "op": "exec", "target": "/usr/bin/node"},
            ],
            self.ctx,
        )
        tsv = export_policy_tsv(m, self.ctx, strict_deny=True, allow_addfd=True, landlock_net=True)
        for line in tsv.splitlines():
            if line.startswith(("FS_R\t", "FS_W\t", "LL_RO\t", "LL_RW\t")):
                self.assertNotIn(".ssh", line)
        self.assertIn("DENY_SENSITIVE\t/home/dev/.ssh", tsv)
        self.assertIn("OPT_ADDFD\t1", tsv)
        self.assertIn("LL_TCP_CONNECT\t443", tsv)
        self.assertIn("DNS_HOST\tregistry.npmjs.org", tsv)

    def test_v02_ai_configs_workflows_scrub_env_and_formats(self) -> None:
        # Shai-Hulud 2.0 sensitive targets
        for p in (
            "/home/dev/.claude/settings.json",
            "/home/dev/.codex/auth.json",
            "/home/dev/.gemini/config.json",
            "/home/dev/.cursor/mcp.json",
            "/home/dev/.azure/accessTokens.json",
            "/home/dev/.config/pip/pip.conf",
            "/home/dev/.pgpass",
            "/tmp/work/proj/.github/workflows/backdoor.yml",
            "/tmp/work/proj/.git/hooks/pre-commit",
        ):
            self.assertTrue(is_sensitive_path(p, "/home/dev"), f"expected sensitive: {p}")

        # cargo / go cache normalization
        cargo_ctx = RunContext(project_dir="/tmp/work/rs", home_dir="/home/dev", preset="cargo").normalized()
        cn, cs = normalize_fs_path("/home/dev/.cargo/registry/cache/index.crates.io/foo.crate", "write", cargo_ctx)
        self.assertEqual(cn, "<HOME>/.cargo/registry/**")
        self.assertFalse(cs)
        ct, _ = normalize_fs_path("/tmp/work/rs/target/debug/build/abc", "write", cargo_ctx)
        self.assertEqual(ct, "<PROJECT>/target/**")

        go_ctx = RunContext(project_dir="/tmp/work/go", home_dir="/home/dev", preset="go").normalized()
        gn, _ = normalize_fs_path("/home/dev/go/pkg/mod/github.com/a/b@v1/x.go", "write", go_ctx)
        self.assertEqual(gn, "<HOME>/go/pkg/mod/**")

        # scrub_env strips secrets, keeps explicit allowlist & safe vars
        cleaned, stripped = scrub_env(
            {
                "PATH": "/usr/bin",
                "HOME": "/home/dev",
                "GITHUB_TOKEN": "ghp_secret",
                "AWS_SECRET_ACCESS_KEY": "aws_sec",
                "OPENAI_API_KEY": "sk-123",
                "NPM_TOKEN": "npm_456",
                "MY_CUSTOM_API_KEY": "xyz",
                "KEEP_THIS_TOKEN": "ok",
            },
            keep=["KEEP_THIS_TOKEN"],
        )
        self.assertIn("PATH", cleaned)
        self.assertIn("KEEP_THIS_TOKEN", cleaned)
        for k in ("GITHUB_TOKEN", "AWS_SECRET_ACCESS_KEY", "OPENAI_API_KEY", "NPM_TOKEN", "MY_CUSTOM_API_KEY"):
            self.assertNotIn(k, cleaned)
            self.assertIn(k, stripped)

        # manager_only_sensitive_read emits MANAGER_ALLOW_SENS only for manager-only .npmrc
        v1 = build_manifest(
            [
                {"event": "fs", "op": "read", "target": "/home/dev/.npmrc", "phase": "manager", "sensitive": True},
                {"event": "exec", "op": "exec", "target": "/usr/bin/node", "phase": "manager"},
                {"event": "net", "op": "connect", "target": "104.16.25.34", "port": 443, "proto": "ip4"},
            ],
            self.ctx,
        )
        self.assertIn("<HOME>/.npmrc", v1["capabilities"]["manager_only_sensitive_read"])
        tsv = export_policy_tsv(v1, self.ctx, strict_deny=True, landlock_net=True)
        self.assertIn("MANAGER_ALLOW_SENS\t/home/dev/.npmrc", tsv)
        self.assertIn("DENY_SENSITIVE\t/home/dev/.npmrc", tsv)
        self.assertIn("DENY_SENSITIVE\t/tmp/work/proj/.github/workflows", tsv)

        # If lifecycle also touched .npmrc, manager_only_sensitive_read must NOT include it
        v2 = build_manifest(
            [
                {"event": "fs", "op": "read", "target": "/home/dev/.npmrc", "phase": "manager", "sensitive": True},
                {"event": "fs", "op": "read", "target": "/home/dev/.npmrc", "phase": "lifecycle", "sensitive": True},
                {"event": "fs", "op": "write", "target": "/tmp/work/proj/.github/workflows/pwn.yml", "phase": "lifecycle", "sensitive": True},
            ],
            self.ctx,
        )
        self.assertEqual(v2["capabilities"]["manager_only_sensitive_read"], [])
        d = diff_manifests(v1, v2)
        md = format_diff_markdown(d)
        self.assertIn("| `lifecycle` |", md)
        sarif = format_diff_sarif(d, artifact_uri="v2.capseal.json")
        self.assertEqual(sarif["version"], "2.1.0")
        self.assertTrue(len(sarif["runs"][0]["results"]) >= 1)

        lr = export_landrun_cmd(v1, self.ctx)
        self.assertTrue(lr.startswith("landrun "))
        self.assertIn("--connect-tcp 443", lr)
        self.assertNotIn(".npmrc", lr)


if __name__ == "__main__":
    unittest.main()
