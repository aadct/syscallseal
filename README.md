# SyscallSeal

**Rootless Landlock + `seccomp-unotify` capability manifests, `v1 → v2` diffs, and pause-on-escalation enforcement for package install scripts.**

Supply-chain worms like **Shai-Hulud** execute automatically inside `preinstall`/`postinstall`/`setup.py` hooks, scrape `~/.npmrc`, `~/.ssh`, `~/.aws`, AI assistant configs (`~/.claude`, `~/.codex`, `~/.gemini`, `~/.cursor`), CI tokens, and `/proc/self/environ`, exfiltrate credentials, and plant rogue `.github/workflows` files.

`SyscallSeal` wraps **any** install command (`npm`, `pip`, `cargo`, `go`, shell scripts) on Linux **without root, containers, or eBPF**, records its normalized FS/`execve`/DNS/network capabilities into `.capseal.json`, diffs package upgrades in CI (Text, JSON, Markdown PR summary, **SARIF 2.1.0**), and **pauses the process mid-syscall** (`seccomp-unotify`) when a command asks for a new capability.

- **Zero mandatory Python runtime dependencies** (stdlib Python 3.10+ + a ~60 KB C11 runtime compiled with `-Wall -Wextra -Werror`).
- **Rootless:** verified end-to-end as `nobody` (`euid=65534`, `--clear-groups`).
- **Adaptive Landlock ABI 1–8:** automatically uses TCP port rules (ABI 4+), `IOCTL_DEV` (ABI 5+), and optional abstract-Unix/signal scoping (ABI 6+).
- **Manager vs. lifecycle phase split:** detects `npm_lifecycle_event` (`preinstall`/`install`/`postinstall`/...) and Python PEP 517 / `setup.py` hooks in `execve` `envp`/`argv` and taints the entire subprocess tree (`lifecycle`). `npm` can still read `~/.npmrc` in the `manager` phase while `postinstall` scripts and their grandchildren remain **hard-blocked** from `~/.npmrc`, `/proc/self/environ`, AI configs, `.ssh`, `.aws`, and `.github/workflows`.
- **Bonus interop:** `syscallseal export-landrun` translates any `.capseal.json` into equivalent [`landrun`](https://github.com/Zouuup/landrun) CLI flags.

---

## Why Not Existing Tools?

| Tool | Scope | Diff `v1 → v2` | DNS QNAME | Pause on new cap | Rootless |
| --- | --- | :---: | :---: | :---: | :---: |
| [`google/capslock`](https://github.com/google/capslock) | Go static analysis | Yes (Go) | No | No | Yes |
| [`LavaMoat/LavaMoat`](https://github.com/LavaMoat/LavaMoat) | JS runtime only | JS policies | No | No | Yes |
| [`AikidoSec/safe-chain`](https://github.com/AikidoSec/safe-chain) | Known malware DB | No | No | Blocks known-bad | Yes |
| [`Zouuup/landrun`](https://github.com/Zouuup/landrun) | Manual Landlock flags | No | No | No | Yes |
| [`cilium/tetragon`](https://github.com/cilium/tetragon) | eBPF runtime policy | External | Yes | Kernel kill/sig | **No (root/eBPF)** |
| **`SyscallSeal`** | **Any Linux install cmd** | **Yes (`.capseal.json`)** | **Yes (UDP:53)** | **Yes (`seccomp-unotify` + `ADDFD`)** | **Yes** |

---

## Architecture

```text
syscallseal (Python 3.10+ CLI: normalization, diff, MD/SARIF, TTY prompts, --scrub-env)
       │  TSV policy + Unix socketpair IPC (prompts only on unseen/sensitive calls)
       ▼
syscallseal-rt (C11 supervisor, ~60 KB)
  ├─ Child: PR_SET_NO_NEW_PRIVS → Landlock ABI 1–8 (FS + TCP + optional Scope)
  │         → seccomp-BPF (blocks x32/non-x86_64 & io_uring*, traps fs/exec/net/danger
  │            & non-standard socket() families) → execve(cmd)
  └─ Parent: pidfd_getfd(listener_fd) [avoids sendmsg self-trap]
             → /proc/<pid>/mem reads guarded by SECCOMP_IOCTL_NOTIF_ID_VALID
             → envp/argv lifecycle taint tracking (manager vs lifecycle phase)
             → interactive ADDFD open injection for approved open* under Landlock strict
```

Key hardening details:
- **`io_uring_setup/enter/register` return `ENOSYS`**, forcing `libuv`/glibc back to `epoll` and closing async `seccomp-unotify` bypasses.
- **Non-`x86_64` and `x32` syscalls return `EPERM`.**
- **Fail-closed** in `enforce` mode if `/proc/<pid>/mem` cannot be opened (e.g., child calls `prctl(PR_SET_DUMPABLE, 0)`).
- **`LD_PRELOAD`, `LD_AUDIT`, `PYTHONSTARTUP`** (and `NODE_OPTIONS` in `lifecycle` phase) are flagged/blocked on `execve`.
- **Both `oldpath` and `newpath`** are validated on `rename*` and `link*`.
- **Secret redaction** strips tokens (`--token=`, `--password=`, `ghp_`, `npm_`, `AKIA`, `sk-`, `eyJ`) from recorded `argv`, including inside `sh -c "..."`.

---

## Build & Install

Requires Linux (`x86_64`, Landlock kernel 5.13+, `seccomp-unotify` 5.9+; `ADDFD` & `WAIT_KILLABLE_RECV` recommended), `gcc`, and Python 3.10+.

```bash
git clone https://github.com/aadct/syscallseal.git
cd syscallseal
make
sudo make install                          # installs /usr/local/bin/syscallseal-rt
python3 -m pip install --no-build-isolation --no-deps .
syscallseal check
```

---

## Quickstart

```bash
# 1. Record baseline install (optionally scrub secret-like env vars)
syscallseal record -o v1.capseal.json --package pkg@1.0.0 --scrub-env \
  -- npm install --no-audit --no-fund pkg@1.0.0

# 2. Record upgraded version
syscallseal record -o v2.capseal.json --package pkg@1.1.0 --scrub-env \
  -- npm install --no-audit --no-fund pkg@1.1.0

# 3. Diff (text | json | md | sarif); exit 0 clean, 10 low/medium, 20 high/critical
syscallseal diff v1.capseal.json v2.capseal.json --fail-on medium
syscallseal diff v1.capseal.json v2.capseal.json --format md --out diff.md
syscallseal diff v1.capseal.json v2.capseal.json --format sarif --out syscallseal.sarif

# 4. Enforce baseline with Landlock strict + seccomp-unotify pause-and-prompt
syscallseal enforce -m v1.capseal.json --mode interactive --scrub-env \
  -- npm install --no-audit --no-fund pkg@1.1.0

# 5. Export equivalent landrun flags
syscallseal export-landrun v1.capseal.json
```

---

## GitHub Actions Usage

```yaml
- uses: aadct/syscallseal@v0.2.0
  with:
    baseline: .capseal.json
    command: "npm install --no-audit --no-fund"
    fail-on: medium
    scrub-env: "true"
```

Outputs a Markdown table to `$GITHUB_STEP_SUMMARY`, writes `syscallseal.sarif` (SARIF 2.1.0), and fails the PR with exit `10`/`20` on escalated capabilities. Set `enforce: "true"` to run under strict Landlock + `seccomp-unotify` enforcement instead of record+diff.

---

## Live Benchmark (`v0.2.0`, Direct DNS/No Proxy)

Measured with [`benchmarks/killtest.py`](benchmarks/killtest.py) (`--no-proxy`, clean isolated dirs and caches, **zero manual per-package edits**). Raw data: [`benchmarks/killtest_results.json`](benchmarks/killtest_results.json).

Environment: `Linux 7.0.0-48-generic x86_64` · `Landlock ABI 8 (errata=0xf)` · `Node v22.22.1 / npm 9.2.0` · `Python 3.14.4 / pip 25.1.1`.

| Ecosystem | Package (`v1 → v2`) | Time (`v1 / v2`) | Raw diff | Normalized diff | `medium+` noise | Max severity | `lifecycle` execs captured |
| --- | --- | ---: | ---: | ---: | ---: | --- | --- |
| npm | `chalk` `5.2.0 → 5.3.0` | `0.60s / 0.56s` | `+58` | `+1` | `0` | `info` | `—` |
| npm | `commander` `11.0.0 → 11.1.0` | `0.58s / 0.56s` | `+58` | `+1` | `0` | `info` | `—` |
| npm | `dotenv` `16.3.1 → 16.4.5` | `0.58s / 0.56s` | `+55` | `+2` | `0` | `low` | `—` |
| npm | `esbuild` `0.24.0 → 0.24.2` | `1.25s / 1.08s` | `+293` | `+2` | `0` | `low` | `/usr/bin/node`, `/usr/bin/sh`, `<PROJECT>/node_modules/esbuild/bin/esbuild` |
| pip | `click` `8.1.6 → 8.1.7` | `0.52s / 0.54s` | `+140` | `+0` | `0` | `none` | `—` |
| pip | `requests` `2.31.0 → 2.32.3` | `0.85s / 0.87s` | `+640` | `+0` | `0` | `none` | `—` |

Remaining items (none required manual edits):
- `info` on `chalk`/`commander`/`dotenv`/`esbuild`: Cloudflare CDN IP rotation on `:443` while DNS host (`registry.npmjs.org`) stayed unchanged.
- `low` on `dotenv`: non-deterministic `/proc/sys/vm/overcommit_memory` read.
- `low` on `esbuild`: genuine new optional dependency `@esbuild/netbsd-arm64` added in `0.24.2`.
- On all 4 npm installs, `npm`'s `~/.npmrc` read stayed cleanly in `manager` phase (`manager_only_sensitive_read: ["<HOME>/.npmrc"]`) — real `npm install chalk@5.3.0` enforced against `chalk@5.2.0`'s manifest passed with `0` violations and `0` denials **without** overriding `npm_config_userconfig`.

---

## Threat Model & Honest Limitations

- **Architecture:** `seccomp-BPF` filter currently enforces `x86_64` only (ARM64 support is not yet implemented).
- **TOCTOU:** `ADDFD` eliminates pathname TOCTOU on approved `open*` calls. Under `--landlock strict` (default), Landlock enforces FS and TCP port allowlists inside the kernel (immune to userspace pointer swapping). Under `--landlock off`, `SECCOMP_USER_NOTIF_FLAG_CONTINUE` retains the standard `seccomp-unotify` pointer-swap TOCTOU window.
- **Native builds untested in kill-test:** the 6-package benchmark covers pure JS, `esbuild`'s `postinstall`, and Python wheels (`requests` + 4 deps). Heavy `gcc`/`cmake`/`cargo` source builds may introduce additional cache/temp noise; `cargo` and `go` cache normalizers are included but not yet benchmarked against large crates/modules.
- **Encrypted DNS (DoH/DoT) & HTTP proxies:** DNS QNAME extraction inspects plaintext UDP port 53 (`sendto`/`sendmsg`/`sendmmsg`). Traffic routed through an HTTP proxy or DoH only reveals the proxy/DoH endpoint at the syscall layer.
- **Same-host credentials:** `lifecycle` tainting blocks `~/.npmrc`, `~/.ssh`, `~/.aws`, AI configs, `.github/workflows`, `.git/hooks`, and `/proc/self/environ`; pair with `--scrub-env` in CI to also keep secrets out of inherited environment variables.
- **Not a malware signature scanner:** `SyscallSeal` complements (rather than replaces) lockfile pinning, registry 2FA/OIDC trusted publishing, and advisory scanners.

## Testing

```bash
python3 -m unittest discover -s tests -v
```

Includes unit tests (`manifest`, `diff`, `md`/`sarif`, `scrub_env`, `export-landrun`) and live kernel integration tests (Landlock ABI enforcement, `seccomp-unotify` + `ADDFD`, DNS QNAME, `io_uring` block, `PR_SET_DUMPABLE=0` fail-closed, `rename` oldpath, `LD_PRELOAD` block, exotic `AF_VSOCK` block, and `manager` vs `lifecycle` `.npmrc`/`/proc/self/environ`/`.github/workflows` isolation).

## License

MIT
