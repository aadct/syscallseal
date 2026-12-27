#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/landlock.h>
#include <linux/seccomp.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <unistd.h>

/* ── Kernel ABI fallbacks ─────────────────────────────────────────────────── */

#ifndef __NR_landlock_create_ruleset
#define __NR_landlock_create_ruleset 444
#endif
#ifndef __NR_landlock_add_rule
#define __NR_landlock_add_rule 445
#endif
#ifndef __NR_landlock_restrict_self
#define __NR_landlock_restrict_self 446
#endif
#ifndef __NR_pidfd_open
#define __NR_pidfd_open 434
#endif
#ifndef __NR_pidfd_getfd
#define __NR_pidfd_getfd 438
#endif
#ifndef __NR_openat2
#define __NR_openat2 437
#endif
#ifndef __NR_fchmodat2
#define __NR_fchmodat2 452
#endif
#ifndef __NR_io_uring_setup
#define __NR_io_uring_setup 425
#endif
#ifndef __NR_io_uring_enter
#define __NR_io_uring_enter 426
#endif
#ifndef __NR_io_uring_register
#define __NR_io_uring_register 427
#endif
#ifndef __NR_execveat
#define __NR_execveat 322
#endif
#ifndef __NR_memfd_create
#define __NR_memfd_create 319
#endif
#ifndef __NR_process_vm_readv
#define __NR_process_vm_readv 310
#endif
#ifndef __NR_process_vm_writev
#define __NR_process_vm_writev 311
#endif
#ifndef __NR_open_by_handle_at
#define __NR_open_by_handle_at 304
#endif
#ifndef __NR_sendmmsg
#define __NR_sendmmsg 307
#endif
#ifndef __NR_bpf
#define __NR_bpf 321
#endif
#ifndef __NR_userfaultfd
#define __NR_userfaultfd 323
#endif
#ifndef __NR_perf_event_open
#define __NR_perf_event_open 298
#endif
#ifndef __NR_renameat2
#define __NR_renameat2 316
#endif

#ifndef SECCOMP_RET_USER_NOTIF
#define SECCOMP_RET_USER_NOTIF 0x7fc00000U
#endif
#ifndef SECCOMP_FILTER_FLAG_NEW_LISTENER
#define SECCOMP_FILTER_FLAG_NEW_LISTENER (1UL << 3)
#endif
#ifndef SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV
#define SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV (1UL << 5)
#endif
#ifndef SECCOMP_USER_NOTIF_FLAG_CONTINUE
#define SECCOMP_USER_NOTIF_FLAG_CONTINUE (1UL << 0)
#endif
#ifndef SECCOMP_ADDFD_FLAG_SEND
#define SECCOMP_ADDFD_FLAG_SEND (1UL << 1)
#endif
#ifndef LANDLOCK_CREATE_RULESET_VERSION
#define LANDLOCK_CREATE_RULESET_VERSION (1U << 0)
#endif
#ifndef LANDLOCK_CREATE_RULESET_ERRATA
#define LANDLOCK_CREATE_RULESET_ERRATA (1U << 1)
#endif
#ifndef LANDLOCK_ACCESS_FS_REFER
#define LANDLOCK_ACCESS_FS_REFER (1ULL << 13)
#endif
#ifndef LANDLOCK_ACCESS_FS_TRUNCATE
#define LANDLOCK_ACCESS_FS_TRUNCATE (1ULL << 14)
#endif
#ifndef LANDLOCK_ACCESS_FS_IOCTL_DEV
#define LANDLOCK_ACCESS_FS_IOCTL_DEV (1ULL << 15)
#endif
#ifndef LANDLOCK_ACCESS_NET_BIND_TCP
#define LANDLOCK_ACCESS_NET_BIND_TCP (1ULL << 0)
#endif
#ifndef LANDLOCK_ACCESS_NET_CONNECT_TCP
#define LANDLOCK_ACCESS_NET_CONNECT_TCP (1ULL << 1)
#endif
#ifndef LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET
#define LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET (1ULL << 0)
#endif
#ifndef LANDLOCK_SCOPE_SIGNAL
#define LANDLOCK_SCOPE_SIGNAL (1ULL << 1)
#endif

#ifndef AT_EMPTY_PATH
#define AT_EMPTY_PATH 0x1000
#endif
#ifndef O_PATH
#define O_PATH 010000000
#endif
#ifndef O_TMPFILE
#define O_TMPFILE (020000000 | O_DIRECTORY)
#endif
#ifndef __X32_SYSCALL_BIT
#define __X32_SYSCALL_BIT 0x40000000
#endif

#define PATH_CAP 4096
#define MAX_ARGV_CAPTURE 8
#define ARGV_ITEM_CAP 160
#define MAX_POLICY_RULES 8192
#define MAX_DNS_FDS 256
#define MAX_DYNAMIC_ALLOW 1024
#define MAX_ENV_SCAN 256
#define ENV_ITEM_CAP 256
#define MAX_TAINTED_TGIDS 4096

struct open_how_compat {
    uint64_t flags;
    uint64_t mode;
    uint64_t resolve;
};

struct mmsghdr_compat {
    struct msghdr msg_hdr;
    unsigned int msg_len;
    unsigned int _pad;
};

struct landlock_attr_v6 {
    uint64_t handled_access_fs;
    uint64_t handled_access_net;
    uint64_t scoped;
};

enum run_mode {
    MODE_RECORD = 0,
    MODE_ENFORCE = 1,
    MODE_CHECK = 2,
};

enum landlock_mode {
    LL_OFF = 0,
    LL_STRICT = 1,
};

enum rule_kind {
    R_FS_R = 1,
    R_FS_W,
    R_FS_X,
    R_EXEC,
    R_NET_CONNECT,
    R_NET_BIND,
    R_DNS_HOST,
    R_DENY_SENSITIVE,
    R_MANAGER_ALLOW_SENS,
    R_LL_RO,
    R_LL_RX,
    R_LL_RW,
    R_LL_RWX,
    R_LL_TCP_CONNECT,
    R_LL_TCP_BIND,
};

struct rule_entry {
    enum rule_kind kind;
    char *val;
    /* Pre-parsed network rule fields */
    bool is_unix;
    bool is_cidr;
    bool wild_host;
    bool wild_port;
    uint32_t ipv4;
    uint32_t mask;
    char ip_str[INET6_ADDRSTRLEN];
    uint16_t port;
};

struct dns_fd_entry {
    int32_t tgid;
    int32_t fd;
    char host[64];
    uint16_t port;
    bool active;
};

struct dedup_set {
    uint64_t *hashes;
    char **keys;
    size_t cap;
    size_t count;
};

/* ── Global runtime state ─────────────────────────────────────────────────── */

static struct {
    enum run_mode mode;
    enum landlock_mode ll_mode;
    bool ll_scope;
    bool deny_io_uring;
    bool dedup;
    bool strict_non_interactive;
    bool default_deny;
    bool allow_addfd;
    bool use_new_pgid;
    bool verbose;
    const char *output_path;
    const char *policy_path;
    const char *cwd;
    int ipc_fd;
    FILE *out_fp;
    FILE *ipc_fp;
    int notif_fd;
    pid_t child_pid;
    bool initial_exec_pending;
    bool ll_net_enabled;
    int ll_abi;
    uint64_t stat_total;
    uint64_t stat_logged;
    uint64_t stat_prompts;
    uint64_t stat_denied;
    uint64_t stat_enoent;
    uint64_t stat_addfd;
    struct rule_entry *rules;
    size_t n_rules;
    size_t cap_rules;
    struct dns_fd_entry dns_fds[MAX_DNS_FDS];
    uint32_t tainted_tgids[MAX_TAINTED_TGIDS];
    size_t n_tainted;
    struct dedup_set seen;
    struct dedup_set dyn_allow;
} G;

/* ── Utility helpers ──────────────────────────────────────────────────────── */

static void die_errno(const char *msg) {
    fprintf(stderr, "[syscallseal-rt] %s: %s\n", msg, strerror(errno));
    exit(2);
}

static uint64_t fnv1a_hash(const char *s) {
    uint64_t h = 14695981039346656037ULL;
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        h ^= (uint64_t)*p;
        h *= 1099511628211ULL;
    }
    return h ? h : 1;
}

static void dedup_grow(struct dedup_set *ds) {
    size_t new_cap = ds->cap ? ds->cap * 2 : 1024;
    uint64_t *nh = calloc(new_cap, sizeof(*nh));
    char **nk = calloc(new_cap, sizeof(*nk));
    if (!nh || !nk) die_errno("calloc dedup");
    for (size_t i = 0; i < ds->cap; i++) {
        if (ds->hashes[i]) {
            size_t idx = ds->hashes[i] & (new_cap - 1);
            while (nh[idx]) idx = (idx + 1) & (new_cap - 1);
            nh[idx] = ds->hashes[i];
            nk[idx] = ds->keys[i];
        }
    }
    free(ds->hashes);
    free(ds->keys);
    ds->hashes = nh;
    ds->keys = nk;
    ds->cap = new_cap;
}

static bool dedup_contains(const struct dedup_set *ds, const char *key) {
    if (!ds->cap) return false;
    uint64_t h = fnv1a_hash(key);
    size_t idx = h & (ds->cap - 1);
    while (ds->hashes[idx]) {
        if (ds->hashes[idx] == h && strcmp(ds->keys[idx], key) == 0) return true;
        idx = (idx + 1) & (ds->cap - 1);
    }
    return false;
}

/* Returns true if newly inserted, false if already present. */
static bool dedup_insert(struct dedup_set *ds, const char *key) {
    if (ds->count * 2 >= ds->cap) dedup_grow(ds);
    uint64_t h = fnv1a_hash(key);
    size_t idx = h & (ds->cap - 1);
    while (ds->hashes[idx]) {
        if (ds->hashes[idx] == h && strcmp(ds->keys[idx], key) == 0) return false;
        idx = (idx + 1) & (ds->cap - 1);
    }
    ds->hashes[idx] = h;
    ds->keys[idx] = strdup(key);
    if (!ds->keys[idx]) die_errno("strdup dedup");
    ds->count++;
    return true;
}

static void json_write_escaped(FILE *fp, const char *s) {
    fputc('"', fp);
    for (const unsigned char *p = (const unsigned char *)s; *p; p++) {
        switch (*p) {
            case '"':  fputs("\\\"", fp); break;
            case '\\': fputs("\\\\", fp); break;
            case '\b': fputs("\\b", fp); break;
            case '\f': fputs("\\f", fp); break;
            case '\n': fputs("\\n", fp); break;
            case '\r': fputs("\\r", fp); break;
            case '\t': fputs("\\t", fp); break;
            default:
                if (*p < 0x20) {
                    fprintf(fp, "\\u%04x", *p);
                } else {
                    fputc(*p, fp);
                }
        }
    }
    fputc('"', fp);
}

static void normalize_path(const char *in, char *out, size_t out_sz) {
    if (!in || !*in) {
        if (out_sz) out[0] = '\0';
        return;
    }
    bool abs = (in[0] == '/');
    char *copy = strdup(in);
    if (!copy) {
        snprintf(out, out_sz, "%s", in);
        return;
    }
    char *parts[256];
    int n = 0;
    char *save = NULL;
    for (char *tok = strtok_r(copy, "/", &save); tok; tok = strtok_r(NULL, "/", &save)) {
        if (strcmp(tok, ".") == 0 || tok[0] == '\0') continue;
        if (strcmp(tok, "..") == 0) {
            if (n > 0 && strcmp(parts[n - 1], "..") != 0) {
                n--;
            } else if (!abs && n < 256) {
                parts[n++] = tok;
            }
            continue;
        }
        if (n < 256) parts[n++] = tok;
    }
    size_t pos = 0;
    if (abs) {
        if (pos + 1 < out_sz) out[pos++] = '/';
    }
    for (int i = 0; i < n; i++) {
        if (i > 0 && pos + 1 < out_sz) out[pos++] = '/';
        size_t len = strlen(parts[i]);
        if (pos + len >= out_sz) len = out_sz - pos - 1;
        memcpy(out + pos, parts[i], len);
        pos += len;
    }
    if (pos == 0 && out_sz > 1) {
        out[pos++] = abs ? '/' : '.';
    }
    out[pos] = '\0';
    free(copy);
}

/* ── Policy parsing ───────────────────────────────────────────────────────── */

static bool parse_ipv4_cidr(const char *s, uint32_t *ip_out, uint32_t *mask_out) {
    char buf[64];
    snprintf(buf, sizeof(buf), "%s", s);
    char *slash = strchr(buf, '/');
    int prefix = 32;
    if (slash) {
        *slash = '\0';
        prefix = atoi(slash + 1);
        if (prefix < 0 || prefix > 32) return false;
    }
    struct in_addr a;
    if (inet_pton(AF_INET, buf, &a) != 1) return false;
    uint32_t host_ip = ntohl(a.s_addr);
    uint32_t mask = (prefix == 0) ? 0U : (0xFFFFFFFFU << (32 - prefix));
    *ip_out = host_ip & mask;
    *mask_out = mask;
    return true;
}

static void add_rule(enum rule_kind kind, const char *val) {
    if (G.n_rules >= MAX_POLICY_RULES) return;
    if (G.n_rules == G.cap_rules) {
        G.cap_rules = G.cap_rules ? G.cap_rules * 2 : 256;
        G.rules = realloc(G.rules, G.cap_rules * sizeof(*G.rules));
        if (!G.rules) die_errno("realloc rules");
    }
    struct rule_entry *r = &G.rules[G.n_rules++];
    memset(r, 0, sizeof(*r));
    r->kind = kind;
    r->val = strdup(val);
    if (!r->val) die_errno("strdup rule");

    if (kind == R_NET_CONNECT || kind == R_NET_BIND) {
        if (strncmp(val, "UNIX:", 5) == 0 || strncmp(val, "UNIX_PREFIX:", 12) == 0) {
            r->is_unix = true;
            return;
        }
        /* Format: [IPv6]:port | IPv4/CIDR:port | *:port | IP:* */
        char host[128] = {0};
        const char *port_s = NULL;
        if (val[0] == '[') {
            const char *rb = strchr(val, ']');
            if (rb && rb[1] == ':') {
                size_t hl = (size_t)(rb - val - 1);
                if (hl >= sizeof(host)) hl = sizeof(host) - 1;
                memcpy(host, val + 1, hl);
                host[hl] = '\0';
                port_s = rb + 2;
            }
        } else {
            const char *colon = strrchr(val, ':');
            if (colon) {
                size_t hl = (size_t)(colon - val);
                if (hl >= sizeof(host)) hl = sizeof(host) - 1;
                memcpy(host, val, hl);
                host[hl] = '\0';
                port_s = colon + 1;
            }
        }
        if (strcmp(host, "*") == 0 || host[0] == '\0') {
            r->wild_host = true;
        } else if (strchr(host, '/') != NULL) {
            if (parse_ipv4_cidr(host, &r->ipv4, &r->mask)) {
                r->is_cidr = true;
            }
        } else {
            struct in_addr a4;
            if (inet_pton(AF_INET, host, &a4) == 1) {
                r->is_cidr = true;
                r->ipv4 = ntohl(a4.s_addr);
                r->mask = 0xFFFFFFFFU;
            } else {
                snprintf(r->ip_str, sizeof(r->ip_str), "%s", host);
            }
        }
        if (!port_s || strcmp(port_s, "*") == 0) {
            r->wild_port = true;
        } else {
            int p = atoi(port_s);
            if (p >= 0 && p <= 65535) r->port = (uint16_t)p;
        }
    }
}

static void load_policy(const char *path) {
    FILE *fp = fopen(path, "r");
    if (!fp) die_errno("open policy");
    char line[PATH_CAP + 64];
    while (fgets(line, sizeof(line), fp)) {
        size_t len = strlen(line);
        while (len > 0 && (line[len - 1] == '\n' || line[len - 1] == '\r')) {
            line[--len] = '\0';
        }
        if (len == 0 || line[0] == '#') continue;
        char *tab = strchr(line, '\t');
        if (!tab) continue;
        *tab = '\0';
        const char *k = line;
        const char *v = tab + 1;
        if (strcmp(k, "FS_R") == 0) add_rule(R_FS_R, v);
        else if (strcmp(k, "FS_W") == 0) add_rule(R_FS_W, v);
        else if (strcmp(k, "FS_X") == 0) add_rule(R_FS_X, v);
        else if (strcmp(k, "FS_RWX") == 0) {
            add_rule(R_FS_R, v);
            add_rule(R_FS_W, v);
            add_rule(R_FS_X, v);
        }
        else if (strcmp(k, "EXEC") == 0) add_rule(R_EXEC, v);
        else if (strcmp(k, "NET_CONNECT") == 0) add_rule(R_NET_CONNECT, v);
        else if (strcmp(k, "NET_BIND") == 0) add_rule(R_NET_BIND, v);
        else if (strcmp(k, "DNS_HOST") == 0) add_rule(R_DNS_HOST, v);
        else if (strcmp(k, "DENY_SENSITIVE") == 0) add_rule(R_DENY_SENSITIVE, v);
        else if (strcmp(k, "MANAGER_ALLOW_SENS") == 0) add_rule(R_MANAGER_ALLOW_SENS, v);
        else if (strcmp(k, "LL_RO") == 0) add_rule(R_LL_RO, v);
        else if (strcmp(k, "LL_RX") == 0) add_rule(R_LL_RX, v);
        else if (strcmp(k, "LL_RW") == 0) add_rule(R_LL_RW, v);
        else if (strcmp(k, "LL_RWX") == 0) add_rule(R_LL_RWX, v);
        else if (strcmp(k, "LL_TCP_CONNECT") == 0) {
            G.ll_net_enabled = true;
            add_rule(R_LL_TCP_CONNECT, v);
        }
        else if (strcmp(k, "LL_TCP_BIND") == 0) {
            G.ll_net_enabled = true;
            add_rule(R_LL_TCP_BIND, v);
        }
        else if (strcmp(k, "LL_NET_ENFORCE") == 0) {
            G.ll_net_enabled = (strcmp(v, "1") == 0);
        }
        else if (strcmp(k, "LL_SCOPE") == 0) {
            G.ll_scope = (strcmp(v, "1") == 0);
        }
        else if (strcmp(k, "OPT_DEFAULT_DENY") == 0) {
            G.default_deny = (strcmp(v, "1") == 0);
        }
        else if (strcmp(k, "OPT_ADDFD") == 0) {
            G.allow_addfd = (strcmp(v, "1") == 0);
        }
    }
    fclose(fp);
}

static bool path_matches_rule(const char *path, const char *rule) {
    if (!path || !rule || !*rule) return false;
    size_t rlen = strlen(rule);
    /* Wildcard prefix: trailing slash or slash-star */
    if (rlen >= 2 && rule[rlen - 2] == '/' && rule[rlen - 1] == '*') {
        size_t plen = rlen - 2;
        if (plen == 0) return path[0] == '/';
        if (strncmp(path, rule, plen) == 0 && (path[plen] == '\0' || path[plen] == '/')) return true;
        return false;
    }
    if (rlen == 1 && rule[0] == '/') return path[0] == '/';
    if (rule[rlen - 1] == '/') {
        return strncmp(path, rule, rlen) == 0 ||
               (strlen(path) == rlen - 1 && strncmp(path, rule, rlen - 1) == 0);
    }
    /* Exact match or directory child match */
    size_t plen = strlen(path);
    if (plen == rlen && strcmp(path, rule) == 0) return true;
    if (plen > rlen && strncmp(path, rule, rlen) == 0 && path[rlen] == '/') return true;
    return false;
}

static bool is_sensitive_path(const char *path) {
    for (size_t i = 0; i < G.n_rules; i++) {
        if (G.rules[i].kind == R_DENY_SENSITIVE) {
            if (path_matches_rule(path, G.rules[i].val)) return true;
        }
    }
    return false;
}

static bool manager_allows_sensitive(const char *path) {
    for (size_t i = 0; i < G.n_rules; i++) {
        if (G.rules[i].kind == R_MANAGER_ALLOW_SENS) {
            if (path_matches_rule(path, G.rules[i].val)) return true;
        }
    }
    return false;
}

static bool is_proc_environ_path(const char *path) {
    if (!path) return false;
    if (strcmp(path, "/proc/self/environ") == 0 || strcmp(path, "/proc/thread-self/environ") == 0) {
        return true;
    }
    if (strncmp(path, "/proc/", 6) == 0) {
        const char *p = path + 6;
        if (*p >= '0' && *p <= '9') {
            while (*p >= '0' && *p <= '9') p++;
            if (strcmp(p, "/environ") == 0) return true;
        }
    }
    return false;
}

static bool tainted_contains(uint32_t tgid) {
    if (tgid <= 1 || G.n_tainted == 0) return false;
    uint32_t idx = (tgid * 2654435761U) & (MAX_TAINTED_TGIDS - 1);
    for (size_t probe = 0; probe < MAX_TAINTED_TGIDS; probe++) {
        uint32_t v = G.tainted_tgids[(idx + probe) & (MAX_TAINTED_TGIDS - 1)];
        if (v == 0) return false;
        if (v == tgid) return true;
    }
    return false;
}

static void tainted_add(uint32_t tgid) {
    if (tgid <= 1 || tgid == (uint32_t)G.child_pid) return;
    if (G.n_tainted * 2 >= MAX_TAINTED_TGIDS) return;
    uint32_t idx = (tgid * 2654435761U) & (MAX_TAINTED_TGIDS - 1);
    for (size_t probe = 0; probe < MAX_TAINTED_TGIDS; probe++) {
        size_t s = (idx + probe) & (MAX_TAINTED_TGIDS - 1);
        if (G.tainted_tgids[s] == tgid) return;
        if (G.tainted_tgids[s] == 0) {
            G.tainted_tgids[s] = tgid;
            G.n_tainted++;
            return;
        }
    }
}

static bool read_proc_tgid_ppid(uint32_t pid, uint32_t *tgid_out, uint32_t *ppid_out) {
    char p[64];
    snprintf(p, sizeof(p), "/proc/%u/status", pid);
    FILE *fp = fopen(p, "r");
    if (!fp) return false;
    char line[256];
    bool ok = false;
    if (tgid_out) *tgid_out = pid;
    if (ppid_out) *ppid_out = 0;
    while (fgets(line, sizeof(line), fp)) {
        if (tgid_out && strncmp(line, "Tgid:", 5) == 0) {
            unsigned long v = 0;
            if (sscanf(line + 5, "%lu", &v) == 1) { *tgid_out = (uint32_t)v; ok = true; }
        } else if (ppid_out && strncmp(line, "PPid:", 5) == 0) {
            unsigned long v = 0;
            if (sscanf(line + 5, "%lu", &v) == 1) { *ppid_out = (uint32_t)v; ok = true; }
        }
    }
    fclose(fp);
    return ok;
}

static bool is_pid_lifecycle(uint32_t pid) {
    if (G.n_tainted == 0) return false;
    uint32_t cur = pid;
    uint32_t orig_tgid = pid;
    for (int depth = 0; depth < 6 && cur > 1; depth++) {
        uint32_t tgid = cur, ppid = 0;
        if (!read_proc_tgid_ppid(cur, &tgid, &ppid)) break;
        if (depth == 0) orig_tgid = tgid;
        if (tainted_contains(tgid)) {
            if (depth > 0) tainted_add(orig_tgid);
            return true;
        }
        if (tgid == (uint32_t)G.child_pid || ppid <= 1 || ppid == cur) break;
        cur = ppid;
    }
    return false;
}

static bool fs_rule_allows(enum rule_kind kind, const char *path) {
    for (size_t i = 0; i < G.n_rules; i++) {
        if (G.rules[i].kind == kind && path_matches_rule(path, G.rules[i].val)) return true;
    }
    /* Write implies read in typical manifest semantics when checking R */
    if (kind == R_FS_R) {
        for (size_t i = 0; i < G.n_rules; i++) {
            if (G.rules[i].kind == R_FS_W && path_matches_rule(path, G.rules[i].val)) return true;
        }
    }
    return false;
}

static bool exec_rule_allows(const char *path) {
    for (size_t i = 0; i < G.n_rules; i++) {
        if ((G.rules[i].kind == R_EXEC || G.rules[i].kind == R_FS_X) &&
            path_matches_rule(path, G.rules[i].val)) {
            return true;
        }
    }
    return false;
}

static bool net_rule_allows(enum rule_kind kind, bool is_unix, const char *addr, uint16_t port) {
    struct in_addr a4;
    bool have_v4 = (!is_unix && inet_pton(AF_INET, addr, &a4) == 1);
    uint32_t ip4 = have_v4 ? ntohl(a4.s_addr) : 0;

    for (size_t i = 0; i < G.n_rules; i++) {
        const struct rule_entry *r = &G.rules[i];
        if (r->kind != kind) continue;
        if (is_unix) {
            if (!r->is_unix) continue;
            if (strncmp(r->val, "UNIX:", 5) == 0 && strcmp(addr, r->val + 5) == 0) return true;
            if (strncmp(r->val, "UNIX_PREFIX:", 12) == 0 &&
                strncmp(addr, r->val + 12, strlen(r->val + 12)) == 0) return true;
            continue;
        }
        if (r->is_unix) continue;
        if (!r->wild_port && r->port != port) continue;
        if (r->wild_host) return true;
        if (r->is_cidr && have_v4 && (ip4 & r->mask) == r->ipv4) return true;
        if (!r->is_cidr && r->ip_str[0] && strcasecmp(r->ip_str, addr) == 0) return true;
    }
    return false;
}

static bool dns_rule_allows(const char *host) {
    size_t hlen = strlen(host);
    for (size_t i = 0; i < G.n_rules; i++) {
        if (G.rules[i].kind != R_DNS_HOST) continue;
        const char *pat = G.rules[i].val;
        if (strcmp(pat, "*") == 0) return true;
        if (strcasecmp(pat, host) == 0) return true;
        if (pat[0] == '*' && pat[1] == '.') {
            const char *suf = pat + 1; /* ".example.com" */
            size_t slen = strlen(suf);
            if (hlen > slen && strcasecmp(host + hlen - slen, suf) == 0) return true;
        }
    }
    return false;
}

/* ── Landlock setup (adaptive ABI 1..8) ───────────────────────────────────── */

static int landlock_probe_abi(void) {
    long abi = syscall(__NR_landlock_create_ruleset, NULL, 0, LANDLOCK_CREATE_RULESET_VERSION);
    if (abi < 0) return -errno;
    return (int)abi;
}

static int landlock_probe_errata(void) {
    long e = syscall(__NR_landlock_create_ruleset, NULL, 0, LANDLOCK_CREATE_RULESET_ERRATA);
    if (e < 0) return 0;
    return (int)e;
}

static void setup_landlock_child(void) {
    if (G.ll_mode == LL_OFF) return;
    int abi = landlock_probe_abi();
    if (abi <= 0) {
        fprintf(stderr, "[syscallseal-rt] warning: Landlock unavailable (abi=%d), continuing with seccomp only\n", abi);
        return;
    }
    uint64_t fs_mask =
        LANDLOCK_ACCESS_FS_EXECUTE |
        LANDLOCK_ACCESS_FS_WRITE_FILE |
        LANDLOCK_ACCESS_FS_READ_FILE |
        LANDLOCK_ACCESS_FS_READ_DIR |
        LANDLOCK_ACCESS_FS_REMOVE_DIR |
        LANDLOCK_ACCESS_FS_REMOVE_FILE |
        LANDLOCK_ACCESS_FS_MAKE_CHAR |
        LANDLOCK_ACCESS_FS_MAKE_DIR |
        LANDLOCK_ACCESS_FS_MAKE_REG |
        LANDLOCK_ACCESS_FS_MAKE_SOCK |
        LANDLOCK_ACCESS_FS_MAKE_FIFO |
        LANDLOCK_ACCESS_FS_MAKE_BLOCK |
        LANDLOCK_ACCESS_FS_MAKE_SYM;
    if (abi >= 2) fs_mask |= LANDLOCK_ACCESS_FS_REFER;
    if (abi >= 3) fs_mask |= LANDLOCK_ACCESS_FS_TRUNCATE;
    if (abi >= 5) fs_mask |= LANDLOCK_ACCESS_FS_IOCTL_DEV;

    uint64_t file_only_mask =
        (LANDLOCK_ACCESS_FS_EXECUTE |
         LANDLOCK_ACCESS_FS_WRITE_FILE |
         LANDLOCK_ACCESS_FS_READ_FILE |
         LANDLOCK_ACCESS_FS_TRUNCATE |
         LANDLOCK_ACCESS_FS_IOCTL_DEV) & fs_mask;

    struct landlock_attr_v6 attr;
    memset(&attr, 0, sizeof(attr));
    attr.handled_access_fs = fs_mask;
    size_t attr_size = sizeof(uint64_t);

    if (abi >= 4 && G.ll_net_enabled) {
        attr.handled_access_net = LANDLOCK_ACCESS_NET_BIND_TCP | LANDLOCK_ACCESS_NET_CONNECT_TCP;
        attr_size = 2 * sizeof(uint64_t);
    }
    if (abi >= 6 && G.ll_scope) {
        attr.scoped = LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET | LANDLOCK_SCOPE_SIGNAL;
        attr_size = sizeof(attr);
    }

    int rs_fd = (int)syscall(__NR_landlock_create_ruleset, &attr, attr_size, 0);
    if (rs_fd < 0) {
        die_errno("landlock_create_ruleset");
    }

    uint64_t ro_bits = (LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_READ_DIR) & fs_mask;
    uint64_t rx_bits = (LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_READ_DIR | LANDLOCK_ACCESS_FS_EXECUTE) & fs_mask;
    uint64_t rw_bits = fs_mask & ~LANDLOCK_ACCESS_FS_EXECUTE;
    uint64_t rwx_bits = fs_mask;

    for (size_t i = 0; i < G.n_rules; i++) {
        const struct rule_entry *r = &G.rules[i];
        uint64_t access = 0;
        if (r->kind == R_LL_RO) access = ro_bits;
        else if (r->kind == R_LL_RX) access = rx_bits;
        else if (r->kind == R_LL_RW) access = rw_bits;
        else if (r->kind == R_LL_RWX) access = rwx_bits;
        else if (r->kind == R_LL_TCP_CONNECT && abi >= 4 && G.ll_net_enabled) {
            int port = atoi(r->val);
            if (port >= 0 && port <= 65535) {
                struct landlock_net_port_attr np = {
                    .allowed_access = LANDLOCK_ACCESS_NET_CONNECT_TCP,
                    .port = (uint64_t)port,
                };
                if (syscall(__NR_landlock_add_rule, rs_fd, LANDLOCK_RULE_NET_PORT, &np, 0) < 0 && G.verbose) {
                    fprintf(stderr, "[syscallseal-rt] LL_TCP_CONNECT %d failed: %s\n", port, strerror(errno));
                }
            }
            continue;
        } else if (r->kind == R_LL_TCP_BIND && abi >= 4 && G.ll_net_enabled) {
            int port = atoi(r->val);
            if (port >= 0 && port <= 65535) {
                struct landlock_net_port_attr np = {
                    .allowed_access = LANDLOCK_ACCESS_NET_BIND_TCP,
                    .port = (uint64_t)port,
                };
                if (syscall(__NR_landlock_add_rule, rs_fd, LANDLOCK_RULE_NET_PORT, &np, 0) < 0 && G.verbose) {
                    fprintf(stderr, "[syscallseal-rt] LL_TCP_BIND %d failed: %s\n", port, strerror(errno));
                }
            }
            continue;
        } else {
            continue;
        }

        int pfd = open(r->val, O_PATH | O_CLOEXEC);
        if (pfd < 0) {
            if (G.verbose && errno != ENOENT) {
                fprintf(stderr, "[syscallseal-rt] LL open %s: %s\n", r->val, strerror(errno));
            }
            continue;
        }
        struct stat st;
        if (fstat(pfd, &st) == 0 && !S_ISDIR(st.st_mode)) {
            access &= file_only_mask;
        }
        if (access != 0) {
            struct landlock_path_beneath_attr pb = {
                .allowed_access = access,
                .parent_fd = pfd,
            };
            if (syscall(__NR_landlock_add_rule, rs_fd, LANDLOCK_RULE_PATH_BENEATH, &pb, 0) < 0) {
                if (G.verbose) {
                    fprintf(stderr, "[syscallseal-rt] LL add %s (0x%llx): %s\n",
                            r->val, (unsigned long long)access, strerror(errno));
                }
            }
        }
        close(pfd);
    }

    if (syscall(__NR_landlock_restrict_self, rs_fd, 0) < 0) {
        die_errno("landlock_restrict_self");
    }
    close(rs_fd);
}

/* ── Seccomp BPF filter ───────────────────────────────────────────────────── */

static int add_notify_syscall(struct sock_filter *f, int n, uint32_t nr) {
    f[n++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, nr, 0, 1);
    f[n++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_USER_NOTIF);
    return n;
}

static int add_errno_syscall(struct sock_filter *f, int n, uint32_t nr, uint32_t err) {
    f[n++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, nr, 0, 1);
    f[n++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | err);
    return n;
}

static int install_seccomp_child(void) {
    struct sock_filter filter[256];
    int n = 0;

    /* Enforce x86_64 ABI; block x86/other arch escape */
    filter[n++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch));
    filter[n++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_X86_64, 1, 0);
    filter[n++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM);

    /* Load syscall number */
    filter[n++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr));

    /* Block x32 ABI syscalls */
    filter[n++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, __X32_SYSCALL_BIT, 0, 1);
    filter[n++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM);

    /* Close io_uring bypass (forces libuv/glibc cleanly back to epoll) */
    if (G.deny_io_uring) {
        n = add_errno_syscall(filter, n, __NR_io_uring_setup, ENOSYS);
        n = add_errno_syscall(filter, n, __NR_io_uring_enter, ENOSYS);
        n = add_errno_syscall(filter, n, __NR_io_uring_register, ENOSYS);
    }

    /* File opens / creates */
    n = add_notify_syscall(filter, n, __NR_open);
    n = add_notify_syscall(filter, n, __NR_openat);
    n = add_notify_syscall(filter, n, __NR_openat2);
    n = add_notify_syscall(filter, n, __NR_creat);

    /* Execution */
    n = add_notify_syscall(filter, n, __NR_execve);
    n = add_notify_syscall(filter, n, __NR_execveat);

    /* Filesystem mutations */
    n = add_notify_syscall(filter, n, __NR_unlink);
    n = add_notify_syscall(filter, n, __NR_unlinkat);
    n = add_notify_syscall(filter, n, __NR_rename);
    n = add_notify_syscall(filter, n, __NR_renameat);
    n = add_notify_syscall(filter, n, __NR_renameat2);
    n = add_notify_syscall(filter, n, __NR_mkdir);
    n = add_notify_syscall(filter, n, __NR_mkdirat);
    n = add_notify_syscall(filter, n, __NR_rmdir);
    n = add_notify_syscall(filter, n, __NR_chmod);
    n = add_notify_syscall(filter, n, __NR_fchmodat);
    n = add_notify_syscall(filter, n, __NR_fchmodat2);
    n = add_notify_syscall(filter, n, __NR_symlink);
    n = add_notify_syscall(filter, n, __NR_symlinkat);
    n = add_notify_syscall(filter, n, __NR_link);
    n = add_notify_syscall(filter, n, __NR_linkat);
    n = add_notify_syscall(filter, n, __NR_truncate);

    /* Network & DNS */
    n = add_notify_syscall(filter, n, __NR_connect);
    n = add_notify_syscall(filter, n, __NR_bind);
    n = add_notify_syscall(filter, n, __NR_sendto);
    n = add_notify_syscall(filter, n, __NR_sendmsg);
    n = add_notify_syscall(filter, n, __NR_sendmmsg);

    /* Dangerous / escape syscalls */
    n = add_notify_syscall(filter, n, __NR_memfd_create);
    n = add_notify_syscall(filter, n, __NR_ptrace);
    n = add_notify_syscall(filter, n, __NR_process_vm_readv);
    n = add_notify_syscall(filter, n, __NR_process_vm_writev);
    n = add_notify_syscall(filter, n, __NR_open_by_handle_at);
    n = add_notify_syscall(filter, n, __NR_mount);
    n = add_notify_syscall(filter, n, __NR_unshare);
    n = add_notify_syscall(filter, n, __NR_setns);
    n = add_notify_syscall(filter, n, __NR_bpf);
    n = add_notify_syscall(filter, n, __NR_userfaultfd);
    n = add_notify_syscall(filter, n, __NR_perf_event_open);

    /* Exotic socket families (allow AF_UNSPEC/UNIX/INET/INET6/NETLINK in kernel with 0 overhead) */
    filter[n++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_socket, 0, 12);
    filter[n++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[0]) + 4);
    filter[n++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, 0, 1, 0);
    filter[n++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_USER_NOTIF);
    filter[n++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[0]));
    filter[n++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AF_UNSPEC, 5, 0);
    filter[n++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AF_UNIX, 4, 0);
    filter[n++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AF_INET, 3, 0);
    filter[n++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AF_INET6, 2, 0);
    filter[n++] = (struct sock_filter)BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AF_NETLINK, 1, 0);
    filter[n++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_USER_NOTIF);
    filter[n++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW);
    /* Restore nr register for subsequent checks (unreachable when nr==socket) */
    filter[n++] = (struct sock_filter)BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr));

    /* Default allow */
    filter[n++] = (struct sock_filter)BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW);

    struct sock_fprog prog = {
        .len = (unsigned short)n,
        .filter = filter,
    };

    unsigned long flags = SECCOMP_FILTER_FLAG_NEW_LISTENER | SECCOMP_FILTER_FLAG_WAIT_KILLABLE_RECV;
    int fd = (int)syscall(__NR_seccomp, SECCOMP_SET_MODE_FILTER, flags, &prog);
    if (fd < 0 && errno == EINVAL) {
        /* Fallback for kernels < 5.19 without WAIT_KILLABLE_RECV */
        flags = SECCOMP_FILTER_FLAG_NEW_LISTENER;
        fd = (int)syscall(__NR_seccomp, SECCOMP_SET_MODE_FILTER, flags, &prog);
    }
    if (fd < 0) die_errno("seccomp(NEW_LISTENER)");
    return fd;
}

/* ── Safe child memory & /proc inspection ─────────────────────────────────── */

static bool id_valid(uint64_t id) {
    return ioctl(G.notif_fd, SECCOMP_IOCTL_NOTIF_ID_VALID, &id) == 0;
}

static int open_proc_mem(uint32_t pid, uint64_t id) {
    char path[64];
    snprintf(path, sizeof(path), "/proc/%u/mem", pid);
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return -1;
    if (!id_valid(id)) {
        close(fd);
        return -1;
    }
    return fd;
}

static bool read_mem_exact(int mem_fd, uint64_t addr, void *buf, size_t len, uint64_t id) {
    if (addr == 0 || len == 0) return false;
    uint8_t *p = (uint8_t *)buf;
    size_t got = 0;
    while (got < len) {
        ssize_t r = pread(mem_fd, p + got, len - got, (off_t)(addr + got));
        if (r <= 0) return false;
        got += (size_t)r;
    }
    return id_valid(id);
}

static bool read_cstr(int mem_fd, uint64_t addr, char *out, size_t out_sz, uint64_t id) {
    if (addr == 0 || out_sz == 0) return false;
    size_t pos = 0;
    while (pos + 1 < out_sz) {
        size_t chunk = out_sz - 1 - pos;
        if (chunk > 256) chunk = 256;
        /* Avoid crossing a page boundary blindly into an unmapped page */
        size_t page_rem = 4096 - (size_t)((addr + pos) & 4095ULL);
        if (chunk > page_rem) chunk = page_rem;
        ssize_t r = pread(mem_fd, out + pos, chunk, (off_t)(addr + pos));
        if (r <= 0) {
            if (pos == 0) return false;
            break;
        }
        void *nul = memchr(out + pos, '\0', (size_t)r);
        if (nul) {
            out[pos + (size_t)((char *)nul - (out + pos))] = '\0';
            return id_valid(id);
        }
        pos += (size_t)r;
    }
    out[out_sz - 1] = '\0';
    return id_valid(id);
}

static bool read_proc_status_meta(uint32_t pid, uint32_t *tgid_out, uint32_t *euid_out, mode_t *umask_out) {
    char p[64];
    snprintf(p, sizeof(p), "/proc/%u/status", pid);
    FILE *fp = fopen(p, "r");
    if (!fp) return false;
    char line[256];
    bool ok_tgid = false, ok_uid = false;
    if (tgid_out) *tgid_out = pid;
    if (euid_out) *euid_out = (uint32_t)-1;
    if (umask_out) *umask_out = 0022;
    while (fgets(line, sizeof(line), fp)) {
        if (tgid_out && strncmp(line, "Tgid:", 5) == 0) {
            unsigned long v = 0;
            if (sscanf(line + 5, "%lu", &v) == 1) {
                *tgid_out = (uint32_t)v;
                ok_tgid = true;
            }
        } else if (euid_out && strncmp(line, "Uid:", 4) == 0) {
            unsigned long ruid = 0, euid = 0;
            if (sscanf(line + 4, "%lu %lu", &ruid, &euid) == 2) {
                *euid_out = (uint32_t)euid;
                ok_uid = true;
            }
        } else if (umask_out && strncmp(line, "Umask:", 6) == 0) {
            unsigned int um = 022;
            if (sscanf(line + 6, "%o", &um) == 1) {
                *umask_out = (mode_t)um;
            }
        }
    }
    fclose(fp);
    return ok_tgid || ok_uid;
}

static bool resolve_dirfd_path(uint32_t pid, int dirfd, const char *rel, char *out, size_t out_sz) {
    char raw[PATH_CAP];
    if (rel && rel[0] == '/') {
        normalize_path(rel, out, out_sz);
        return true;
    }
    char linkp[64];
    if (dirfd == AT_FDCWD) {
        snprintf(linkp, sizeof(linkp), "/proc/%u/cwd", pid);
    } else {
        snprintf(linkp, sizeof(linkp), "/proc/%u/fd/%d", pid, dirfd);
    }
    char base[PATH_CAP];
    ssize_t n = readlink(linkp, base, sizeof(base) - 1);
    if (n < 0) {
        if (rel && rel[0]) {
            snprintf(out, out_sz, "%s", rel);
        } else {
            snprintf(out, out_sz, "<fd:%d>", dirfd);
        }
        return false;
    }
    base[n] = '\0';
    if (!rel || rel[0] == '\0') {
        normalize_path(base, out, out_sz);
    } else {
        size_t bl = strlen(base);
        size_t rl = strlen(rel);
        if (bl + 1 + rl < sizeof(raw)) {
            memcpy(raw, base, bl);
            raw[bl] = '/';
            memcpy(raw + bl + 1, rel, rl + 1);
        } else {
            snprintf(raw, sizeof(raw), "%.*s/%.*s",
                     (int)(PATH_CAP / 2 - 2), base, (int)(PATH_CAP / 2 - 2), rel);
        }
        normalize_path(raw, out, out_sz);
    }
    return true;
}

static void redact_arg(char *arg, bool prev_was_secret_flag) {
    if (prev_was_secret_flag) {
        snprintf(arg, ARGV_ITEM_CAP, "<REDACTED>");
        return;
    }
    static const char *const kv_prefixes[] = {
        "--token=", "--password=", "--passwd=", "--secret=", "--api-key=",
        "--apikey=", "--auth=", "GH_TOKEN=", "GITHUB_TOKEN=", "NPM_TOKEN=",
        "AWS_SECRET_ACCESS_KEY=", "OPENAI_API_KEY=", NULL
    };
    for (int i = 0; kv_prefixes[i]; i++) {
        char *hit = strcasestr(arg, kv_prefixes[i]);
        if (hit) {
            char *val = hit + strlen(kv_prefixes[i]);
            char *end = val;
            while (*end && *end != ' ' && *end != '\t' && *end != '\'' && *end != '"' && *end != '&' && *end != ';') {
                end++;
            }
            const char *rep = "<REDACTED>";
            size_t rlen = strlen(rep);
            size_t tail = strlen(end);
            size_t prefix_len = (size_t)(val - arg);
            if (prefix_len + rlen < ARGV_ITEM_CAP) {
                size_t keep_tail = tail;
                if (prefix_len + rlen + keep_tail >= ARGV_ITEM_CAP) {
                    keep_tail = ARGV_ITEM_CAP - 1 - prefix_len - rlen;
                }
                memmove(val + rlen, end, keep_tail);
                memcpy(val, rep, rlen);
                val[rlen + keep_tail] = '\0';
            }
        }
    }
    static const char *const tok_markers[] = {
        "ghp_", "github_pat_", "AKIA", "xoxb-", "npm_", NULL
    };
    for (int i = 0; tok_markers[i]; i++) {
        char *hit = strstr(arg, tok_markers[i]);
        if (hit) {
            size_t pos = (size_t)(hit - arg);
            if (pos + 16 < ARGV_ITEM_CAP) {
                snprintf(hit, ARGV_ITEM_CAP - pos, "<REDACTED_TOKEN>");
            }
            return;
        }
    }
    if ((strncmp(arg, "sk-", 3) == 0 && strlen(arg) > 12) ||
        (strncmp(arg, "eyJ", 3) == 0 && strlen(arg) > 30)) {
        snprintf(arg, ARGV_ITEM_CAP, "<REDACTED_TOKEN>");
    }
}

static int read_argv(int mem_fd, uint64_t argv_ptr, char out[MAX_ARGV_CAPTURE][ARGV_ITEM_CAP], uint64_t id) {
    if (argv_ptr == 0) return 0;
    int count = 0;
    bool prev_secret = false;
    for (int i = 0; i < MAX_ARGV_CAPTURE; i++) {
        uint64_t ptr = 0;
        if (!read_mem_exact(mem_fd, argv_ptr + (uint64_t)i * sizeof(uint64_t), &ptr, sizeof(ptr), id)) break;
        if (ptr == 0) break;
        if (!read_cstr(mem_fd, ptr, out[count], ARGV_ITEM_CAP, id)) break;
        bool is_secret_flag = (
            strcasecmp(out[count], "--token") == 0 ||
            strcasecmp(out[count], "--password") == 0 ||
            strcasecmp(out[count], "--secret") == 0 ||
            strcasecmp(out[count], "--api-key") == 0 ||
            strcasecmp(out[count], "--auth") == 0
        );
        redact_arg(out[count], prev_secret);
        prev_secret = is_secret_flag;
        count++;
    }
    return count;
}

/* ── Socket & DNS parsing ─────────────────────────────────────────────────── */

static bool parse_sockaddr(const struct sockaddr_storage *ss, socklen_t len,
                           bool *is_unix, char *addr, size_t addr_sz, uint16_t *port) {
    *is_unix = false;
    *port = 0;
    addr[0] = '\0';
    if (len < sizeof(sa_family_t)) return false;

    if (ss->ss_family == AF_INET && len >= sizeof(struct sockaddr_in)) {
        const struct sockaddr_in *s4 = (const struct sockaddr_in *)ss;
        if (!inet_ntop(AF_INET, &s4->sin_addr, addr, (socklen_t)addr_sz)) return false;
        *port = ntohs(s4->sin_port);
        return true;
    }
    if (ss->ss_family == AF_INET6 && len >= sizeof(struct sockaddr_in6)) {
        const struct sockaddr_in6 *s6 = (const struct sockaddr_in6 *)ss;
        /* Normalize IPv4-mapped IPv6 (::ffff:a.b.c.d) to IPv4 */
        const uint8_t *b = s6->sin6_addr.s6_addr;
        static const uint8_t v4map[12] = {0,0,0,0,0,0,0,0,0,0,0xff,0xff};
        if (memcmp(b, v4map, 12) == 0) {
            snprintf(addr, addr_sz, "%u.%u.%u.%u", b[12], b[13], b[14], b[15]);
        } else {
            if (!inet_ntop(AF_INET6, &s6->sin6_addr, addr, (socklen_t)addr_sz)) return false;
        }
        *port = ntohs(s6->sin6_port);
        return true;
    }
    if (ss->ss_family == AF_UNIX && len > offsetof(struct sockaddr_un, sun_path)) {
        *is_unix = true;
        const struct sockaddr_un *su = (const struct sockaddr_un *)ss;
        size_t maxp = (size_t)len - offsetof(struct sockaddr_un, sun_path);
        if (maxp > sizeof(su->sun_path)) maxp = sizeof(su->sun_path);
        if (maxp == 0) return false;
        if (su->sun_path[0] == '\0') {
            if (maxp == 1) {
                snprintf(addr, addr_sz, "@<unnamed>");
            } else {
                size_t copy = maxp - 1;
                if (copy >= addr_sz - 1) copy = addr_sz - 2;
                addr[0] = '@';
                for (size_t i = 0; i < copy; i++) {
                    unsigned char c = (unsigned char)su->sun_path[1 + i];
                    addr[1 + i] = (c >= 32 && c < 127) ? (char)c : '?';
                }
                addr[1 + copy] = '\0';
            }
        } else {
            size_t copy = strnlen(su->sun_path, maxp);
            if (copy >= addr_sz) copy = addr_sz - 1;
            memcpy(addr, su->sun_path, copy);
            addr[copy] = '\0';
        }
        return true;
    }
    return false;
}

static void record_dns_fd(uint32_t pid, int fd, const char *host, uint16_t port) {
    uint32_t tgid = pid;
    read_proc_status_meta(pid, &tgid, NULL, NULL);
    int slot = -1;
    for (int i = 0; i < MAX_DNS_FDS; i++) {
        if (G.dns_fds[i].active && G.dns_fds[i].tgid == (int32_t)tgid && G.dns_fds[i].fd == fd) {
            slot = i;
            break;
        }
        if (!G.dns_fds[i].active && slot < 0) slot = i;
    }
    if (slot < 0) slot = (int)((uint32_t)(tgid ^ fd) % MAX_DNS_FDS);
    G.dns_fds[slot].active = true;
    G.dns_fds[slot].tgid = (int32_t)tgid;
    G.dns_fds[slot].fd = fd;
    G.dns_fds[slot].port = port;
    snprintf(G.dns_fds[slot].host, sizeof(G.dns_fds[slot].host), "%.63s", host);
}

static bool lookup_dns_fd(uint32_t pid, int fd) {
    uint32_t tgid = pid;
    bool has_any = false;
    for (int i = 0; i < MAX_DNS_FDS; i++) {
        if (G.dns_fds[i].active) { has_any = true; break; }
    }
    if (!has_any) return false;
    read_proc_status_meta(pid, &tgid, NULL, NULL);
    for (int i = 0; i < MAX_DNS_FDS; i++) {
        if (G.dns_fds[i].active && G.dns_fds[i].tgid == (int32_t)tgid && G.dns_fds[i].fd == fd) {
            return true;
        }
    }
    return false;
}

static bool parse_dns_qname(const uint8_t *buf, size_t len, char *out, size_t out_sz) {
    if (len < 17 || len > 512) return false;
    uint16_t flags = (uint16_t)((buf[2] << 8) | buf[3]);
    uint16_t qdcount = (uint16_t)((buf[4] << 8) | buf[5]);
    uint16_t ancount = (uint16_t)((buf[6] << 8) | buf[7]);
    if ((flags & 0xF800) != 0) return false; /* must be QR=0, OPCODE=0 */
    if (qdcount < 1 || qdcount > 4 || ancount != 0) return false;

    size_t pos = 12;
    size_t opos = 0;
    int labels = 0;
    while (pos < len) {
        uint8_t l = buf[pos++];
        if (l == 0) break;
        if (l > 63 || pos + l > len) return false;
        if (labels > 0) {
            if (opos + 1 >= out_sz) return false;
            out[opos++] = '.';
        }
        for (uint8_t i = 0; i < l; i++) {
            unsigned char c = buf[pos + i];
            if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                  (c >= '0' && c <= '9') || c == '-' || c == '_')) {
                return false;
            }
            if (opos + 1 >= out_sz) return false;
            out[opos++] = (char)((c >= 'A' && c <= 'Z') ? (c + 32) : c);
        }
        pos += l;
        labels++;
    }
    if (labels == 0 || pos + 4 > len) return false;
    out[opos] = '\0';
    return true;
}

/* ── Event emission & IPC ─────────────────────────────────────────────────── */

static void emit_event_line(const char *event_type, const char *op, const char *target,
                            uint16_t port, const char *proto, uint32_t pid,
                            char argv[MAX_ARGV_CAPTURE][ARGV_ITEM_CAP], int argc,
                            const char *action_taken, bool sensitive) {
    bool lifecycle = is_pid_lifecycle(pid);
    const char *phase = lifecycle ? "lifecycle" : "manager";
    char key[PATH_CAP + 160];
    if (G.dedup && G.mode == MODE_RECORD) {
        snprintf(key, sizeof(key), "%s|%s|%s|%s|%u|%s",
                 phase, event_type, op ? op : "", target ? target : "", (unsigned)port, proto ? proto : "");
        if (!dedup_insert(&G.seen, key)) return;
    }
    G.stat_logged++;
    if (!G.out_fp) return;

    fputs("{\"event\":", G.out_fp);
    json_write_escaped(G.out_fp, event_type);
    fputs(",\"op\":", G.out_fp);
    json_write_escaped(G.out_fp, op ? op : "");
    fputs(",\"target\":", G.out_fp);
    json_write_escaped(G.out_fp, target ? target : "");
    fputs(",\"phase\":", G.out_fp);
    json_write_escaped(G.out_fp, phase);
    if (port > 0) fprintf(G.out_fp, ",\"port\":%u", (unsigned)port);
    if (proto && *proto) {
        fputs(",\"proto\":", G.out_fp);
        json_write_escaped(G.out_fp, proto);
    }
    fprintf(G.out_fp, ",\"pid\":%u", pid);
    if (sensitive) fputs(",\"sensitive\":true", G.out_fp);
    if (action_taken && *action_taken) {
        fputs(",\"action\":", G.out_fp);
        json_write_escaped(G.out_fp, action_taken);
    }
    if (argc > 0) {
        fputs(",\"argv\":[", G.out_fp);
        for (int i = 0; i < argc; i++) {
            if (i > 0) fputc(',', G.out_fp);
            json_write_escaped(G.out_fp, argv[i]);
        }
        fputc(']', G.out_fp);
    }
    fputs("}\n", G.out_fp);
    fflush(G.out_fp);
}

enum ipc_decision {
    DEC_ALLOW = 0,
    DEC_ALLOW_ADDFD = 1,
    DEC_DENY = 2,
    DEC_KILL = 3,
};

static enum ipc_decision ask_ipc(uint64_t id, uint32_t pid, const char *event_type,
                                 const char *op, const char *target, uint16_t port,
                                 const char *proto, bool sensitive, bool can_addfd,
                                 char argv[MAX_ARGV_CAPTURE][ARGV_ITEM_CAP], int argc,
                                 int *deny_errno_out, bool *remember_out) {
    *deny_errno_out = EACCES;
    *remember_out = false;
    G.stat_prompts++;

    if (!G.ipc_fp) {
        return G.strict_non_interactive || G.default_deny || sensitive ? DEC_DENY : DEC_ALLOW;
    }

    const char *phase = is_pid_lifecycle(pid) ? "lifecycle" : "manager";
    fputs("{\"type\":\"prompt\",\"id\":", G.ipc_fp);
    fprintf(G.ipc_fp, "%llu,\"pid\":%u,\"phase\":", (unsigned long long)id, pid);
    json_write_escaped(G.ipc_fp, phase);
    fputs(",\"event\":", G.ipc_fp);
    json_write_escaped(G.ipc_fp, event_type);
    fputs(",\"op\":", G.ipc_fp);
    json_write_escaped(G.ipc_fp, op ? op : "");
    fputs(",\"target\":", G.ipc_fp);
    json_write_escaped(G.ipc_fp, target ? target : "");
    fprintf(G.ipc_fp, ",\"port\":%u", (unsigned)port);
    fputs(",\"proto\":", G.ipc_fp);
    json_write_escaped(G.ipc_fp, proto ? proto : "");
    fprintf(G.ipc_fp, ",\"sensitive\":%s,\"can_addfd\":%s",
            sensitive ? "true" : "false", can_addfd ? "true" : "false");
    if (argc > 0) {
        fputs(",\"argv\":[", G.ipc_fp);
        for (int i = 0; i < argc; i++) {
            if (i > 0) fputc(',', G.ipc_fp);
            json_write_escaped(G.ipc_fp, argv[i]);
        }
        fputc(']', G.ipc_fp);
    }
    fputs("}\n", G.ipc_fp);
    fflush(G.ipc_fp);

    char resp_line[1024];
    if (!fgets(resp_line, sizeof(resp_line), G.ipc_fp)) {
        return DEC_DENY;
    }
    if (strstr(resp_line, "\"remember\":true")) *remember_out = true;
    char *ep = strstr(resp_line, "\"errno\":");
    if (ep) {
        int ev = atoi(ep + 8);
        if (ev > 0 && ev < 255) *deny_errno_out = ev;
    }
    if (strstr(resp_line, "\"allow_addfd\"")) return DEC_ALLOW_ADDFD;
    if (strstr(resp_line, "\"allow\"")) return DEC_ALLOW;
    if (strstr(resp_line, "\"kill\"")) return DEC_KILL;
    return DEC_DENY;
}

/* ── Response helpers ─────────────────────────────────────────────────────── */

static void notif_continue(struct seccomp_notif_resp *resp, uint64_t id) {
    memset(resp, 0, sizeof(*resp));
    resp->id = id;
    resp->flags = SECCOMP_USER_NOTIF_FLAG_CONTINUE;
    if (ioctl(G.notif_fd, SECCOMP_IOCTL_NOTIF_SEND, resp) < 0 && errno != ENOENT && G.verbose) {
        fprintf(stderr, "[syscallseal-rt] NOTIF_SEND continue: %s\n", strerror(errno));
    }
}

static void notif_errno_raw(struct seccomp_notif_resp *resp, uint64_t id, int err, bool count_denied) {
    memset(resp, 0, sizeof(*resp));
    resp->id = id;
    resp->error = -err;
    resp->val = 0;
    resp->flags = 0;
    if (count_denied) G.stat_denied++;
    else G.stat_enoent++;
    if (ioctl(G.notif_fd, SECCOMP_IOCTL_NOTIF_SEND, resp) < 0 && errno != ENOENT && G.verbose) {
        fprintf(stderr, "[syscallseal-rt] NOTIF_SEND errno(%d): %s\n", err, strerror(errno));
    }
}

static void notif_errno(struct seccomp_notif_resp *resp, uint64_t id, int err) {
    notif_errno_raw(resp, id, err, true);
}

/* Open a file in the supervisor (same-UID only!) and inject fd via ADDFD. */
static void notif_addfd_open(struct seccomp_notif *req, struct seccomp_notif_resp *resp,
                             const char *full_path, int dirfd, const char *raw_rel,
                             uint64_t open_flags, mode_t mode, uint64_t resolve_flags) {
    uint32_t child_euid = (uint32_t)-1;
    mode_t child_umask = 0022;
    read_proc_status_meta(req->pid, NULL, &child_euid, &child_umask);
    if (child_euid != (uint32_t)geteuid()) {
        notif_errno(resp, req->id, EACCES);
        return;
    }
    if (!id_valid(req->id)) return;

    mode_t eff_mode = (open_flags & O_CREAT) ? (mode & (mode_t)~child_umask) : 0;
    int new_fd_flags = (open_flags & O_CLOEXEC) ? O_CLOEXEC : 0;
    int sup_flags = (int)(open_flags | O_CLOEXEC);
    int fd = -1;

    if (resolve_flags != 0 && dirfd != AT_FDCWD && dirfd >= 0) {
        char dfp[64];
        snprintf(dfp, sizeof(dfp), "/proc/%u/fd/%d", req->pid, dirfd);
        int dfd = open(dfp, O_PATH | O_CLOEXEC);
        if (dfd >= 0) {
            struct open_how_compat how = {
                .flags = (uint64_t)sup_flags,
                .mode = (uint64_t)eff_mode,
                .resolve = resolve_flags,
            };
            fd = (int)syscall(__NR_openat2, dfd, raw_rel, &how, sizeof(how));
            close(dfd);
        } else {
            notif_errno(resp, req->id, errno);
            return;
        }
    } else if (raw_rel && raw_rel[0] != '/' && dirfd != AT_FDCWD && dirfd >= 0) {
        char dfp[64];
        snprintf(dfp, sizeof(dfp), "/proc/%u/fd/%d", req->pid, dirfd);
        int dfd = open(dfp, O_PATH | O_CLOEXEC);
        if (dfd >= 0) {
            fd = openat(dfd, raw_rel, sup_flags, eff_mode);
            close(dfd);
        } else {
            notif_errno(resp, req->id, errno);
            return;
        }
    } else {
        fd = open(full_path, sup_flags, eff_mode);
    }

    if (fd < 0) {
        notif_errno(resp, req->id, errno);
        return;
    }
    if (!id_valid(req->id)) {
        close(fd);
        return;
    }
    struct seccomp_notif_addfd addfd;
    memset(&addfd, 0, sizeof(addfd));
    addfd.id = req->id;
    addfd.flags = SECCOMP_ADDFD_FLAG_SEND;
    addfd.srcfd = (uint32_t)fd;
    addfd.newfd = 0;
    addfd.newfd_flags = (uint32_t)new_fd_flags;
    if (ioctl(G.notif_fd, SECCOMP_IOCTL_NOTIF_ADDFD, &addfd) < 0) {
        int saved = errno;
        close(fd);
        if (saved != ENOENT) notif_errno(resp, req->id, saved);
        return;
    }
    close(fd);
    G.stat_addfd++;
}

static bool dyn_key_allowed(const char *event_type, const char *op, const char *target, uint16_t port) {
    char key[PATH_CAP + 128];
    snprintf(key, sizeof(key), "%s|%s|%s|%u", event_type, op ? op : "", target ? target : "", (unsigned)port);
    return dedup_contains(&G.dyn_allow, key);
}

static void dyn_key_insert(const char *event_type, const char *op, const char *target, uint16_t port) {
    char key[PATH_CAP + 128];
    snprintf(key, sizeof(key), "%s|%s|%s|%u", event_type, op ? op : "", target ? target : "", (unsigned)port);
    dedup_insert(&G.dyn_allow, key);
}

static void handle_enforce_decision(struct seccomp_notif *req, struct seccomp_notif_resp *resp,
                                    const char *event_type, const char *op, const char *target,
                                    uint16_t port, const char *proto, bool sensitive,
                                    bool allowed_by_policy, bool is_open, int dirfd,
                                    const char *raw_rel, uint64_t open_flags, mode_t mode,
                                    uint64_t resolve_flags,
                                    char argv[MAX_ARGV_CAPTURE][ARGV_ITEM_CAP], int argc) {
    if (allowed_by_policy && !sensitive) {
        emit_event_line(event_type, op, target, port, proto, req->pid, argv, argc, "allow", false);
        notif_continue(resp, req->id);
        return;
    }
    if (!sensitive && dyn_key_allowed(event_type, op, target, port)) {
        if (is_open && G.ll_mode == LL_STRICT && G.allow_addfd) {
            notif_addfd_open(req, resp, target, dirfd, raw_rel, open_flags, mode, resolve_flags);
        } else {
            notif_continue(resp, req->id);
        }
        return;
    }

    int deny_err = EACCES;
    bool remember = false;
    bool can_addfd = (is_open && G.allow_addfd);
    enum ipc_decision dec = ask_ipc(req->id, req->pid, event_type, op, target, port, proto,
                                    sensitive, can_addfd, argv, argc, &deny_err, &remember);
    if (dec == DEC_ALLOW || dec == DEC_ALLOW_ADDFD) {
        if (remember && !sensitive) dyn_key_insert(event_type, op, target, port);
        emit_event_line(event_type, op, target, port, proto, req->pid, argv, argc,
                        dec == DEC_ALLOW_ADDFD ? "allow_addfd" : "allow_override", sensitive);
        if (dec == DEC_ALLOW_ADDFD && is_open) {
            notif_addfd_open(req, resp, target, dirfd, raw_rel, open_flags, mode, resolve_flags);
        } else {
            notif_continue(resp, req->id);
        }
    } else if (dec == DEC_KILL) {
        emit_event_line(event_type, op, target, port, proto, req->pid, argv, argc, "kill", sensitive);
        if (G.use_new_pgid && G.child_pid > 0) {
            kill(-G.child_pid, SIGKILL);
        } else if (G.child_pid > 0) {
            kill(G.child_pid, SIGKILL);
        }
        kill(req->pid, SIGKILL);
        notif_errno(resp, req->id, EPERM);
    } else {
        emit_event_line(event_type, op, target, port, proto, req->pid, argv, argc, "deny", sensitive);
        notif_errno(resp, req->id, deny_err);
    }
}

/* ── Per-syscall dispatch ─────────────────────────────────────────────────── */

static void handle_open_like(struct seccomp_notif *req, struct seccomp_notif_resp *resp, int mem_fd,
                             int dirfd, uint64_t path_ptr, uint64_t flags, mode_t mode,
                             uint64_t resolve_flags) {
    char rel[PATH_CAP] = {0};
    char full[PATH_CAP] = {0};
    if (!read_cstr(mem_fd, path_ptr, rel, sizeof(rel), req->id)) {
        if (G.mode == MODE_ENFORCE && id_valid(req->id)) notif_errno(resp, req->id, EACCES);
        else notif_continue(resp, req->id);
        return;
    }
    resolve_dirfd_path(req->pid, dirfd, rel, full, sizeof(full));

    /* O_PATH alone is stat/dirfd lookup noise unless targeting a sensitive path */
    bool lifecycle = is_pid_lifecycle(req->pid);
    bool sens = is_sensitive_path(full) || (lifecycle && is_proc_environ_path(full));
    if ((flags & O_PATH) && !sens) {
        notif_continue(resp, req->id);
        return;
    }

    int acc = (int)(flags & O_ACCMODE);
    bool is_write = (acc == O_WRONLY || acc == O_RDWR || (flags & (O_CREAT | O_TRUNC | O_APPEND)));
    bool is_dir = ((flags & O_DIRECTORY) != 0);
    const char *op = is_write ? ((flags & O_CREAT) ? "create" : "write") : (is_dir ? "readdir" : "read");

    char empty_argv[MAX_ARGV_CAPTURE][ARGV_ITEM_CAP];
    if (G.mode == MODE_RECORD) {
        emit_event_line("fs", op, full, 0, "", req->pid, empty_argv, 0, "record", sens);
        notif_continue(resp, req->id);
        return;
    }
    bool allowed = is_write ? fs_rule_allows(R_FS_W, full) : fs_rule_allows(R_FS_R, full);
    /* Manager phase may explicitly read e.g. ~/.npmrc while lifecycle scripts stay hard-denied */
    if (sens && !lifecycle && !is_write && manager_allows_sensitive(full)) {
        sens = false;
        allowed = true;
    }
    handle_enforce_decision(req, resp, "fs", op, full, 0, "", sens, allowed,
                            true, dirfd, rel, flags, mode, resolve_flags, empty_argv, 0);
}

static bool env_value_nonempty(const char *entry, const char *key_eq) {
    size_t l = strlen(key_eq);
    return strncmp(entry, key_eq, l) == 0 && entry[l] != '\0';
}

static void scan_exec_envp(uint32_t pid, int mem_fd, uint64_t envp_ptr, uint64_t id,
                           bool *out_lifecycle, const char **out_inject_var) {
    *out_lifecycle = false;
    *out_inject_var = NULL;
    if (envp_ptr == 0) return;
    char buf[ENV_ITEM_CAP];
    for (int i = 0; i < MAX_ENV_SCAN; i++) {
        uint64_t ptr = 0;
        if (!read_mem_exact(mem_fd, envp_ptr + (uint64_t)i * sizeof(uint64_t), &ptr, sizeof(ptr), id)) break;
        if (ptr == 0) break;
        if (!read_cstr(mem_fd, ptr, buf, sizeof(buf), id)) break;
        if (strncmp(buf, "npm_lifecycle_event=", 20) == 0) {
            const char *ev = buf + 20;
            if (strcmp(ev, "preinstall") == 0 || strcmp(ev, "install") == 0 ||
                strcmp(ev, "postinstall") == 0 || strcmp(ev, "prepare") == 0 ||
                strcmp(ev, "prepublish") == 0 || strcmp(ev, "prepublishOnly") == 0 ||
                strcmp(ev, "prepack") == 0 || strcmp(ev, "postpack") == 0 ||
                strcmp(ev, "preuninstall") == 0 || strcmp(ev, "uninstall") == 0 ||
                strcmp(ev, "postuninstall") == 0) {
                *out_lifecycle = true;
            }
        } else if (env_value_nonempty(buf, "LD_PRELOAD=")) {
            *out_inject_var = "LD_PRELOAD";
        } else if (env_value_nonempty(buf, "LD_AUDIT=")) {
            *out_inject_var = "LD_AUDIT";
        } else if (env_value_nonempty(buf, "NODE_OPTIONS=")) {
            *out_inject_var = "NODE_OPTIONS";
        } else if (env_value_nonempty(buf, "PYTHONSTARTUP=")) {
            *out_inject_var = "PYTHONSTARTUP";
        }
    }
    (void)pid;
}

static void handle_exec_like(struct seccomp_notif *req, struct seccomp_notif_resp *resp, int mem_fd,
                             int dirfd, uint64_t path_ptr, uint64_t argv_ptr, uint64_t envp_ptr,
                             int exec_flags) {
    char rel[PATH_CAP] = {0};
    char full[PATH_CAP] = {0};
    if (exec_flags & AT_EMPTY_PATH) {
        resolve_dirfd_path(req->pid, dirfd, "", full, sizeof(full));
    } else if (!read_cstr(mem_fd, path_ptr, rel, sizeof(rel), req->id)) {
        if (G.mode == MODE_ENFORCE && id_valid(req->id)) notif_errno(resp, req->id, EACCES);
        else notif_continue(resp, req->id);
        return;
    } else {
        resolve_dirfd_path(req->pid, dirfd, rel, full, sizeof(full));
    }

    char argv[MAX_ARGV_CAPTURE][ARGV_ITEM_CAP];
    int argc = read_argv(mem_fd, argv_ptr, argv, req->id);

    bool sens = is_sensitive_path(full);
    /* Ignore non-existent PATH probes from execvp() with zero TOCTOU */
    if (!(exec_flags & AT_EMPTY_PATH) && !sens && access(full, F_OK) != 0) {
        if (G.mode == MODE_ENFORCE) {
            notif_errno_raw(resp, req->id, ENOENT, false);
        } else {
            notif_continue(resp, req->id);
        }
        return;
    }

    bool is_initial = (G.initial_exec_pending && (pid_t)req->pid == G.child_pid);
    if (is_initial) G.initial_exec_pending = false;

    bool env_lifecycle = false;
    const char *inject_var = NULL;
    if (!is_initial && envp_ptr != 0) {
        scan_exec_envp(req->pid, mem_fd, envp_ptr, req->id, &env_lifecycle, &inject_var);
    }
    /* Detect Python PEP 517 build hooks / setup.py as lifecycle scripts */
    if (!is_initial && !env_lifecycle) {
        for (int i = 0; i < argc; i++) {
            if (strstr(argv[i], "pyproject_hooks/_in_process") != NULL ||
                strstr(argv[i], "setup.py") != NULL) {
                env_lifecycle = true;
                break;
            }
        }
    }
    if (env_lifecycle) {
        uint32_t tgid = req->pid;
        read_proc_tgid_ppid(req->pid, &tgid, NULL);
        tainted_add(tgid);
    }

    if (inject_var != NULL) {
        bool block_inject = (strcmp(inject_var, "NODE_OPTIONS") != 0) || env_lifecycle || is_pid_lifecycle(req->pid);
        if (block_inject) {
            if (G.mode == MODE_RECORD) {
                emit_event_line("syscall", "danger", inject_var, 0, "", req->pid, argv, argc, "record", true);
            } else if (!is_initial) {
                handle_enforce_decision(req, resp, "syscall", "danger", inject_var, 0, "", true, false,
                                        false, AT_FDCWD, NULL, 0, 0, 0, argv, argc);
                return;
            }
        }
    }

    if (G.mode == MODE_RECORD) {
        emit_event_line("exec", is_initial ? "exec_init" : "exec", full, 0, "",
                        req->pid, argv, argc, "record", sens);
        notif_continue(resp, req->id);
        return;
    }
    bool allowed = is_initial || exec_rule_allows(full);
    handle_enforce_decision(req, resp, "exec", "exec", full, 0, "", sens, allowed,
                            false, AT_FDCWD, NULL, 0, 0, 0, argv, argc);
}

static void handle_fs_mut(struct seccomp_notif *req, struct seccomp_notif_resp *resp, int mem_fd,
                          const char *op, int dirfd, uint64_t path_ptr) {
    char rel[PATH_CAP] = {0};
    char full[PATH_CAP] = {0};
    if (!read_cstr(mem_fd, path_ptr, rel, sizeof(rel), req->id)) {
        if (G.mode == MODE_ENFORCE && id_valid(req->id)) notif_errno(resp, req->id, EACCES);
        else notif_continue(resp, req->id);
        return;
    }
    resolve_dirfd_path(req->pid, dirfd, rel, full, sizeof(full));
    bool sens = is_sensitive_path(full);
    char empty_argv[MAX_ARGV_CAPTURE][ARGV_ITEM_CAP];
    if (G.mode == MODE_RECORD) {
        emit_event_line("fs", op, full, 0, "", req->pid, empty_argv, 0, "record", sens);
        notif_continue(resp, req->id);
        return;
    }
    bool allowed = fs_rule_allows(R_FS_W, full);
    handle_enforce_decision(req, resp, "fs", op, full, 0, "", sens, allowed,
                            false, AT_FDCWD, NULL, 0, 0, 0, empty_argv, 0);
}

static void handle_dns_payload(uint32_t pid, const char *dest_host, uint16_t dest_port,
                               int mem_fd, uint64_t buf_ptr, size_t buf_len, uint64_t id,
                               struct seccomp_notif_resp *resp, bool *responded) {
    if (buf_ptr == 0 || buf_len < 17 || buf_len > 512) return;
    uint8_t pkt[512];
    if (!read_mem_exact(mem_fd, buf_ptr, pkt, buf_len, id)) return;
    char qname[256];
    if (!parse_dns_qname(pkt, buf_len, qname, sizeof(qname))) return;

    char empty_argv[MAX_ARGV_CAPTURE][ARGV_ITEM_CAP];
    if (G.mode == MODE_RECORD) {
        emit_event_line("dns", "query", qname, dest_port ? dest_port : 53, "udp",
                        pid, empty_argv, 0, "record", false);
        return;
    }
    bool allowed = dns_rule_allows(qname);
    if (!allowed) {
        /* Pause on unauthorized DNS lookup before it leaves the box! */
        *responded = true;
        handle_enforce_decision(&(struct seccomp_notif){.id = id, .pid = pid}, resp,
                                "dns", "query", qname, dest_port ? dest_port : 53,
                                dest_host && *dest_host ? dest_host : "udp",
                                false, false, false, AT_FDCWD, NULL, 0, 0, 0, empty_argv, 0);
    } else {
        emit_event_line("dns", "query", qname, dest_port ? dest_port : 53, "udp",
                        pid, empty_argv, 0, "allow", false);
    }
}

static void handle_fs_mut_pair(struct seccomp_notif *req, struct seccomp_notif_resp *resp, int mem_fd,
                               const char *op, int old_dirfd, uint64_t old_ptr,
                               int new_dirfd, uint64_t new_ptr) {
    char rel1[PATH_CAP] = {0}, full1[PATH_CAP] = {0};
    char rel2[PATH_CAP] = {0}, full2[PATH_CAP] = {0};
    if (!read_cstr(mem_fd, old_ptr, rel1, sizeof(rel1), req->id) ||
        !read_cstr(mem_fd, new_ptr, rel2, sizeof(rel2), req->id)) {
        if (G.mode == MODE_ENFORCE && id_valid(req->id)) notif_errno(resp, req->id, EACCES);
        else notif_continue(resp, req->id);
        return;
    }
    resolve_dirfd_path(req->pid, old_dirfd, rel1, full1, sizeof(full1));
    resolve_dirfd_path(req->pid, new_dirfd, rel2, full2, sizeof(full2));
    bool s1 = is_sensitive_path(full1);
    bool s2 = is_sensitive_path(full2);
    char empty_argv[MAX_ARGV_CAPTURE][ARGV_ITEM_CAP];
    if (G.mode == MODE_RECORD) {
        emit_event_line("fs", op, full1, 0, "", req->pid, empty_argv, 0, "record", s1);
        emit_event_line("fs", op, full2, 0, "", req->pid, empty_argv, 0, "record", s2);
        notif_continue(resp, req->id);
        return;
    }
    bool a1 = fs_rule_allows(R_FS_W, full1);
    bool a2 = fs_rule_allows(R_FS_W, full2);
    if (s1 || !a1) {
        handle_enforce_decision(req, resp, "fs", op, full1, 0, "", s1, a1,
                                false, AT_FDCWD, NULL, 0, 0, 0, empty_argv, 0);
        return;
    }
    handle_enforce_decision(req, resp, "fs", op, full2, 0, "", s2, a2,
                            false, AT_FDCWD, NULL, 0, 0, 0, empty_argv, 0);
}

static void handle_sock_addr(struct seccomp_notif *req, struct seccomp_notif_resp *resp, int mem_fd,
                             const char *op, int sockfd, uint64_t addr_ptr, socklen_t addr_len) {
    char empty_argv[MAX_ARGV_CAPTURE][ARGV_ITEM_CAP];
    if (addr_ptr == 0 || addr_len == 0) {
        notif_continue(resp, req->id);
        return;
    }
    if (addr_len > sizeof(struct sockaddr_storage)) addr_len = sizeof(struct sockaddr_storage);
    struct sockaddr_storage ss;
    memset(&ss, 0, sizeof(ss));
    if (!read_mem_exact(mem_fd, addr_ptr, &ss, addr_len, req->id)) {
        notif_continue(resp, req->id);
        return;
    }
    bool is_unix = false;
    char addr[PATH_CAP];
    uint16_t port = 0;
    if (!parse_sockaddr(&ss, addr_len, &is_unix, addr, sizeof(addr), &port)) {
        notif_continue(resp, req->id);
        return;
    }
    const char *proto = is_unix ? "unix" : (ss.ss_family == AF_INET6 ? "ip6" : "ip4");
    if (!is_unix && port == 53 && strcmp(op, "connect") == 0 && sockfd >= 0) {
        record_dns_fd(req->pid, sockfd, addr, port);
    }
    if (G.mode == MODE_RECORD) {
        emit_event_line("net", op, addr, port, proto, req->pid, empty_argv, 0, "record", false);
        notif_continue(resp, req->id);
        return;
    }
    enum rule_kind rk = (strcmp(op, "bind") == 0) ? R_NET_BIND : R_NET_CONNECT;
    bool allowed = net_rule_allows(rk, is_unix, addr, port);
    /* Loopback ephemeral bind (port 0) or AF_UNIX DNS/nscd is commonly allowed via rules; check strictly */
    handle_enforce_decision(req, resp, "net", op, addr, port, proto, false, allowed,
                            false, AT_FDCWD, NULL, 0, 0, 0, empty_argv, 0);
}

static void handle_sendmsg_like(struct seccomp_notif *req, struct seccomp_notif_resp *resp, int mem_fd,
                                int sockfd, uint64_t msg_ptr) {
    struct msghdr mh;
    memset(&mh, 0, sizeof(mh));
    if (!read_mem_exact(mem_fd, msg_ptr, &mh, sizeof(mh), req->id)) {
        notif_continue(resp, req->id);
        return;
    }
    bool is_dns_dest = false;
    char addr[PATH_CAP] = {0};
    uint16_t port = 0;
    bool is_unix = false;
    bool has_dest = false;

    if (mh.msg_name != NULL && mh.msg_namelen > 0) {
        socklen_t al = mh.msg_namelen;
        if (al > sizeof(struct sockaddr_storage)) al = sizeof(struct sockaddr_storage);
        struct sockaddr_storage ss;
        memset(&ss, 0, sizeof(ss));
        if (read_mem_exact(mem_fd, (uint64_t)(uintptr_t)mh.msg_name, &ss, al, req->id)) {
            if (parse_sockaddr(&ss, al, &is_unix, addr, sizeof(addr), &port)) {
                has_dest = true;
                if (!is_unix && port == 53) is_dns_dest = true;
            }
        }
    } else if (lookup_dns_fd(req->pid, sockfd)) {
        is_dns_dest = true;
        port = 53;
    }

    bool responded = false;
    if (is_dns_dest && mh.msg_iov != NULL && mh.msg_iovlen >= 1) {
        struct iovec iov0;
        if (read_mem_exact(mem_fd, (uint64_t)(uintptr_t)mh.msg_iov, &iov0, sizeof(iov0), req->id)) {
            handle_dns_payload(req->pid, addr, port, mem_fd,
                               (uint64_t)(uintptr_t)iov0.iov_base, iov0.iov_len,
                               req->id, resp, &responded);
            if (responded) return;
        }
    }
    if (has_dest && !is_unix) {
        /* Record/enforce UDP datagram destination (skip DNS port 53 already handled if allowed by net rule) */
        char empty_argv[MAX_ARGV_CAPTURE][ARGV_ITEM_CAP];
        if (G.mode == MODE_RECORD) {
            emit_event_line("net", "sendto", addr, port, "udp", req->pid, empty_argv, 0, "record", false);
        } else if (!net_rule_allows(R_NET_CONNECT, false, addr, port)) {
            handle_enforce_decision(req, resp, "net", "sendto", addr, port, "udp",
                                    false, false, false, AT_FDCWD, NULL, 0, 0, 0, empty_argv, 0);
            return;
        }
    }
    notif_continue(resp, req->id);
}

static void handle_sendmmsg(struct seccomp_notif *req, struct seccomp_notif_resp *resp, int mem_fd,
                            int sockfd, uint64_t msgvec_ptr, unsigned int vlen) {
    if (vlen > 16) vlen = 16;
    for (unsigned int i = 0; i < vlen; i++) {
        struct mmsghdr_compat mm;
        memset(&mm, 0, sizeof(mm));
        if (!read_mem_exact(mem_fd, msgvec_ptr + (uint64_t)i * sizeof(mm), &mm, sizeof(mm), req->id)) break;
        bool is_dns = lookup_dns_fd(req->pid, sockfd);
        char addr[PATH_CAP] = {0};
        uint16_t port = is_dns ? 53 : 0;
        if (mm.msg_hdr.msg_name && mm.msg_hdr.msg_namelen > 0) {
            socklen_t al = mm.msg_hdr.msg_namelen;
            if (al > sizeof(struct sockaddr_storage)) al = sizeof(struct sockaddr_storage);
            struct sockaddr_storage ss;
            memset(&ss, 0, sizeof(ss));
            if (read_mem_exact(mem_fd, (uint64_t)(uintptr_t)mm.msg_hdr.msg_name, &ss, al, req->id)) {
                bool is_unix = false;
                if (parse_sockaddr(&ss, al, &is_unix, addr, sizeof(addr), &port) && !is_unix && port == 53) {
                    is_dns = true;
                }
            }
        }
        if (is_dns && mm.msg_hdr.msg_iov && mm.msg_hdr.msg_iovlen >= 1) {
            struct iovec iov0;
            if (read_mem_exact(mem_fd, (uint64_t)(uintptr_t)mm.msg_hdr.msg_iov, &iov0, sizeof(iov0), req->id)) {
                bool responded = false;
                handle_dns_payload(req->pid, addr, port, mem_fd,
                                   (uint64_t)(uintptr_t)iov0.iov_base, iov0.iov_len,
                                   req->id, resp, &responded);
                if (responded) return;
            }
        }
    }
    notif_continue(resp, req->id);
}

static const char *dangerous_name(int nr) {
    switch (nr) {
        case __NR_memfd_create:      return "memfd_create";
        case __NR_ptrace:            return "ptrace";
        case __NR_process_vm_readv:  return "process_vm_readv";
        case __NR_process_vm_writev: return "process_vm_writev";
        case __NR_open_by_handle_at: return "open_by_handle_at";
        case __NR_mount:             return "mount";
        case __NR_unshare:           return "unshare";
        case __NR_setns:             return "setns";
        case __NR_bpf:               return "bpf";
        case __NR_userfaultfd:       return "userfaultfd";
        case __NR_perf_event_open:   return "perf_event_open";
        default:                     return "unknown_danger";
    }
}

static void dispatch_notif(struct seccomp_notif *req, struct seccomp_notif_resp *resp) {
    G.stat_total++;
    int nr = req->data.nr;
    __u64 *a = req->data.args;
    char empty_argv[MAX_ARGV_CAPTURE][ARGV_ITEM_CAP];

    /* Exotic socket families (only reached when BPF filtered non-standard domain) */
    if (nr == __NR_socket) {
        char sock_lbl[48];
        snprintf(sock_lbl, sizeof(sock_lbl), "socket(domain=%llu)", (unsigned long long)a[0]);
        if (G.mode == MODE_RECORD) {
            emit_event_line("syscall", "danger", sock_lbl, 0, "", req->pid, empty_argv, 0, "record", true);
            notif_continue(resp, req->id);
        } else {
            handle_enforce_decision(req, resp, "syscall", "danger", sock_lbl, 0, "", true, false,
                                    false, AT_FDCWD, NULL, 0, 0, 0, empty_argv, 0);
        }
        return;
    }

    /* Dangerous syscalls don't need /proc/pid/mem */
    if (nr == __NR_memfd_create || nr == __NR_ptrace ||
        nr == __NR_process_vm_readv || nr == __NR_process_vm_writev ||
        nr == __NR_open_by_handle_at || nr == __NR_mount ||
        nr == __NR_unshare || nr == __NR_setns ||
        nr == __NR_bpf || nr == __NR_userfaultfd || nr == __NR_perf_event_open) {
        const char *name = dangerous_name(nr);
        if (G.mode == MODE_RECORD) {
            emit_event_line("syscall", "danger", name, 0, "", req->pid, empty_argv, 0, "record", true);
            notif_continue(resp, req->id);
        } else {
            handle_enforce_decision(req, resp, "syscall", "danger", name, 0, "", true, false,
                                    false, AT_FDCWD, NULL, 0, 0, 0, empty_argv, 0);
        }
        return;
    }

    int mem_fd = open_proc_mem(req->pid, req->id);
    if (mem_fd < 0) {
        /* Fail closed in enforce mode if target is non-dumpable or unreadable */
        if (id_valid(req->id)) {
            if (G.mode == MODE_ENFORCE) notif_errno(resp, req->id, EACCES);
            else notif_continue(resp, req->id);
        }
        return;
    }

    switch (nr) {
        case __NR_open:
            handle_open_like(req, resp, mem_fd, AT_FDCWD, a[0], a[1], (mode_t)a[2], 0);
            break;
        case __NR_openat:
            handle_open_like(req, resp, mem_fd, (int)a[0], a[1], a[2], (mode_t)a[3], 0);
            break;
        case __NR_openat2: {
            struct open_how_compat how;
            memset(&how, 0, sizeof(how));
            size_t sz = (size_t)a[3];
            if (sz > sizeof(how)) sz = sizeof(how);
            if (sz >= 16 && read_mem_exact(mem_fd, a[2], &how, sz, req->id)) {
                handle_open_like(req, resp, mem_fd, (int)a[0], a[1], how.flags, (mode_t)how.mode, how.resolve);
            } else {
                notif_continue(resp, req->id);
            }
            break;
        }
        case __NR_creat:
            handle_open_like(req, resp, mem_fd, AT_FDCWD, a[0], O_CREAT | O_WRONLY | O_TRUNC, (mode_t)a[1], 0);
            break;
        case __NR_execve:
            handle_exec_like(req, resp, mem_fd, AT_FDCWD, a[0], a[1], a[2], 0);
            break;
        case __NR_execveat:
            handle_exec_like(req, resp, mem_fd, (int)a[0], a[1], a[2], a[3], (int)a[4]);
            break;
        case __NR_unlink:
            handle_fs_mut(req, resp, mem_fd, "unlink", AT_FDCWD, a[0]);
            break;
        case __NR_unlinkat:
            handle_fs_mut(req, resp, mem_fd, "unlink", (int)a[0], a[1]);
            break;
        case __NR_rename:
            handle_fs_mut_pair(req, resp, mem_fd, "rename", AT_FDCWD, a[0], AT_FDCWD, a[1]);
            break;
        case __NR_renameat:
        case __NR_renameat2:
            handle_fs_mut_pair(req, resp, mem_fd, "rename", (int)a[0], a[1], (int)a[2], a[3]);
            break;
        case __NR_mkdir:
            handle_fs_mut(req, resp, mem_fd, "mkdir", AT_FDCWD, a[0]);
            break;
        case __NR_mkdirat:
            handle_fs_mut(req, resp, mem_fd, "mkdir", (int)a[0], a[1]);
            break;
        case __NR_rmdir:
            handle_fs_mut(req, resp, mem_fd, "rmdir", AT_FDCWD, a[0]);
            break;
        case __NR_chmod:
            handle_fs_mut(req, resp, mem_fd, "chmod", AT_FDCWD, a[0]);
            break;
        case __NR_fchmodat:
        case __NR_fchmodat2:
            handle_fs_mut(req, resp, mem_fd, "chmod", (int)a[0], a[1]);
            break;
        case __NR_symlink:
            handle_fs_mut(req, resp, mem_fd, "symlink", AT_FDCWD, a[1]);
            break;
        case __NR_symlinkat:
            handle_fs_mut(req, resp, mem_fd, "symlink", (int)a[1], a[2]);
            break;
        case __NR_link:
            handle_fs_mut_pair(req, resp, mem_fd, "link", AT_FDCWD, a[0], AT_FDCWD, a[1]);
            break;
        case __NR_linkat:
            handle_fs_mut_pair(req, resp, mem_fd, "link", (int)a[0], a[1], (int)a[2], a[3]);
            break;
        case __NR_truncate:
            handle_fs_mut(req, resp, mem_fd, "truncate", AT_FDCWD, a[0]);
            break;
        case __NR_connect:
            handle_sock_addr(req, resp, mem_fd, "connect", (int)a[0], a[1], (socklen_t)a[2]);
            break;
        case __NR_bind:
            handle_sock_addr(req, resp, mem_fd, "bind", (int)a[0], a[1], (socklen_t)a[2]);
            break;
        case __NR_sendto: {
            int sockfd = (int)a[0];
            uint64_t buf_ptr = a[1];
            size_t buf_len = (size_t)a[2];
            uint64_t dest_ptr = a[4];
            socklen_t dest_len = (socklen_t)a[5];
            bool responded = false;
            if (dest_ptr != 0 && dest_len > 0) {
                if (dest_len > sizeof(struct sockaddr_storage)) dest_len = sizeof(struct sockaddr_storage);
                struct sockaddr_storage ss;
                memset(&ss, 0, sizeof(ss));
                if (read_mem_exact(mem_fd, dest_ptr, &ss, dest_len, req->id)) {
                    bool is_unix = false;
                    char addr[PATH_CAP];
                    uint16_t port = 0;
                    if (parse_sockaddr(&ss, dest_len, &is_unix, addr, sizeof(addr), &port)) {
                        if (!is_unix && port == 53) {
                            handle_dns_payload(req->pid, addr, port, mem_fd, buf_ptr, buf_len,
                                               req->id, resp, &responded);
                            if (responded) break;
                        }
                        if (G.mode == MODE_RECORD) {
                            emit_event_line("net", "sendto", addr, port,
                                            is_unix ? "unix" : "udp", req->pid, empty_argv, 0, "record", false);
                        } else if (!net_rule_allows(R_NET_CONNECT, is_unix, addr, port)) {
                            handle_enforce_decision(req, resp, "net", "sendto", addr, port,
                                                    is_unix ? "unix" : "udp", false, false,
                                                    false, AT_FDCWD, NULL, 0, 0, 0, empty_argv, 0);
                            break;
                        }
                    }
                }
            } else if (lookup_dns_fd(req->pid, sockfd)) {
                handle_dns_payload(req->pid, "", 53, mem_fd, buf_ptr, buf_len, req->id, resp, &responded);
                if (responded) break;
            }
            notif_continue(resp, req->id);
            break;
        }
        case __NR_sendmsg:
            handle_sendmsg_like(req, resp, mem_fd, (int)a[0], a[1]);
            break;
        case __NR_sendmmsg:
            handle_sendmmsg(req, resp, mem_fd, (int)a[0], a[1], (unsigned int)a[2]);
            break;
        default:
            notif_continue(resp, req->id);
            break;
    }

    close(mem_fd);
}

/* ── FD transfer via pidfd_getfd (avoids sendmsg self-trap after seccomp) ─── */

static int dup_fd_from_child(pid_t child_pid, int child_fd) {
    int pidfd = (int)syscall(__NR_pidfd_open, child_pid, 0);
    if (pidfd < 0) {
        fprintf(stderr, "[syscallseal-rt] pidfd_open(%d): %s\n", (int)child_pid, strerror(errno));
        return -1;
    }
    int fd = (int)syscall(__NR_pidfd_getfd, pidfd, child_fd, 0);
    int saved = errno;
    close(pidfd);
    if (fd < 0) {
        fprintf(stderr, "[syscallseal-rt] pidfd_getfd(%d, %d): %s\n",
                (int)child_pid, child_fd, strerror(saved));
        return -1;
    }
    return fd;
}

/* ── --mode check ─────────────────────────────────────────────────────────── */

static int run_check(void) {
    int abi = landlock_probe_abi();
    int errata = (abi > 0) ? landlock_probe_errata() : 0;
    struct seccomp_notif_sizes sizes = {0};
    long rc_sizes = syscall(__NR_seccomp, SECCOMP_GET_NOTIF_SIZES, 0, &sizes);
    uint32_t act = SECCOMP_RET_USER_NOTIF;
    long rc_unotif = syscall(__NR_seccomp, SECCOMP_GET_ACTION_AVAIL, 0, &act);
    int nnp_ok = (prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) >= 0);

    printf("{\"landlock_abi\":%d,\"landlock_errata\":%d,\"seccomp_user_notif\":%s,"
           "\"notif_size\":%u,\"resp_size\":%u,\"data_size\":%u,"
           "\"no_new_privs_api\":%s,\"euid\":%u,\"rootless_ready\":%s}\n",
           abi, errata,
           (rc_unotif == 0) ? "true" : "false",
           (unsigned)sizes.seccomp_notif, (unsigned)sizes.seccomp_notif_resp,
           (unsigned)sizes.seccomp_data,
           nnp_ok ? "true" : "false",
           (unsigned)geteuid(),
           (abi >= 1 && rc_unotif == 0 && rc_sizes == 0) ? "true" : "false");
    return (abi >= 1 && rc_unotif == 0) ? 0 : 1;
}

/* ── Main ─────────────────────────────────────────────────────────────────── */

static void usage(void) {
    fprintf(stderr,
        "Usage: syscallseal-rt --mode <record|enforce|check> [options] -- <cmd> [args...]\n"
        "  --output <path>       JSONL event output file\n"
        "  --policy <path>       Policy rules file (TSV)\n"
        "  --ipc-fd <fd>         Bidirectional JSON-lines IPC fd for enforce prompts\n"
        "  --landlock <strict|off>\n"
        "  --cwd <dir>           chdir in child before exec\n"
        "  --no-dedup            Do not deduplicate record events\n"
        "  --allow-io-uring      Do not return ENOSYS for io_uring_*\n"
        "  --strict-deny         Deny unknown immediately if no --ipc-fd\n"
        "  --new-pgid            Run child in a new process group\n"
        "  --verbose             Print diagnostic logs to stderr\n");
}

int main(int argc, char **argv) {
    memset(&G, 0, sizeof(G));
    G.mode = MODE_RECORD;
    G.ll_mode = LL_OFF;
    G.deny_io_uring = true;
    G.dedup = true;
    G.ipc_fd = -1;
    G.notif_fd = -1;
    G.initial_exec_pending = true;
    bool ll_explicit = false;

    int cmd_idx = -1;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--") == 0) { cmd_idx = i + 1; break; }
        else if (strcmp(argv[i], "--mode") == 0 && i + 1 < argc) {
            i++;
            if (strcmp(argv[i], "record") == 0) G.mode = MODE_RECORD;
            else if (strcmp(argv[i], "enforce") == 0) G.mode = MODE_ENFORCE;
            else if (strcmp(argv[i], "check") == 0) G.mode = MODE_CHECK;
            else { usage(); return 2; }
        }
        else if (strcmp(argv[i], "--output") == 0 && i + 1 < argc) G.output_path = argv[++i];
        else if (strcmp(argv[i], "--policy") == 0 && i + 1 < argc) G.policy_path = argv[++i];
        else if (strcmp(argv[i], "--ipc-fd") == 0 && i + 1 < argc) G.ipc_fd = atoi(argv[++i]);
        else if (strcmp(argv[i], "--cwd") == 0 && i + 1 < argc) G.cwd = argv[++i];
        else if (strcmp(argv[i], "--landlock") == 0 && i + 1 < argc) {
            i++;
            ll_explicit = true;
            if (strcmp(argv[i], "strict") == 0) G.ll_mode = LL_STRICT;
            else if (strcmp(argv[i], "off") == 0) G.ll_mode = LL_OFF;
            else { usage(); return 2; }
        }
        else if (strcmp(argv[i], "--no-dedup") == 0) G.dedup = false;
        else if (strcmp(argv[i], "--allow-io-uring") == 0) G.deny_io_uring = false;
        else if (strcmp(argv[i], "--strict-deny") == 0) G.strict_non_interactive = true;
        else if (strcmp(argv[i], "--new-pgid") == 0) G.use_new_pgid = true;
        else if (strcmp(argv[i], "--verbose") == 0) G.verbose = true;
        else if (strcmp(argv[i], "--help") == 0 || strcmp(argv[i], "-h") == 0) { usage(); return 0; }
        else { fprintf(stderr, "[syscallseal-rt] unknown arg: %s\n", argv[i]); usage(); return 2; }
    }

    if (G.mode == MODE_CHECK) return run_check();
    if (cmd_idx < 0 || cmd_idx >= argc) { usage(); return 2; }
    if (!ll_explicit) G.ll_mode = (G.mode == MODE_ENFORCE) ? LL_STRICT : LL_OFF;

    if (G.policy_path) load_policy(G.policy_path);
    if (G.output_path) {
        G.out_fp = fopen(G.output_path, "w");
        if (!G.out_fp) die_errno("fopen output");
    }
    if (G.ipc_fd >= 0) {
        G.ipc_fp = fdopen(G.ipc_fd, "r+");
        if (!G.ipc_fp) die_errno("fdopen ipc_fd");
        setvbuf(G.ipc_fp, NULL, _IOLBF, 0);
    }

    struct seccomp_notif_sizes sizes = {0};
    if (syscall(__NR_seccomp, SECCOMP_GET_NOTIF_SIZES, 0, &sizes) < 0) {
        die_errno("SECCOMP_GET_NOTIF_SIZES");
    }
    size_t req_sz = sizes.seccomp_notif > sizeof(struct seccomp_notif) ? sizes.seccomp_notif : sizeof(struct seccomp_notif);
    size_t resp_sz = sizes.seccomp_notif_resp > sizeof(struct seccomp_notif_resp) ? sizes.seccomp_notif_resp : sizeof(struct seccomp_notif_resp);

    int info_p[2], sync_p[2];
    if (pipe2(info_p, O_CLOEXEC) < 0) die_errno("pipe2 info");
    if (pipe2(sync_p, O_CLOEXEC) < 0) die_errno("pipe2 sync");

    pid_t pid = fork();
    if (pid < 0) die_errno("fork");

    if (pid == 0) {
        close(info_p[0]);
        close(sync_p[1]);
        if (G.ipc_fp) { fclose(G.ipc_fp); G.ipc_fp = NULL; }
        if (G.out_fp) { fclose(G.out_fp); G.out_fp = NULL; }
        if (G.use_new_pgid) setpgid(0, 0);
        if (G.cwd && chdir(G.cwd) < 0) die_errno("chdir");
        /* Allow our parent to pidfd_getfd() even under strict yama ptrace_scope */
        prctl(PR_SET_PTRACER, (unsigned long)getppid(), 0, 0, 0);
        if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0) die_errno("PR_SET_NO_NEW_PRIVS");
        setup_landlock_child();
        int lfd = install_seccomp_child();
        /* write() and read() are NOT intercepted by seccomp: zero deadlock */
        if (write(info_p[1], &lfd, sizeof(lfd)) != (ssize_t)sizeof(lfd)) _exit(125);
        close(info_p[1]);
        char go = 0;
        if (read(sync_p[0], &go, 1) != 1 || go != 'G') _exit(126);
        close(lfd);
        close(sync_p[0]);
        execvp(argv[cmd_idx], &argv[cmd_idx]);
        fprintf(stderr, "[syscallseal-rt] execvp(%s): %s\n", argv[cmd_idx], strerror(errno));
        _exit(127);
    }

    /* Parent supervisor */
    G.child_pid = pid;
    close(info_p[1]);
    close(sync_p[0]);

    int child_lfd = -1;
    if (read(info_p[0], &child_lfd, sizeof(child_lfd)) != (ssize_t)sizeof(child_lfd) || child_lfd < 0) {
        close(info_p[0]);
        close(sync_p[1]);
        int st = 0;
        waitpid(pid, &st, 0);
        fprintf(stderr, "[syscallseal-rt] failed to receive child seccomp listener fd num\n");
        return 2;
    }
    close(info_p[0]);
    G.notif_fd = dup_fd_from_child(pid, child_lfd);
    if (G.notif_fd < 0) {
        close(sync_p[1]);
        kill(pid, SIGKILL);
        int st = 0;
        waitpid(pid, &st, 0);
        fprintf(stderr, "[syscallseal-rt] failed to dup seccomp listener fd\n");
        return 2;
    }

    if (write(sync_p[1], "G", 1) != 1) die_errno("sync write");
    close(sync_p[1]);

    struct seccomp_notif *req = calloc(1, req_sz);
    struct seccomp_notif_resp *resp = calloc(1, resp_sz);
    if (!req || !resp) die_errno("calloc notif");

    struct pollfd pfd = {.fd = G.notif_fd, .events = POLLIN};
    for (;;) {
        int pr = poll(&pfd, 1, 500);
        if (pr < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (pr == 0) {
            /* Check whether child died without hanging */
            continue;
        }
        if (pfd.revents & (POLLHUP | POLLERR | POLLNVAL)) {
            if (!(pfd.revents & POLLIN)) break;
        }
        if (pfd.revents & POLLIN) {
            memset(req, 0, req_sz);
            if (ioctl(G.notif_fd, SECCOMP_IOCTL_NOTIF_RECV, req) < 0) {
                if (errno == EINTR || errno == ENOENT) continue;
                if (errno == ENOTCONN || errno == EBADF) break;
                break;
            }
            dispatch_notif(req, resp);
        }
    }

    close(G.notif_fd);
    int status = 0;
    while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {}

    if (G.ipc_fp) {
        fprintf(G.ipc_fp,
                "{\"type\":\"done\",\"total\":%llu,\"logged\":%llu,\"prompts\":%llu,\"denied\":%llu,\"enoent\":%llu,\"addfd\":%llu}\n",
                (unsigned long long)G.stat_total,
                (unsigned long long)G.stat_logged,
                (unsigned long long)G.stat_prompts,
                (unsigned long long)G.stat_denied,
                (unsigned long long)G.stat_enoent,
                (unsigned long long)G.stat_addfd);
        fflush(G.ipc_fp);
        fclose(G.ipc_fp);
    }
    if (G.out_fp) {
        fflush(G.out_fp);
        fclose(G.out_fp);
    }
    if (G.verbose) {
        fprintf(stderr, "[syscallseal-rt] done: total=%llu logged=%llu prompts=%llu denied=%llu addfd=%llu\n",
                (unsigned long long)G.stat_total,
                (unsigned long long)G.stat_logged,
                (unsigned long long)G.stat_prompts,
                (unsigned long long)G.stat_denied,
                (unsigned long long)G.stat_addfd);
    }

    free(req);
    free(resp);
    if (WIFEXITED(status)) return WEXITSTATUS(status);
    if (WIFSIGNALED(status)) return 128 + WTERMSIG(status);
    return 1;
}
