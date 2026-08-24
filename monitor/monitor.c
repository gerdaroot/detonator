/*
 * monitor.c  --  detonator syscall tracer (runs INSIDE the sandbox container)
 *
 * Executes an untrusted sample under ptrace, follows any children it spawns,
 * and streams one JSON object per interesting syscall to stdout (JSONL). The
 * Python orchestrator outside the container reads that stream and applies
 * behavioural rules.
 *
 * Confinement done here (defence in depth on top of the container):
 *   - setrlimit: CPU time, address space, file size, open files, procs
 *   - wall-clock timeout: SIGALRM -> kill the whole tracee process group
 *   - the sample's own stdout/stderr are sent to /dev/null so they never mix
 *     with the JSONL event stream
 *
 * Linux / x86_64 only (that is the sandbox arch).
 *
 * Build: cc -O2 -Wall -Wextra -static -o monitor monitor.c
 * Usage: monitor [--timeout SECONDS] -- <program> [args...]
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <errno.h>
#include <unistd.h>
#include <signal.h>
#include <fcntl.h>
#include <sys/ptrace.h>
#include <sys/types.h>
#include <sys/user.h>
#include <sys/wait.h>
#include <sys/uio.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>

/* ---- syscall number -> name (x86_64), interesting subset; rest printed numerically ---- */
static const char *syscall_name(long n) {
    switch (n) {
        case 0:  return "read";       case 1:  return "write";
        case 2:  return "open";       case 3:  return "close";
        case 9:  return "mmap";       case 10: return "mprotect";
        case 41: return "socket";     case 42: return "connect";
        case 43: return "accept";     case 44: return "sendto";
        case 45: return "recvfrom";   case 49: return "bind";
        case 50: return "listen";     case 56: return "clone";
        case 57: return "fork";       case 58: return "vfork";
        case 59: return "execve";     case 62: return "kill";
        case 83: return "mkdir";      case 84: return "rmdir";
        case 85: return "creat";      case 86: return "link";
        case 87: return "unlink";     case 88: return "symlink";
        case 90: return "chmod";      case 92: return "chown";
        case 101: return "ptrace";    case 105: return "setuid";
        case 155: return "pivot_root";case 161: return "chroot";
        case 165: return "mount";     case 166: return "umount2";
        case 257: return "openat";    case 260: return "fchownat";
        case 263: return "unlinkat";  case 268: return "fchmodat";
        case 272: return "unshare";   case 308: return "setns";
        case 310: return "process_vm_readv"; case 311: return "process_vm_writev";
        case 319: return "memfd_create";
        case 322: return "execveat";  case 435: return "clone3";
        default: return NULL;
    }
}

/* which syscalls carry a filesystem path we want to capture, and in which arg */
static int path_arg_index(long n) {
    switch (n) {
        case 2: case 85: case 90: case 92: case 87: case 88: case 161: return 0; /* open/creat/chmod/chown/unlink/symlink/chroot: arg0 */
        case 257: case 263: case 268: case 260: case 322: return 1;             /* *at: arg1 */
        case 59: return 0;                                                      /* execve: arg0 */
        default: return -1;
    }
}

static long g_timeout = 10;
static pid_t g_root = 0;

static void on_alarm(int sig) {
    (void)sig;
    if (g_root > 0) kill(-g_root, SIGKILL);   /* kill the whole group */
    fprintf(stderr, "monitor: timeout after %lds, sample killed\n", g_timeout);
    /* let the wait loop observe the death and exit cleanly */
}

/* read a NUL-terminated string from tracee memory at `addr` */
static void read_str(pid_t pid, unsigned long addr, char *out, size_t cap) {
    out[0] = 0;
    if (!addr) { snprintf(out, cap, "(null)"); return; }
    struct iovec local = { out, cap - 1 };
    struct iovec remote = { (void *)addr, cap - 1 };
    ssize_t n = process_vm_readv(pid, &local, 1, &remote, 1, 0);
    if (n <= 0) { snprintf(out, cap, "(unreadable)"); return; }
    out[n] = 0;
    /* ensure NUL-termination within what we read */
    for (ssize_t i = 0; i < n; i++) if (out[i] == 0) return;
    out[n] = 0;
}

/* JSON-escape a string into stdout */
static void emit_str(const char *s) {
    putchar('"');
    for (; *s; s++) {
        unsigned char c = (unsigned char)*s;
        if (c == '"' || c == '\\') { putchar('\\'); putchar(c); }
        else if (c == '\n') { putchar('\\'); putchar('n'); }
        else if (c < 0x20) printf("\\u%04x", c);
        else putchar(c);
    }
    putchar('"');
}

/* decode a sockaddr from tracee memory for connect()/bind()/sendto() */
static void emit_sockaddr(pid_t pid, unsigned long addr, unsigned long len) {
    char buf[128];
    if (len > sizeof(buf)) len = sizeof(buf);
    struct iovec local = { buf, len };
    struct iovec remote = { (void *)addr, len };
    if (process_vm_readv(pid, &local, 1, &remote, 1, 0) <= 0) { printf("null"); return; }
    struct sockaddr *sa = (struct sockaddr *)buf;
    char ip[INET6_ADDRSTRLEN] = {0};
    if (sa->sa_family == AF_INET && len >= sizeof(struct sockaddr_in)) {
        struct sockaddr_in *in = (struct sockaddr_in *)buf;
        inet_ntop(AF_INET, &in->sin_addr, ip, sizeof(ip));
        printf("{\"family\":\"inet\",\"ip\":\"%s\",\"port\":%d}", ip, ntohs(in->sin_port));
    } else if (sa->sa_family == AF_INET6 && len >= sizeof(struct sockaddr_in6)) {
        struct sockaddr_in6 *in6 = (struct sockaddr_in6 *)buf;
        inet_ntop(AF_INET6, &in6->sin6_addr, ip, sizeof(ip));
        printf("{\"family\":\"inet6\",\"ip\":\"%s\",\"port\":%d}", ip, ntohs(in6->sin6_port));
    } else if (sa->sa_family == AF_UNIX) {
        printf("{\"family\":\"unix\"}");
    } else {
        printf("{\"family\":%d}", sa->sa_family);
    }
}

static void emit_event(pid_t pid, struct user_regs_struct *regs) {
    long nr = (long)regs->orig_rax;
    const char *name = syscall_name(nr);
    unsigned long a0 = regs->rdi, a1 = regs->rsi, a2 = regs->rdx;

    /* only report syscalls we have a name for -> keeps the stream signal-dense */
    if (!name) return;

    printf("{\"pid\":%d,\"syscall\":\"%s\"", pid, name);

    int pi = path_arg_index(nr);
    if (pi >= 0) {
        unsigned long pa = (pi == 0) ? a0 : a1;
        char path[512];
        read_str(pid, pa, path, sizeof(path));
        printf(",\"path\":");
        emit_str(path);
    }
    if (nr == 42 || nr == 49 || nr == 44) { /* connect/bind/sendto */
        unsigned long sa_ptr = (nr == 44) ? regs->r8 : a1;
        unsigned long sa_len = (nr == 44) ? regs->r9 : a2;
        printf(",\"addr\":");
        emit_sockaddr(pid, sa_ptr, sa_len);
    }
    if (nr == 41) { /* socket(domain, type, proto) */
        printf(",\"domain\":%lu,\"type\":%lu", a0, a1);
    }
    if (nr == 101) { /* ptrace(request, pid, ...) -- anti-debug / escape probe */
        printf(",\"request\":%lu,\"target\":%lu", a0, a1);
    }
    if (nr == 62) { /* kill(pid, sig) */
        printf(",\"target\":%lu,\"signal\":%lu", a0, a1);
    }
    printf("}\n");
    fflush(stdout);
}

int main(int argc, char **argv) {
    int i = 1;
    for (; i < argc; i++) {
        if (strcmp(argv[i], "--timeout") == 0 && i + 1 < argc) g_timeout = atol(argv[++i]);
        else if (strcmp(argv[i], "--") == 0) { i++; break; }
        else break;
    }
    if (i >= argc) { fprintf(stderr, "usage: monitor [--timeout N] -- <program> [args...]\n"); return 2; }
    char **child_argv = &argv[i];

    pid_t pid = fork();
    if (pid < 0) { perror("fork"); return 2; }

    if (pid == 0) {
        /* ---- child: become tracee, drop resources, then exec the sample ---- */
        setpgid(0, 0);                       /* own process group for group-kill */
        struct rlimit rl;
        rl.rlim_cur = rl.rlim_max = (rlim_t)g_timeout + 2; setrlimit(RLIMIT_CPU, &rl);
        rl.rlim_cur = rl.rlim_max = 512UL * 1024 * 1024;   setrlimit(RLIMIT_AS, &rl);
        rl.rlim_cur = rl.rlim_max = 64UL * 1024 * 1024;    setrlimit(RLIMIT_FSIZE, &rl);
        rl.rlim_cur = rl.rlim_max = 256;                   setrlimit(RLIMIT_NOFILE, &rl);
        rl.rlim_cur = rl.rlim_max = 128;                   setrlimit(RLIMIT_NPROC, &rl);

        /* silence the sample's own output so it can't corrupt our JSONL */
        int devnull = open("/dev/null", O_WRONLY);
        if (devnull >= 0) { dup2(devnull, 1); dup2(devnull, 2); }

        ptrace(PTRACE_TRACEME, 0, 0, 0);
        kill(getpid(), SIGSTOP);             /* stop so parent can set options */
        execvp(child_argv[0], child_argv);
        _exit(127);                          /* exec failed */
    }

    /* ---- parent: the tracer ---- */
    g_root = pid;
    signal(SIGALRM, on_alarm);
    alarm((unsigned)g_timeout);

    int status;
    waitpid(pid, &status, 0);                /* initial SIGSTOP */
    long opts = PTRACE_O_TRACESYSGOOD | PTRACE_O_EXITKILL |
                PTRACE_O_TRACECLONE | PTRACE_O_TRACEFORK |
                PTRACE_O_TRACEVFORK | PTRACE_O_TRACEEXEC;
    ptrace(PTRACE_SETOPTIONS, pid, 0, opts);
    ptrace(PTRACE_SYSCALL, pid, 0, 0);

    /* Trace the whole descendant tree: keep going until waitpid reports no
     * remaining children (ECHILD). Stopping when the *root* exits would let
     * PTRACE_O_EXITKILL reap forked children before they act. */
    for (;;) {
        pid_t w = waitpid(-1, &status, __WALL);
        if (w < 0) {
            if (errno == EINTR) continue;
            break;                            /* ECHILD: every tracee is gone */
        }

        if (WIFEXITED(status) || WIFSIGNALED(status))
            continue;                         /* this tracee died; others may live */
        if (!WIFSTOPPED(status)) continue;

        int sig = WSTOPSIG(status);
        unsigned event = (unsigned)status >> 16;

        if (sig == (SIGTRAP | 0x80)) {
            /* syscall-stop. Distinguish entry from exit robustly by the kernel's
             * own marker: on syscall ENTRY it sets rax = -ENOSYS; on EXIT rax is
             * the return value. This needs no per-pid toggle and is immune to the
             * extra event-stops that fork/exec insert between entry and exit. */
            struct user_regs_struct regs;
            if (ptrace(PTRACE_GETREGS, w, 0, &regs) == 0 &&
                (long long)regs.rax == -ENOSYS) {
                emit_event(w, &regs);
            }
            ptrace(PTRACE_SYSCALL, w, 0, 0);
        } else if (event != 0) {
            /* fork/clone/vfork/exec event stop: the new child is auto-traced and
             * surfaces via waitpid on its own. Nothing to emit here. */
            ptrace(PTRACE_SYSCALL, w, 0, 0);
        } else {
            /* genuine signal delivered to tracee: forward it (except our STOP) */
            int deliver = (sig == SIGSTOP || sig == SIGTRAP) ? 0 : sig;
            ptrace(PTRACE_SYSCALL, w, 0, deliver);
        }
    }
    (void)pid;
    return 0;
}
