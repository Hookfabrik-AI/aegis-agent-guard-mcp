/* P6 test sandbox stage, runs inside bubblewrap before untrusted test code.
 * Landlock: whole visible tree read/execute only; write only /tmp and /dev.
 * Network: TCP/UDP handled with no rules; abstract UNIX sockets and signals scoped.
 * seccomp: deny-list for kernel attack surface and namespace/mount changes.
 * Waits on the status socket until the trusted parent has checked /proc, then execs.
 * Usage: testbox STATUS_FD CPU_SECONDS NPROC -- COMMAND [ARGS...]
 */
#define _GNU_SOURCE
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <linux/audit.h>
#include <linux/landlock.h>
/* Stable Linux UAPI values for older build headers. The runtime ABI checks
 * below still select the rights implemented by the running kernel. */
#ifndef LANDLOCK_ACCESS_FS_RESOLVE_UNIX
#define LANDLOCK_ACCESS_FS_RESOLVE_UNIX (1ULL << 16)
#endif
#ifndef LANDLOCK_ACCESS_NET_BIND_UDP
#define LANDLOCK_ACCESS_NET_BIND_UDP (1ULL << 2)
#endif
#ifndef LANDLOCK_ACCESS_NET_CONNECT_SEND_UDP
#define LANDLOCK_ACCESS_NET_CONNECT_SEND_UDP (1ULL << 3)
#endif
#ifndef LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET
#define LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET (1ULL << 0)
#define LANDLOCK_SCOPE_SIGNAL (1ULL << 1)
#endif
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/syscall.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <poll.h>
#include <signal.h>
#include <sched.h>
#include <errno.h>
#include <fcntl.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

struct ruleset {__u64 fs, net, scoped;};
struct beneath {__u64 allowed; __s32 fd;} __attribute__((packed));
struct netport {__u64 allowed; __u64 port;};
#define PROXY_PORT 3128
#define MAX_WRITE 16

static int limit(int kind, rlim_t n) {struct rlimit l = {n, n}; return setrlimit(kind, &l);}

static __u64 fs_rights(int abi) {
    __u64 bits = (1ULL << 13) - 1;
    if (abi >= 2) bits |= LANDLOCK_ACCESS_FS_REFER;
    if (abi >= 3) bits |= LANDLOCK_ACCESS_FS_TRUNCATE;
    if (abi >= 5) bits |= LANDLOCK_ACCESS_FS_IOCTL_DEV;
    if (abi >= 9) bits |= LANDLOCK_ACCESS_FS_RESOLVE_UNIX;
    return bits;
}

static int allow(int ruleset, const char *path, __u64 rights) {
    int fd = open(path, O_PATH | O_CLOEXEC | O_DIRECTORY);
    if (fd < 0) return -1;
    struct beneath rule = {rights, fd};
    int r = syscall(SYS_landlock_add_rule, ruleset, LANDLOCK_RULE_PATH_BENEATH, &rule, 0);
    close(fd);
    return r;
}

static int landlock(int *abi_out, int *net_out, int *scoped_out, char **writable, int nwritable, int proxy) {
    int abi = syscall(SYS_landlock_create_ruleset, NULL, 0, LANDLOCK_CREATE_RULESET_VERSION);
    if (abi < 4) return -1;
    __u64 fs = fs_rights(abi);
    struct ruleset attr = {fs, LANDLOCK_ACCESS_NET_BIND_TCP | LANDLOCK_ACCESS_NET_CONNECT_TCP, 0};
    if (abi >= 10) attr.net |= LANDLOCK_ACCESS_NET_BIND_UDP | LANDLOCK_ACCESS_NET_CONNECT_SEND_UDP;
    if (abi >= 6) attr.scoped = LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET | LANDLOCK_SCOPE_SIGNAL;
    int ruleset = syscall(SYS_landlock_create_ruleset, &attr, sizeof(attr), 0);
    if (ruleset < 0) return -2;
    __u64 read = LANDLOCK_ACCESS_FS_EXECUTE | LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_READ_DIR;
    __u64 dev = read | LANDLOCK_ACCESS_FS_WRITE_FILE | (fs & (LANDLOCK_ACCESS_FS_TRUNCATE | LANDLOCK_ACCESS_FS_IOCTL_DEV));
    if (allow(ruleset, "/", read) || allow(ruleset, "/tmp", fs) || allow(ruleset, "/dev", dev)) {
        close(ruleset); return -3;
    }
    for (int i = 0; i < nwritable; i++)
        if (allow(ruleset, writable[i], fs)) {close(ruleset); return -3;}
    if (proxy) {
        struct netport rule = {LANDLOCK_ACCESS_NET_CONNECT_TCP, PROXY_PORT};
        if (syscall(SYS_landlock_add_rule, ruleset, LANDLOCK_RULE_NET_PORT, &rule, 0)) {close(ruleset); return -3;}
    }
    int r = syscall(SYS_landlock_restrict_self, ruleset, 0);
    close(ruleset);
    if (r) return -4;
    *abi_out = abi; *net_out = abi >= 10 ? 2 : 1; *scoped_out = abi >= 6;
    return 0;
}

#define DENY(nr, err) BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, nr, 0, 1), BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (err))
#define ARG0 offsetof(struct seccomp_data, args[0])
#define NS_FLAGS 0x7E020000U /* CLONE_NEWNS|NEWCGROUP|NEWUTS|NEWIPC|NEWUSER|NEWPID|NEWNET */

static int seccomp(int inet) {
    struct sock_filter f[] = {
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, arch)),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_X86_64, 1, 0),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
        BPF_JUMP(BPF_JMP | BPF_JGE | BPF_K, 0x40000000, 0, 1), /* x32 ABI */
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),
        /* socket(): AF_UNIX only; with the proxy also AF_INET (only loopback exists, Landlock allows port 3128). */
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_socket, 0, 4),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, ARG0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AF_UNIX, 8, 0),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, inet ? AF_INET : AF_UNIX, 7, 0),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EACCES),
        /* clone(): no new namespaces. clone3 cannot be inspected: ENOSYS (libc falls back). */
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, SYS_clone, 0, 3),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, ARG0),
        BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, NS_FLAGS, 0, 3),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM),
        DENY(SYS_clone3, ENOSYS),
        BPF_JUMP(BPF_JMP | BPF_JA, 0, 0, 0),
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, nr)),
        DENY(SYS_ptrace, EPERM), DENY(SYS_process_vm_readv, EPERM), DENY(SYS_process_vm_writev, EPERM),
        DENY(SYS_kcmp, EPERM), DENY(SYS_pidfd_getfd, EPERM),
        DENY(SYS_io_uring_setup, EPERM), DENY(SYS_io_uring_enter, EPERM), DENY(SYS_io_uring_register, EPERM),
        DENY(SYS_bpf, EPERM), DENY(SYS_perf_event_open, EPERM), DENY(SYS_userfaultfd, EPERM),
        DENY(SYS_keyctl, EPERM), DENY(SYS_add_key, EPERM), DENY(SYS_request_key, EPERM),
        DENY(SYS_mount, EPERM), DENY(SYS_umount2, EPERM), DENY(SYS_pivot_root, EPERM), DENY(SYS_chroot, EPERM),
        DENY(SYS_unshare, EPERM), DENY(SYS_setns, EPERM), DENY(SYS_open_tree, EPERM), DENY(SYS_move_mount, EPERM),
        DENY(SYS_fsopen, EPERM), DENY(SYS_fsconfig, EPERM), DENY(SYS_fsmount, EPERM), DENY(SYS_fspick, EPERM),
        DENY(SYS_mount_setattr, EPERM), DENY(SYS_kexec_load, EPERM), DENY(SYS_kexec_file_load, EPERM),
        DENY(SYS_init_module, EPERM), DENY(SYS_finit_module, EPERM), DENY(SYS_delete_module, EPERM),
        DENY(SYS_reboot, EPERM), DENY(SYS_swapon, EPERM), DENY(SYS_swapoff, EPERM), DENY(SYS_acct, EPERM),
        DENY(SYS_settimeofday, EPERM), DENY(SYS_clock_settime, EPERM), DENY(SYS_clock_adjtime, EPERM),
        DENY(SYS_adjtimex, EPERM), DENY(SYS_iopl, EPERM), DENY(SYS_ioperm, EPERM), DENY(SYS_quotactl, EPERM),
        DENY(SYS_name_to_handle_at, EPERM), DENY(SYS_open_by_handle_at, EPERM), DENY(SYS_syslog, EPERM),
        DENY(SYS_uselib, EPERM), DENY(SYS_vhangup, EPERM), DENY(SYS_fanotify_init, EPERM),
        DENY(SYS_lookup_dcookie, EPERM), DENY(SYS_memfd_secret, EPERM),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
    };
    struct sock_fprog prog = {sizeof(f) / sizeof(f[0]), f};
    return prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog);
}

/* Trusted relay, forked before any restriction: one child per connection, TCP <-> guard socket. */
static void relay(int a, int b) {
    char buf[65536];
    struct pollfd p[2] = {{a, POLLIN, 0}, {b, POLLIN, 0}};
    int open_a = 1, open_b = 1;
    while (open_a || open_b) {
        if (poll(p, 2, -1) < 0) {if (errno == EINTR) continue; break;}
        for (int i = 0; i < 2; i++) {
            if (!(p[i].revents & (POLLIN | POLLHUP | POLLERR))) continue;
            ssize_t n = read(p[i].fd, buf, sizeof(buf));
            int other = i ? a : b;
            if (n <= 0) {shutdown(other, SHUT_WR); p[i].fd = -1; if (i) open_b = 0; else open_a = 0; continue;}
            for (ssize_t off = 0; off < n;) {ssize_t w = write(other, buf + off, n - off); if (w <= 0) return; off += w;}
        }
    }
}

static int forwarder(const char *path) {
    int listener = socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (listener < 0) return -1;
    int one = 1;
    setsockopt(listener, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET; addr.sin_port = htons(PROXY_PORT); addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(listener, (struct sockaddr *)&addr, sizeof(addr)) || listen(listener, 64)) {close(listener); return -1;}
    pid_t pid = fork();
    if (pid < 0) {close(listener); return -1;}
    if (pid > 0) {close(listener); return 0;}
    signal(SIGCHLD, SIG_IGN);
    for (;;) {
        int client = accept(listener, NULL, NULL);
        if (client < 0) {if (errno == EINTR) continue; _exit(0);}
        if (fork() == 0) {
            close(listener);
            int up = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
            struct sockaddr_un target = {0};
            target.sun_family = AF_UNIX;
            strncpy(target.sun_path, path, sizeof(target.sun_path) - 1);
            if (up >= 0 && !connect(up, (struct sockaddr *)&target, sizeof(target))) relay(client, up);
            _exit(0);
        }
        close(client);
    }
}

int main(int argc, char **argv) {
    if (argc < 6) {fprintf(stderr, "usage\n"); return 125;}
    int status = atoi(argv[1]); long cpu = atol(argv[2]); long nproc = atol(argv[3]);
    char *writable[MAX_WRITE]; int nwritable = 0; const char *proxy = NULL;
    int arg = 4;
    while (arg < argc && strcmp(argv[arg], "--")) {
        if (!strcmp(argv[arg], "-w") && arg + 1 < argc && nwritable < MAX_WRITE) writable[nwritable++] = argv[arg + 1];
        else if (!strcmp(argv[arg], "-p") && arg + 1 < argc) proxy = argv[arg + 1];
        else {fprintf(stderr, "usage\n"); return 125;}
        arg += 2;
    }
    if (arg + 1 >= argc) {fprintf(stderr, "usage\n"); return 125;}
    if (status < 3 || cpu < 1 || nproc < 16) return 125;
    if (fcntl(status, F_SETFD, FD_CLOEXEC)) return 125;
    if (limit(RLIMIT_CORE, 0) || limit(RLIMIT_CPU, cpu) || limit(RLIMIT_AS, 4UL << 30) ||
        limit(RLIMIT_FSIZE, 256UL << 20) || limit(RLIMIT_NOFILE, 1024) || limit(RLIMIT_NPROC, nproc)) return 121;
    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)) return 122;
    if (proxy && forwarder(proxy)) return 126;
    int abi = 0, net = 0, scoped = 0;
    if (landlock(&abi, &net, &scoped, writable, nwritable, proxy != NULL)) return 123;
    if (seccomp(proxy != NULL)) return 124;
    char ready[256];
    int n = snprintf(ready, sizeof(ready),
        "{\"ready\":{\"mode\":\"p7-testbox-v1\",\"landlock_abi\":%d,\"network_rules\":%d,\"scoped\":%s,"
        "\"writable\":%d,\"proxy\":%s}}\n",
        abi, net, scoped ? "true" : "false", nwritable, proxy ? "true" : "false");
    if (write(status, ready, n) != n) return 125;
    char go = 0;
    ssize_t got;
    do got = read(status, &go, 1); while (got < 0 && errno == EINTR);
    if (got != 1 || go != 'g') return 125;
    close(status);
    execvp(argv[arg + 1], argv + arg + 1);
    fprintf(stderr, "testbox: exec %s: %s\n", argv[arg + 1], strerror(errno));
    return 127;
}
