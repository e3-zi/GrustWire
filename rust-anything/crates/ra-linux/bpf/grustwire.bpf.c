// Kernel-direct process/socket attribution and per-socket byte accounting.
// Compiled with: clang -target bpf -O2 -g -c grustwire.bpf.c -o grustwire.bpf.o
#include <linux/bpf.h>

#define SEC(NAME) __attribute__((section(NAME), used))
#define __uint(name, val) int (*name)[val]
#define __type(name, val) typeof(val) *name

static void *(*bpf_map_lookup_elem)(void *map, const void *key) = (void *)BPF_FUNC_map_lookup_elem;
static long (*bpf_map_update_elem)(void *map, const void *key, const void *value, __u64 flags) = (void *)BPF_FUNC_map_update_elem;
static __u64 (*bpf_get_current_pid_tgid)(void) = (void *)BPF_FUNC_get_current_pid_tgid;
static long (*bpf_get_current_comm)(void *buf, __u32 size) = (void *)BPF_FUNC_get_current_comm;
static __u64 (*bpf_get_current_cgroup_id)(void) = (void *)BPF_FUNC_get_current_cgroup_id;
static long (*bpf_probe_read_kernel_str)(void *dst, __u32 size, const void *unsafe_ptr) = (void *)BPF_FUNC_probe_read_kernel_str;
static __u64 (*bpf_get_socket_cookie)(void *ctx) = (void *)BPF_FUNC_get_socket_cookie;

struct proc_exe {
    char exe[128];
};

struct owner_info {
    __u32 tgid;
    __u32 pid;
    __u64 cgroup_id;
    char comm[16];
};

struct sock_stat {
    __u64 bytes_in;
    __u64 bytes_out;
};

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 8192);
    __type(key, __u32);
    __type(value, struct proc_exe);
} proc_exe SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 8192);
    __type(key, __u64);
    __type(value, struct owner_info);
} cookie_owner SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 4096);
    __type(key, __u32);
    __type(value, struct owner_info);
} port_owner SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 16384);
    __type(key, __u64);
    __type(value, struct sock_stat);
} sock_stats SEC(".maps");

// Per-tgid directional firewall flags: bit 0 (0x01) = block OUT, bit 1 (0x02) = block IN.
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 4096);
    __type(key, __u32);
    __type(value, __u8);
} blocked_tgids SEC(".maps");

struct exec_ctx {
    __u64 common;
    __u32 filename;
    __s32 pid;
    __s32 old_pid;
};

struct fork_ctx {
    __u64 common;
    char parent_comm[16];
    __s32 parent_pid;
    char child_comm[16];
    __s32 child_pid;
};

SEC("tracepoint/sched/sched_process_exec")
int on_exec(struct exec_ctx *ctx) {
    __u64 pidtgid = bpf_get_current_pid_tgid();
    __u32 tgid = (__u32)(pidtgid >> 32);
    if (!tgid)
        return 0;
    struct proc_exe pe = {};
    __u32 off = ctx->filename & 0xffff;
    bpf_probe_read_kernel_str(pe.exe, sizeof(pe.exe), (void *)ctx + off);
    bpf_map_update_elem(&proc_exe, &tgid, &pe, BPF_ANY);
    return 0;
}

SEC("tracepoint/sched/sched_process_fork")
int on_fork(struct fork_ctx *ctx) {
    __u64 pidtgid = bpf_get_current_pid_tgid();
    __u32 ptgid = (__u32)(pidtgid >> 32);
    __u32 child_pid = (__u32)ctx->child_pid;
    if (!ptgid || !child_pid)
        return 0;
    struct proc_exe *pe = bpf_map_lookup_elem(&proc_exe, &ptgid);
    if (pe)
        bpf_map_update_elem(&proc_exe, &child_pid, pe, BPF_ANY);
    return 0;
}

static __always_inline void account_egress(__u64 cookie, __u32 len) {
    struct sock_stat *st = bpf_map_lookup_elem(&sock_stats, &cookie);
    if (st) {
        __sync_fetch_and_add(&st->bytes_out, (__u64)len);
    } else {
        struct sock_stat ns = {};
        ns.bytes_out = len;
        bpf_map_update_elem(&sock_stats, &cookie, &ns, BPF_ANY);
    }
}

static __always_inline int is_tgid_blocked(__u32 tgid, __u8 mask) {
    if (!tgid)
        return 0;
    __u8 *flags = bpf_map_lookup_elem(&blocked_tgids, &tgid);
    if (!flags)
        return 0;
    return (*flags & mask) != 0;
}

static __always_inline int is_cookie_blocked(__u64 cookie, __u8 mask) {
    struct owner_info *oi = bpf_map_lookup_elem(&cookie_owner, &cookie);
    if (!oi)
        return 0;
    __u32 tgid = oi->tgid;
    return is_tgid_blocked(tgid, mask);
}

SEC("cgroup_skb/egress")
int on_egress(struct __sk_buff *skb) {
    __u64 cookie = bpf_get_socket_cookie(skb);
    if (!cookie)
        return 1;
    account_egress(cookie, skb->len);
    if (is_cookie_blocked(cookie, 0x01))
        return 0;
    return 1;
}

SEC("cgroup_skb/ingress")
int on_ingress(struct __sk_buff *skb) {
    __u64 cookie = bpf_get_socket_cookie(skb);
    if (!cookie)
        return 1;
    struct sock_stat *st = bpf_map_lookup_elem(&sock_stats, &cookie);
    if (st) {
        __sync_fetch_and_add(&st->bytes_in, (__u64)skb->len);
    } else {
        struct sock_stat ns = {};
        ns.bytes_in = skb->len;
        bpf_map_update_elem(&sock_stats, &cookie, &ns, BPF_ANY);
    }
    if (is_cookie_blocked(cookie, 0x02))
        return 0;
    return 1;
}

static __always_inline void record_owner(struct bpf_sock_addr *ctx) {
    __u64 pidtgid = bpf_get_current_pid_tgid();
    __u32 tgid = (__u32)(pidtgid >> 32);
    if (!tgid)
        return;
    __u64 cookie = bpf_get_socket_cookie(ctx);
    struct owner_info oi = {};
    oi.tgid = tgid;
    oi.pid = (__u32)pidtgid;
    oi.cgroup_id = bpf_get_current_cgroup_id();
    bpf_get_current_comm(oi.comm, sizeof(oi.comm));
    if (cookie)
        bpf_map_update_elem(&cookie_owner, &cookie, &oi, BPF_ANY);
    return;
}

static __always_inline void record_bind(struct bpf_sock_addr *ctx) {
    __u64 pidtgid = bpf_get_current_pid_tgid();
    __u32 tgid = (__u32)(pidtgid >> 32);
    if (!tgid)
        return;
    __u16 be = (__u16)ctx->user_port;
    __u32 port = (__u32)(((be & 0xff) << 8) | ((be >> 8) & 0xff));
    if (!port)
        return;
    struct owner_info oi = {};
    oi.tgid = tgid;
    oi.pid = (__u32)pidtgid;
    oi.cgroup_id = bpf_get_current_cgroup_id();
    bpf_get_current_comm(oi.comm, sizeof(oi.comm));
    __u64 cookie = bpf_get_socket_cookie(ctx);
    if (cookie)
        bpf_map_update_elem(&cookie_owner, &cookie, &oi, BPF_ANY);
    bpf_map_update_elem(&port_owner, &port, &oi, BPF_ANY);
}

SEC("cgroup/bind4")
int on_bind4(struct bpf_sock_addr *ctx) {
    record_bind(ctx);
    return 1;
}

SEC("cgroup/bind6")
int on_bind6(struct bpf_sock_addr *ctx) {
    record_bind(ctx);
    return 1;
}

SEC("cgroup/connect4")
int on_connect4(struct bpf_sock_addr *ctx) {
    record_owner(ctx);
    __u32 tgid = (__u32)(bpf_get_current_pid_tgid() >> 32);
    if (is_tgid_blocked(tgid, 0x01))
        return 0;
    return 1;
}

SEC("cgroup/connect6")
int on_connect6(struct bpf_sock_addr *ctx) {
    record_owner(ctx);
    __u32 tgid = (__u32)(bpf_get_current_pid_tgid() >> 32);
    if (is_tgid_blocked(tgid, 0x01))
        return 0;
    return 1;
}

SEC("cgroup/sendmsg4")
int on_sendmsg4(struct bpf_sock_addr *ctx) {
    record_owner(ctx);
    __u32 tgid = (__u32)(bpf_get_current_pid_tgid() >> 32);
    if (is_tgid_blocked(tgid, 0x01))
        return 0;
    return 1;
}

SEC("cgroup/sendmsg6")
int on_sendmsg6(struct bpf_sock_addr *ctx) {
    record_owner(ctx);
    __u32 tgid = (__u32)(bpf_get_current_pid_tgid() >> 32);
    if (is_tgid_blocked(tgid, 0x01))
        return 0;
    return 1;
}

SEC("cgroup/recvmsg4")
int on_recvmsg4(struct bpf_sock_addr *ctx) {
    record_owner(ctx);
    return 1;
}

SEC("cgroup/recvmsg6")
int on_recvmsg6(struct bpf_sock_addr *ctx) {
    record_owner(ctx);
    return 1;
}

char _license[] SEC("license") = "GPL";
