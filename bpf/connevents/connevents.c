// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build obi_bpf_ignore

// Connection events: per-socket storage for every TCP connection the agent
// reports, filled at the handshake or by a startup walk over the sockets that
// were already open, read at each checkpoint by an iterator over the storage,
// and reported once more when the socket closes. A client socket's first send
// is reported too when it is a TLS ClientHello, for its server name. The
// storage also holds the connection's owner: the task that called connect() or
// accept(), or that held the socket when the agent started. Listening sockets
// are reported too: by the startup walk, and when one starts or stops
// listening. Separately, every IPv4 and IPv6 packet the kernel drops is counted
// by its drop reason and ends, for user space to drain at each checkpoint.

#include <bpfcore/vmlinux.h>
#include <bpfcore/bpf_helpers.h>
#include <bpfcore/bpf_core_read.h>
#include <bpfcore/bpf_endian.h>
#include <bpfcore/bpf_tracing.h>

#include <common/algorithm.h>
#include <common/connection_info.h>
#include <common/iov_iter.h>
#include <common/pin_internal.h>
#include <common/protocol_defs.h>
#include <common/scratch_mem.h>
#include <common/sockaddr.h>
#include <common/tls_record.h>

#include <connevents/types.h>

#include <logger/bpf_dbg.h>

#include <netolly/listeners.h>

#ifndef ECONNREFUSED
#define ECONNREFUSED 111
#endif
#ifndef ECONNRESET
#define ECONNRESET 104
#endif
#ifndef ETIMEDOUT
#define ETIMEDOUT 110
#endif
#ifndef EHOSTUNREACH
#define EHOSTUNREACH 113
#endif
#ifndef ENETUNREACH
#define ENETUNREACH 101
#endif

char __license[] SEC("license") = "Dual MIT/GPL";

// Force these into the ELF so bpf2go generates their Go types and constants
const conn_record_t *unused_conn_record __attribute__((unused));
const conn_closed_event_t *unused_conn_closed_event __attribute__((unused));
const conn_client_hello_event_t *unused_conn_client_hello_event __attribute__((unused));
const conn_listener_t *unused_conn_listener __attribute__((unused));
const conn_listener_event_t *unused_conn_listener_event __attribute__((unused));
const conn_drop_key_t *unused_conn_drop_key __attribute__((unused));
const enum listener_state *unused_listener_state __attribute__((unused));
const enum conn_event_type *unused_conn_event_type __attribute__((unused));
const enum conn_role *unused_conn_role __attribute__((unused));
const enum conn_role_source *unused_conn_role_source __attribute__((unused));
const enum conn_close_reason *unused_conn_close_reason __attribute__((unused));
const enum conn_failure_reason *unused_conn_failure_reason __attribute__((unused));

struct {
    __uint(type, BPF_MAP_TYPE_SK_STORAGE);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, int);
    __type(value, conn_state_t);
    __uint(pinning, OBI_PIN_INTERNAL);
} conn_states SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 20);
    __uint(pinning, OBI_PIN_INTERNAL);
} conn_events SEC(".maps");

// Client sockets that haven't sent yet, keyed by the struct sock pointer, with
// their socket cookie. A kprobe can't read socket storage, so the send kprobe
// finds them here.
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __type(key, u64);
    __type(value, u64);
    __uint(max_entries, 8192);
    __uint(pinning, OBI_PIN_INTERNAL);
} first_sends SEC(".maps");

// Sized like generictracer's iovec_mem: read_iovec_ctx is verified for writes
// up to twice its clamp past the buffer's start.
SCRATCH_MEM_SIZED(first_send, k_iovec_max_len * 2)

// The ClientHello handshake message type, RFC 8446 section 4.
enum { k_tls_handshake_client_hello = 0x01 };

enum { k_max_accepted_owners = 1 << 13 };

// The task that accepted each socket, keyed by its struct sock *. A kprobe
// can't write socket storage, so the accept probe leaves the owner here for the
// next checkpoint, or the close if that comes first, to move into the storage.
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __type(key, u64);
    __type(value, conn_owner_t);
    __uint(max_entries, k_max_accepted_owners);
    __uint(pinning, OBI_PIN_INTERNAL);
} accepted_owners SEC(".maps");

enum { k_max_drop_keys = 1 << 14 };

// The packets dropped since the last checkpoint, which drains the hash.
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_HASH);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, conn_drop_key_t);
    __type(value, u64);
    __uint(max_entries, k_max_drop_keys);
    __uint(pinning, OBI_PIN_INTERNAL);
} conn_drops SEC(".maps");

static const u8 ipv6_loopback[IP_V6_ADDR_LEN] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};

enum { k_ipv4_loopback_first_octet = 127 };

static __always_inline bool addr_is_loopback(const u8 addr[IP_V6_ADDR_LEN]) {
    if (__builtin_memcmp(addr, ip4ip6_prefix, sizeof(ip4ip6_prefix)) == 0) {
        return addr[sizeof(ip4ip6_prefix)] == k_ipv4_loopback_first_octet;
    }
    return __builtin_memcmp(addr, ipv6_loopback, IP_V6_ADDR_LEN) == 0;
}

// The agent never reports loopback connections, nor connections whose two
// ends share an address (a pod connecting to its own IP).
static __always_inline bool conn_is_local(const connection_info_t *conn) {
    return addr_is_loopback(conn->s_addr) || addr_is_loopback(conn->d_addr) ||
           __builtin_memcmp(conn->s_addr, conn->d_addr, IP_V6_ADDR_LEN) == 0;
}

// Reads both ends of sk. The local port comes from inet_sport because closing
// a socket releases its port, zeroing skc_num, before the TCP_CLOSE tracepoint
// fires.
static __always_inline bool read_conn(const struct sock *sk, connection_info_t *conn) {
    if (!parse_sock_info((struct sock *)sk, conn)) {
        return false;
    }
    conn->s_port = bpf_ntohs(BPF_CORE_READ((const struct inet_sock *)sk, inet_sport));
    return true;
}

static __always_inline bool sock_is_tcp(const struct sock *sk) {
    return BPF_CORE_READ(sk, sk_protocol) == IPPROTO_TCP;
}

static __always_inline u32 sock_netns(const struct sock *sk) {
    return BPF_CORE_READ(sk, __sk_common.skc_net.net, ns.inum);
}

static __always_inline u64 sat_dec(const u64 v) {
    return v > 0 ? v - 1 : 0;
}

// Whether the socket in state has queued its own FIN.
static __always_inline bool fin_queued(const int state) {
    switch (state) {
    case TCP_FIN_WAIT1:
    case TCP_FIN_WAIT2:
    case TCP_CLOSING:
    case TCP_LAST_ACK:
        return true;
    default:
        return false;
    }
}

// Whether the socket received its peer's FIN. A local close() sets
// RCV_SHUTDOWN without one; only tcp_fin sets SOCK_DONE.
static __always_inline bool fin_received(const struct sock *sk) {
    const u64 flags = BPF_CORE_READ(sk, __sk_common.skc_flags);
    return flags & (1UL << bpf_core_enum_value(enum sock_flags, SOCK_DONE));
}

// bytes_acked and bytes_received count sequence numbers, not payload. An
// active opener's SYN is in its bytes_acked. A FIN is in its sender's
// bytes_acked once acknowledged, and in its receiver's bytes_received. state
// is the socket's TCP state, or the state it closed from.
static __always_inline void
read_payload_bytes(conn_record_t *rec, const struct sock *sk, const int state) {
    const struct tcp_sock *tp = (const struct tcp_sock *)sk;

    u64 acked = BPF_CORE_READ(tp, bytes_acked);
    if (rec->role == conn_role_client) {
        acked = sat_dec(acked);
    }
    if (fin_queued(state) && BPF_CORE_READ(tp, snd_una) == BPF_CORE_READ(tp, write_seq)) {
        acked = sat_dec(acked);
    }

    u64 received = BPF_CORE_READ(tp, bytes_received);
    if (fin_received(sk)) {
        received = sat_dec(received);
    }

    rec->bytes_acked = acked;
    rec->bytes_received = received;
}

// total_rto arrived in 6.7.
struct tcp_sock___total_rto {
    u16 total_rto;
};

static __always_inline u32 read_total_rto(const struct tcp_sock *tp) {
    const struct tcp_sock___total_rto *const t = (const struct tcp_sock___total_rto *)tp;
    if (!bpf_core_field_exists(t->total_rto)) {
        return 0;
    }
    return BPF_CORE_READ(t, total_rto);
}

// Since 6.18 a socket can count its drops in per-NUMA counters instead of
// sk_drops.
struct numa_drop_counters___obi {
    atomic_t drops0;
    atomic_t drops1;
};

struct sock___drop_counters {
    struct numa_drop_counters___obi *sk_drop_counters;
};

// The segments the socket dropped on receive, read as sk_drops_read does.
static __always_inline u32 read_drops(const struct sock *sk) {
    const struct sock___drop_counters *const dsk = (const struct sock___drop_counters *)sk;
    if (bpf_core_field_exists(dsk->sk_drop_counters)) {
        const struct numa_drop_counters___obi *const ndc = BPF_CORE_READ(dsk, sk_drop_counters);
        if (ndc) {
            return BPF_CORE_READ(ndc, drops0.counter) + BPF_CORE_READ(ndc, drops1.counter);
        }
    }
    return BPF_CORE_READ(sk, sk_drops.counter);
}

// The values tcp_get_info exports as tcpi_rtt, tcpi_rttvar, tcpi_min_rtt,
// tcpi_total_retrans, tcpi_bytes_retrans and tcpi_total_rto.
static __always_inline void read_tcp_health(conn_record_t *rec, const struct sock *sk) {
    const struct tcp_sock *tp = (const struct tcp_sock *)sk;

    rec->retransmits = BPF_CORE_READ(tp, total_retrans);
    rec->retransmitted_bytes = BPF_CORE_READ(tp, bytes_retrans);
    rec->rtos = read_total_rto(tp);
    rec->drops = read_drops(sk);

    // Until the first RTT sample, srtt_us is 0 and mdev_us and rtt_min hold
    // tcp_init_sock's placeholders (1 s and ~0U), which no one measured.
    const u32 srtt_us = BPF_CORE_READ(tp, srtt_us);
    if (srtt_us == 0) {
        return;
    }
    rec->rtt_us = srtt_us >> 3;
    rec->rtt_var_us = BPF_CORE_READ(tp, mdev_us) >> 2;
    rec->rtt_min_us = BPF_CORE_READ(tp, rtt_min.s[0].v);
}

static __always_inline void
fill_record(conn_record_t *rec, struct sock *sk, const conn_state_t *st, const int state) {
    rec->id = bpf_get_socket_cookie(sk);
    rec->opened_ns = st->opened_ns;
    read_conn(sk, &rec->conn);
    rec->netns = sock_netns(sk);
    rec->role = st->role;
    rec->role_source = st->role_source;
    rec->owner = st->owner;
    read_payload_bytes(rec, sk, state);
    read_tcp_health(rec, sk);
}

static __always_inline u8 close_reason(const struct sock *sk) {
    switch (BPF_CORE_READ(sk, sk_err)) {
    case 0:
        return conn_close_reason_normal;
    case ECONNRESET:
        return conn_close_reason_reset;
    case ETIMEDOUT:
        return conn_close_reason_timed_out;
    default:
        return conn_close_reason_other;
    }
}

// statsolly's classes of sk_err (sk_err_to_reason in bpf/statsolly/tp_tcp.c).
// An attempt the client aborted itself has no error, and counts as other.
static __always_inline u8 failure_reason(const struct sock *sk) {
    switch (BPF_CORE_READ(sk, sk_err)) {
    case ECONNREFUSED:
        return conn_failure_reason_refused;
    case ETIMEDOUT:
        return conn_failure_reason_timed_out;
    case ECONNRESET:
        return conn_failure_reason_reset;
    case EHOSTUNREACH:
        return conn_failure_reason_host_unreachable;
    case ENETUNREACH:
        return conn_failure_reason_net_unreachable;
    default:
        return conn_failure_reason_other;
    }
}

// The process's name is its leader's: a thread's own comm can be renamed, such
// as tokio's tokio-rt-worker.
static __always_inline void set_owner(conn_owner_t *owner, struct task_struct *task) {
    owner->pid = BPF_CORE_READ(task, tgid);
    owner->cgroup_id = BPF_CORE_READ(task, cgroups, dfl_cgrp, kn, id);
    BPF_CORE_READ_STR_INTO(&owner->comm, task, group_leader, comm);
}

// Moves the owner the accept probe recorded for sk, if any, into its storage.
// st may be NULL, for a socket the agent doesn't track.
static __always_inline void take_accepted_owner(struct sock *sk, conn_state_t *st) {
    const u64 key = (u64)sk;
    const conn_owner_t *const owner = bpf_map_lookup_elem(&accepted_owners, &key);
    if (!owner) {
        return;
    }

    if (st && st->owner.pid == 0) {
        st->owner = *owner;
    }
    bpf_map_delete_elem(&accepted_owners, &key);
}

// CLOSE→SYN_SENT runs inside connect(), so the current task is the client's
// owner. The storage it creates has no role until the handshake completes.
static __always_inline void track_connect(struct sock *sk) {
    connection_info_t conn = {};
    if (!read_conn(sk, &conn) || conn_is_local(&conn)) {
        return;
    }

    conn_state_t *const st =
        bpf_sk_storage_get(&conn_states, sk, NULL, BPF_SK_STORAGE_GET_F_CREATE);
    if (!st) {
        return;
    }

    set_owner(&st->owner, (struct task_struct *)bpf_get_current_task());
}

static __always_inline void track_handshake(struct sock *sk, const u8 role) {
    connection_info_t conn = {};
    if (!read_conn(sk, &conn) || conn_is_local(&conn)) {
        return;
    }

    conn_state_t *const st =
        bpf_sk_storage_get(&conn_states, sk, NULL, BPF_SK_STORAGE_GET_F_CREATE);
    if (!st) {
        return;
    }

    st->opened_ns = bpf_ktime_get_ns();
    st->role = role;
    st->role_source = conn_role_source_handshake;

    if (role == conn_role_client) {
        const u64 key = (u64)sk;
        const u64 cookie = bpf_get_socket_cookie(sk);
        bpf_map_update_elem(&first_sends, &key, &cookie, BPF_ANY);
    }
}

static __always_inline void report_close(struct sock *sk, const int oldstate) {
    conn_state_t *const st = bpf_sk_storage_get(&conn_states, sk, NULL, 0);
    take_accepted_owner(sk, st);
    if (!st) {
        return;
    }

    conn_closed_event_t *const ev = bpf_ringbuf_reserve(&conn_events, sizeof(*ev), 0);
    if (ev) {
        __builtin_memset(ev, 0, sizeof(*ev));
        ev->type = conn_event_closed;
        fill_record(&ev->rec, sk, st, oldstate);
        ev->rec.closed_ns = bpf_ktime_get_ns();
        ev->rec.close_reason = close_reason(sk);
        bpf_ringbuf_submit(ev, 0);
    }

    bpf_sk_storage_delete(&conn_states, sk);

    const u64 key = (u64)sk;
    bpf_map_delete_elem(&first_sends, &key);
}

// A connect attempt that closed before it established. As in statsolly, a
// server's half-open socket that closed without an error isn't a failure.
static __always_inline void report_failure(struct sock *sk, const u8 role) {
    if (role == conn_role_server && BPF_CORE_READ(sk, sk_err) == 0) {
        return;
    }

    connection_info_t conn = {};
    if (!read_conn(sk, &conn) || conn_is_local(&conn)) {
        return;
    }

    // Only a client's attempt has storage, which holds its owner.
    const conn_state_t *const st = bpf_sk_storage_get(&conn_states, sk, NULL, 0);

    conn_closed_event_t *const ev = bpf_ringbuf_reserve(&conn_events, sizeof(*ev), 0);
    if (ev) {
        __builtin_memset(ev, 0, sizeof(*ev));
        ev->type = conn_event_closed;
        ev->rec.conn = conn;
        ev->rec.netns = sock_netns(sk);
        ev->rec.role = role;
        ev->rec.failure_reason = failure_reason(sk);
        ev->rec.retransmits = BPF_CORE_READ((const struct tcp_sock *)sk, total_retrans);
        if (st) {
            ev->rec.owner = st->owner;
        }
        bpf_ringbuf_submit(ev, 0);
    }

    if (st) {
        bpf_sk_storage_delete(&conn_states, sk);
    }
}

// Whether sk is the TCP subflow behind an MPTCP socket. An MPTCP listener is
// reported as its MPTCP socket, which the task holds, and not as its subflow.
static __always_inline bool is_mptcp_subflow(const struct sock *sk) {
    if (!bpf_core_field_exists(((struct tcp_sock *)0)->is_mptcp)) {
        return false;
    }
    return BPF_CORE_READ((const struct tcp_sock *)sk, is_mptcp);
}

// Whether sk is a listener the agent reports: a TCP socket, or an MPTCP one.
static __always_inline bool is_reported_listener(const struct sock *sk) {
    const u16 protocol = BPF_CORE_READ(sk, sk_protocol);
    if (protocol == IPPROTO_MPTCP) {
        return true;
    }
    return protocol == IPPROTO_TCP && !is_mptcp_subflow(sk);
}

// Fills l with a listening socket's local end. owner may be NULL.
static __always_inline void
fill_listener(conn_listener_t *l, struct sock *sk, struct task_struct *owner) {
    l->id = bpf_get_socket_cookie(sk);
    sock_local_addr(&sk->__sk_common, (struct in6_addr *)l->addr);
    l->netns = sock_netns(sk);
    l->port = BPF_CORE_READ(sk, __sk_common.skc_num);
    l->state = listener_state_listening;
    if (owner) {
        set_owner(&l->owner, owner);
    }
}

// CLOSE→LISTEN runs inside listen(), so the current task owns the listener. A
// listen() without a bind() takes its port after this transition, so that
// rare listener isn't reported.
static __always_inline void report_listening(struct sock *sk) {
    if (BPF_CORE_READ(sk, __sk_common.skc_num) == 0) {
        return;
    }

    conn_listener_event_t *const ev = bpf_ringbuf_reserve(&conn_events, sizeof(*ev), 0);
    if (!ev) {
        return;
    }

    __builtin_memset(ev, 0, sizeof(*ev));
    ev->type = conn_event_listener;
    fill_listener(&ev->listener, sk, (struct task_struct *)bpf_get_current_task());
    ev->listener.time_ns = bpf_ktime_get_ns();
    bpf_ringbuf_submit(ev, 0);
}

static __always_inline void report_stopped_listening(struct sock *sk) {
    conn_listener_event_t *const ev = bpf_ringbuf_reserve(&conn_events, sizeof(*ev), 0);
    if (!ev) {
        return;
    }

    __builtin_memset(ev, 0, sizeof(*ev));
    ev->type = conn_event_listener;
    ev->listener.id = bpf_get_socket_cookie(sk);
    ev->listener.time_ns = bpf_ktime_get_ns();
    ev->listener.state = listener_state_stopped;
    bpf_ringbuf_submit(ev, 0);
}

// A BTF tracepoint, which needs no tracefs, so it attaches where tracefs isn't
// mounted. Its arguments are those of trace_inet_sock_set_state(const struct
// sock *sk, const int oldstate, const int newstate).
SEC("tp_btf/inet_sock_set_state")
int obi_connevents_tp_inet_sock_set_state(const u64 *ctx) {
    struct sock *const sk = (struct sock *)ctx[0];
    const int oldstate = (int)ctx[1];
    const int newstate = (int)ctx[2];

    if (oldstate == TCP_CLOSE && newstate == TCP_LISTEN) {
        if (is_reported_listener(sk)) {
            report_listening(sk);
        }
        return 0;
    }
    if (oldstate == TCP_LISTEN && newstate == TCP_CLOSE) {
        if (is_reported_listener(sk)) {
            report_stopped_listening(sk);
        }
        return 0;
    }

    if (!sock_is_tcp(sk)) {
        return 0;
    }

    if (newstate == TCP_SYN_SENT && oldstate == TCP_CLOSE) {
        track_connect(sk);
    } else if (newstate == TCP_ESTABLISHED && oldstate == TCP_SYN_SENT) {
        track_handshake(sk, conn_role_client);
    } else if (newstate == TCP_ESTABLISHED && oldstate == TCP_SYN_RECV) {
        track_handshake(sk, conn_role_server);
    } else if (newstate == TCP_CLOSE && oldstate == TCP_SYN_SENT) {
        report_failure(sk, conn_role_client);
    } else if (newstate == TCP_CLOSE && oldstate == TCP_SYN_RECV) {
        report_failure(sk, conn_role_server);
    } else if (newstate == TCP_CLOSE) {
        report_close(sk, oldstate);
    }

    return 0;
}

static __always_inline bool is_client_hello(const unsigned char *data, const u32 len) {
    return len > k_tls_hdr_len && data[0] == k_tls_ct_handshake && data[1] == k_tls_version_major &&
           data[k_tls_hdr_len] == k_tls_handshake_client_hello;
}

static __always_inline void
report_client_hello(const u64 id, struct msghdr *msg, const size_t size) {
    unsigned char *const buf = first_send_mem();
    if (!buf) {
        return;
    }

    iovec_iter_ctx iter;
    get_iovec_ctx(&iter, (struct iov_iter___dummy *)&msg->msg_iter);
    u32 len = (u32)read_iovec_ctx(&iter, buf, min_u64(size, k_client_hello_capture_len));
    if (!is_client_hello(buf, len)) {
        return;
    }

    conn_client_hello_event_t *const ev = bpf_ringbuf_reserve(&conn_events, sizeof(*ev), 0);
    if (!ev) {
        return;
    }

    __builtin_memset(ev, 0, sizeof(*ev) - sizeof(ev->data));
    ev->type = conn_event_client_hello;
    ev->id = id;
    bpf_clamp_umax(len, k_client_hello_capture_len);
    ev->len = (u16)len;
    bpf_probe_read_kernel(ev->data, len, buf);
    bpf_ringbuf_submit(ev, 0);
}

// The first send of each client socket the handshake handler recorded. Only
// the probe that deletes the socket's entry reports, so a socket reports once.
SEC("kprobe/tcp_sendmsg")
int BPF_KPROBE(obi_connevents_kprobe_tcp_sendmsg,
               struct sock *sk,
               struct msghdr *msg,
               size_t size) {
    (void)ctx;
    const u64 key = (u64)sk;
    const u64 *const cookie = bpf_map_lookup_elem(&first_sends, &key);
    if (!cookie) {
        return 0;
    }

    const u64 id = *cookie;
    if (bpf_map_delete_elem(&first_sends, &key) != 0) {
        return 0;
    }

    report_client_hello(id, msg, size);
    return 0;
}

// The startup walk. Both iterators run a listener pass over every socket
// first, which also writes each listening socket out with the task holding it,
// then an established pass that gives each established connection without
// storage its storage and its role from the listener rule.

// owner may be NULL, for a socket no task holds.
static __always_inline void
walk_listener(struct seq_file *seq, struct sock *sk, struct task_struct *owner) {
    if (BPF_CORE_READ(sk, __sk_common.skc_state) != TCP_LISTEN) {
        return;
    }

    listeners_record(&sk->__sk_common);
    if (!is_reported_listener(sk)) {
        return;
    }

    conn_listener_t l = {};
    fill_listener(&l, sk, owner);
    bpf_seq_write(seq, &l, sizeof(l));
}

static __always_inline void walk_established(struct sock *sk, struct task_struct *task) {
    if (BPF_CORE_READ(sk, __sk_common.skc_state) != TCP_ESTABLISHED) {
        return;
    }

    conn_state_t *st = bpf_sk_storage_get(&conn_states, sk, NULL, 0);
    if (st) {
        // The tracepoint saw its handshake and keeps its role.
        if (task && st->owner.pid == 0) {
            set_owner(&st->owner, task);
        }
        return;
    }

    connection_info_t conn = {};
    if (!read_conn(sk, &conn) || conn_is_local(&conn)) {
        return;
    }

    st = bpf_sk_storage_get(&conn_states, sk, NULL, BPF_SK_STORAGE_GET_F_CREATE);
    if (!st) {
        return;
    }

    st->role = listeners_has_local_end(&sk->__sk_common) ? conn_role_server : conn_role_client;
    st->role_source = conn_role_source_listener;

    if (task) {
        set_owner(&st->owner, task);
    }
}

static __always_inline struct sock *stream_sock_from_file(struct file *file) {
    if (!file) {
        return NULL;
    }

    struct socket *const sock = bpf_sock_from_file(file);
    if (!sock || sock->type != SOCK_STREAM) {
        return NULL;
    }

    return sock->sk;
}

// Walks every open file of every task in the agent's PID namespace, which
// reaches sockets in every network namespace.
SEC("iter/task_file")
int obi_connevents_iter_task_listeners(struct bpf_iter__task_file *ctx) {
    struct sock *const sk = stream_sock_from_file(ctx->file);
    if (sk && listener_protocol_is_tcp(BPF_CORE_READ(sk, sk_protocol))) {
        walk_listener(ctx->meta->seq, sk, ctx->task);
    }
    return 0;
}

SEC("iter/task_file")
int obi_connevents_iter_task_established(struct bpf_iter__task_file *ctx) {
    struct sock *const sk = stream_sock_from_file(ctx->file);
    if (sk && sock_is_tcp(sk)) {
        walk_established(sk, ctx->task);
    }
    return 0;
}

// Walks the TCP sockets of the agent's own network namespace, including those
// no process holds, such as kernel NFS.
SEC("iter/tcp")
int obi_connevents_iter_tcp_listeners(struct bpf_iter__tcp *ctx) {
    struct sock_common *const skc = ctx->sk_common;
    if (skc) {
        walk_listener(ctx->meta->seq, (struct sock *)skc, NULL);
    }
    return 0;
}

SEC("iter/tcp")
int obi_connevents_iter_tcp_established(struct bpf_iter__tcp *ctx) {
    struct sock_common *const skc = ctx->sk_common;
    if (skc) {
        walk_established((struct sock *)skc, NULL);
    }
    return 0;
}

// The checkpoint: one conn_record_t per socket with storage, in every network
// namespace.
SEC("iter/bpf_sk_storage_map")
int obi_connevents_iter_checkpoint(struct bpf_iter__bpf_sk_storage_map *ctx) {
    struct sock *const sk = ctx->sk;
    conn_state_t *const st = ctx->value;
    if (!sk || !st || st->role == 0) {
        return 0;
    }

    take_accepted_owner(sk, st);

    conn_record_t rec = {};
    fill_record(&rec, sk, st, BPF_CORE_READ(sk, __sk_common.skc_state));
    bpf_seq_write(ctx->meta->seq, &rec, sizeof(rec));

    return 0;
}

// The accepting task owns the socket inet_csk_accept returns. The kernel
// function also sees accepts made inside the kernel, such as by nfsd.
SEC("kretprobe/inet_csk_accept")
int BPF_KRETPROBE(obi_connevents_kretprobe_inet_csk_accept, struct sock *sk) {
    (void)ctx;

    if (!sk || !sock_is_tcp(sk)) {
        return 0;
    }

    // A socket reset while it waited to be accepted has already closed, and
    // nothing would take its owner.
    if (BPF_CORE_READ(sk, __sk_common.skc_state) == TCP_CLOSE) {
        return 0;
    }

    connection_info_t conn = {};
    if (!read_conn(sk, &conn) || conn_is_local(&conn)) {
        return 0;
    }

    conn_owner_t owner = {};
    set_owner(&owner, (struct task_struct *)bpf_get_current_task());

    const u64 key = (u64)sk;
    bpf_map_update_elem(&accepted_owners, &key, &owner, BPF_ANY);
    return 0;
}

enum {
    k_ip_version_4 = 4,
    k_ip_version_6 = 6,
};

static __always_inline bool read_ipv4_ends(const unsigned char *nh, conn_drop_key_t *key) {
    struct iphdr iph;
    if (bpf_probe_read_kernel(&iph, sizeof(iph), nh) != 0 || iph.version != k_ip_version_4) {
        return false;
    }

    __builtin_memcpy(key->src, ip4ip6_prefix, sizeof(ip4ip6_prefix));
    __builtin_memcpy(key->src + sizeof(ip4ip6_prefix), &iph.saddr, sizeof(iph.saddr));
    __builtin_memcpy(key->dst, ip4ip6_prefix, sizeof(ip4ip6_prefix));
    __builtin_memcpy(key->dst + sizeof(ip4ip6_prefix), &iph.daddr, sizeof(iph.daddr));
    key->protocol = iph.protocol;
    return true;
}

static __always_inline bool read_ipv6_ends(const unsigned char *nh, conn_drop_key_t *key) {
    struct ipv6hdr ip6h;
    if (bpf_probe_read_kernel(&ip6h, sizeof(ip6h), nh) != 0 || ip6h.version != k_ip_version_6) {
        return false;
    }

    __builtin_memcpy(key->src, &ip6h.saddr, sizeof(key->src));
    __builtin_memcpy(key->dst, &ip6h.daddr, sizeof(key->dst));
    key->protocol = ip6h.nexthdr;
    return true;
}

// Reads the IP header of an IPv4 or IPv6 packet. Every other packet, such as
// AF_UNIX (protocol 0), ARP or a switch protocol, is skipped. The version check
// skips an skb whose protocol says IP but whose network header isn't set.
static __always_inline bool read_drop_ends(const struct sk_buff *skb, conn_drop_key_t *key) {
    const unsigned char *const nh = BPF_CORE_READ(skb, head) + BPF_CORE_READ(skb, network_header);

    switch (bpf_ntohs(BPF_CORE_READ(skb, protocol))) {
    case ETH_P_IP:
        return read_ipv4_ends(nh, key);
    case ETH_P_IPV6:
        return read_ipv6_ends(nh, key);
    default:
        return false;
    }
}

// A drop on a hash that is full isn't counted.
static __always_inline void count_drop(const conn_drop_key_t *key) {
    u64 *count = bpf_map_lookup_elem(&conn_drops, key);
    if (!count) {
        const u64 one = 1;
        if (bpf_map_update_elem(&conn_drops, key, &one, BPF_NOEXIST) == 0) {
            return;
        }
        // Another CPU added the key first.
        count = bpf_map_lookup_elem(&conn_drops, key);
        if (!count) {
            return;
        }
    }
    __sync_fetch_and_add(count, 1);
}

// A BTF tracepoint, which needs no tracefs. Its first three arguments are those
// of trace_kfree_skb(struct sk_buff *skb, void *location, enum skb_drop_reason
// reason) on every kernel that names a reason; later kernels add rx_sk, which
// this doesn't read. A packet freed as consumed fires consume_skb instead.
SEC("tp_btf/kfree_skb")
int obi_connevents_tp_kfree_skb(const u64 *ctx) {
    const struct sk_buff *const skb = (const struct sk_buff *)ctx[0];
    const u32 reason = (u32)ctx[2];

    conn_drop_key_t key;
    __builtin_memset(&key, 0, sizeof(key));
    if (!read_drop_ends(skb, &key)) {
        return 0;
    }
    key.reason = reason;

    count_drop(&key);
    return 0;
}
