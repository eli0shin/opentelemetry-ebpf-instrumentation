// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build obi_bpf_ignore

#pragma once

#include <bpfcore/vmlinux.h>

#include <common/connection_info.h>

// The Go constants in pkg/internal/connevents/ebpf are derived from these enums.

enum conn_role : u8 {
    conn_role_client = 1,
    conn_role_server = 2,
};

// How the role was decided: the agent saw the handshake, or the connection was
// open when the agent started and the listener rule decided it.
enum conn_role_source : u8 {
    conn_role_source_handshake = 1,
    conn_role_source_listener = 2,
};

enum conn_close_reason : u8 {
    conn_close_reason_normal = 1,
    conn_close_reason_reset = 2,
    conn_close_reason_timed_out = 3,
    conn_close_reason_other = 4,
};

// Why a connect attempt never established: statsolly's classes of sk_err.
enum conn_failure_reason : u8 {
    conn_failure_reason_refused = 1,
    conn_failure_reason_timed_out = 2,
    conn_failure_reason_reset = 3,
    conn_failure_reason_host_unreachable = 4,
    conn_failure_reason_net_unreachable = 5,
    conn_failure_reason_other = 6,
};

// The kinds of sample in the events ring buffer. One ring buffer keeps a
// connection's ClientHello ahead of its close.
enum conn_event_type : u8 {
    conn_event_closed = 1,
    conn_event_client_hello = 2,
    conn_event_listener = 3,
};

enum listener_state : u8 {
    listener_state_listening = 1,
    listener_state_stopped = 2,
};

// How much of a client's first send is captured. The server name sits near the
// start of a ClientHello.
enum { k_client_hello_capture_len = 512 };

// The process that opened or accepted the socket, or that held it when the
// agent started. pid 0 means no owner is known.
typedef struct conn_owner {
    u64 cgroup_id;
    u32 pid;
    unsigned char comm[sizeof(((struct task_struct *)0)->comm)];
    u8 _pad[4];
} conn_owner_t;

// Per-socket storage for every connection the agent reports.
typedef struct conn_state {
    // bpf_ktime_get_ns() at the handshake; 0 for a connection open at startup
    u64 opened_ns;
    conn_owner_t owner;
    u8 role;        // enum conn_role; 0 while a connect() is in progress
    u8 role_source; // enum conn_role_source
    u8 _pad[6];
} conn_state_t;

// One connection, as the storage iterator writes it at each checkpoint and as
// the close handler sends it when the socket closes. A connect attempt that
// never established is sent with only its ends, netns, role, failure_reason,
// owner and retransmits, which count its handshake's retries.
typedef struct conn_record {
    u64 id; // the socket cookie
    u64 opened_ns;
    u64 closed_ns; // 0 at a checkpoint
    u64 bytes_acked;
    u64 bytes_received;
    // The socket's TCP health, as tcp_info reports it. The RTTs are in
    // microseconds; the counters count since the socket opened.
    u64 retransmitted_bytes;
    u32 rtt_us;
    u32 rtt_var_us;
    u32 rtt_min_us;
    u32 retransmits;
    u32 rtos;
    u32 drops;              // segments the socket dropped on receive
    connection_info_t conn; // s_* is the local end, d_* the remote one
    u32 netns;
    u8 role;
    u8 role_source;
    u8 close_reason;   // enum conn_close_reason, 0 at a checkpoint
    u8 failure_reason; // enum conn_failure_reason, 0 unless the connect attempt failed
    u8 _pad[4];
    conn_owner_t owner;
} conn_record_t;

// A connection that closed, or a connect attempt that failed, as the
// tracepoint sends it.
typedef struct conn_closed_event {
    u8 type; // conn_event_closed
    u8 _pad[7];
    conn_record_t rec;
} conn_closed_event_t;

// A listening TCP socket, as the startup walk writes it and as the tracepoint
// sends it when the socket starts or stops listening. A stopped listener has
// only its id, state and time: user space knows the rest from its start.
typedef struct conn_listener {
    u64 id;                  // the socket cookie
    u64 time_ns;             // bpf_ktime_get_ns() at the change; 0 from the startup walk
    u8 addr[IP_V6_ADDR_LEN]; // the bound address, IPv4-mapped for IPv4
    u32 netns;
    u16 port;
    u8 state; // enum listener_state
    u8 _pad[1];
    conn_owner_t owner;
} conn_listener_t;

typedef struct conn_listener_event {
    u8 type; // conn_event_listener
    u8 _pad[7];
    conn_listener_t listener;
} conn_listener_event_t;

// The packets the kernel dropped, counted in the drops hash by reason, IP
// protocol and the two ends as the packet traveled.
typedef struct conn_drop_key {
    u8 src[IP_V6_ADDR_LEN]; // IPv4-mapped for IPv4
    u8 dst[IP_V6_ADDR_LEN];
    u32 reason;  // enum skb_drop_reason, as the running kernel numbers it
    u8 protocol; // the IP protocol, or the IPv6 header's next header
    u8 _pad[3];
} conn_drop_key_t;

// The start of a client socket's first send, when it is a TLS ClientHello.
typedef struct conn_client_hello_event {
    u8 type; // conn_event_client_hello
    u8 _pad[5];
    u16 len; // the bytes of data captured
    u64 id;  // the socket cookie
    unsigned char data[k_client_hello_capture_len];
} conn_client_hello_event_t;
