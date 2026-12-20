// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

#pragma once

#include <bpfcore/vmlinux.h>
#include <bpfcore/bpf_helpers.h>
#include <bpfcore/bpf_endian.h>

#include <common/pin_internal.h>
#include <common/protocol_defs.h>

#include <netolly/flow.h>

#define DISCARD 1
#define SUBMIT 0

// according to field 61 in https://www.iana.org/assignments/ipfix/ipfix.xhtml
#define INGRESS 0
#define EGRESS 1
#define UNKNOWN 255

// Flags according to RFC 9293 & https://www.iana.org/assignments/ipfix/ipfix.xhtml
#define FIN_FLAG 0x01
#define SYN_FLAG 0x02
#define RST_FLAG 0x04
#define PSH_FLAG 0x08
#define ACK_FLAG 0x10
#define URG_FLAG 0x20
#define ECE_FLAG 0x40
#define CWR_FLAG 0x80
// Custom flags exported
#define SYN_ACK_FLAG 0x100
#define FIN_ACK_FLAG 0x200
#define RST_ACK_FLAG 0x400

// In conn_initiator_key, which sorted ip:port initiated the connection
#define INITIATOR_LOW 1
#define INITIATOR_HIGH 2

// In flow_metrics, who initiated the connection
#define INITIATOR_SRC 1
#define INITIATOR_DST 2

#define INITIATOR_UNKNOWN 0

// In flow_metrics, the bits of server_ends
enum { SERVER_END_SRC = 1 << 0, SERVER_END_DST = 1 << 1 };

// Common Ringbuffer as a conduit for ingress/egress flows to userspace
struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 1 << 24);
} direct_flows SEC(".maps");

// Key: the flow identifier. Value: the flow metrics for that identifier.
// The userspace will aggregate them into a single flow.
struct {
    __uint(type, BPF_MAP_TYPE_LRU_PERCPU_HASH);
    __type(key, flow_id);
    __type(value, flow_metrics);
} aggregated_flows SEC(".maps");

typedef struct packet_count_t {
    u64 total;
    u64 ignored;
} packet_count;

// Accounts the proportion of packets not reaching the userspace due to an error
// in the allocation/update of direct_flows or aggregated_flows
struct {
    __uint(type, BPF_MAP_TYPE_PERCPU_ARRAY);
    __type(key, u32);
    __type(value, packet_count);
    __uint(max_entries, 1);
} flow_packet_stats SEC(".maps");

// Key: the flow identifier. Value: the flow direction.
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __type(key, flow_id);
    __type(value, u8);
} flow_directions SEC(".maps");

// To know who initiated each connection, we store the src/dst ip:ports but ordered
// by numeric value of the IP (and port as secondary criteria), so the key is consistent
// for either client and server flows.
typedef struct conn_initiator_key_t {
    struct in6_addr low_ip;
    struct in6_addr high_ip;
    u16 low_ip_port;
    u16 high_ip_port;
} __attribute__((packed)) conn_initiator_key;

// Sized for every connection open on a busy node, which the socket iterators
// seed, rather than for the flows of one aggregation period
enum { k_max_conn_initiators = 1 << 16 };

// A conn_initiators entry
typedef struct conn_initiator_t {
    // when a packet of the connection last looked the entry up
    u64 last_seen_ns;
    // INITIATOR_LOW or INITIATOR_HIGH
    u8 index;
    // whether the entry leaves once it goes udp_flow_idle_ns without packets.
    // A UDP flow's does, as UDP has no close. A TCP connection's leaves with
    // its FIN or RST.
    u8 expires_when_idle;
    u8 _pad[6];
} conn_initiator;

// Key: the flow identifier.
// Value: the connection's initiator.
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __type(key, conn_initiator_key);
    __type(value, conn_initiator);
    __uint(max_entries, k_max_conn_initiators);
    __uint(pinning, OBI_PIN_INTERNAL);
} conn_initiators SEC(".maps");

// Which end of an open TCP connection initiated it, from its sockets, and
// when the socket iterators last saw it established
typedef struct seeded_initiator_t {
    u64 seen_ns;
    // INITIATOR_LOW or INITIATOR_HIGH
    u8 initiator;
    u8 _pad[7];
} seeded_initiator;

// Key: an open TCP connection's ends.
// Value: its initiator, from the socket iterators.
//
// The iterators walk sockets in every network namespace, including those
// whose packets never cross the agent's interfaces as they are, such as a
// container's behind NAT, or loopback ones. Their close is never seen, so an
// entry moves to conn_initiators only with a packet of its connection. User
// space deletes the entries of connections a walk no longer finds open.
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __type(key, conn_initiator_key);
    __type(value, seeded_initiator);
    __uint(max_entries, k_max_conn_initiators);
    __uint(pinning, OBI_PIN_INTERNAL);
} seeded_initiators SEC(".maps");

// Key: a UDP flow first seen before udp_first_packet_after_ns, which was
// already running when the agent started.
// Value: when the flow was last seen.
//
// The flow's initiator stays unknown until it goes udp_flow_idle_ns without
// packets. It is kept out of conn_initiators, whose entries are saved, so that
// it can't outlive the flow and leave a later one unknown.
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __type(key, conn_initiator_key);
    __type(value, u64);
    // as many as conn_initiators held when it kept these flows too
    __uint(max_entries, k_max_conn_initiators);
    __uint(pinning, OBI_PIN_INTERNAL);
} udp_startup_flows SEC(".maps");

enum { k_max_udp_servers = 1 << 13 };

// An address and port that an unconnected UDP socket is bound to
typedef struct udp_server_key_t {
    struct in6_addr addr;
    u16 port;
    u8 _pad[2];
} udp_server_key;

// Key: a UDP server's address and port, written by user space.
// Value: unused.
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, udp_server_key);
    __type(value, u8);
    __uint(max_entries, k_max_udp_servers);
    __uint(pinning, OBI_PIN_INTERNAL);
} udp_servers SEC(".maps");

// A UDP flow's initiating end and the address it sent its first packet to
typedef struct udp_open_key_t {
    struct in6_addr initiator_ip;
    struct in6_addr remote_ip;
    u16 initiator_port;
    u8 _pad[2];
} udp_open_key;

// When a UDP flow's first packet was sent, and to which port
typedef struct udp_open_t {
    u64 sent_ns;
    u16 remote_port;
    u8 _pad[6];
} udp_open;

// Sized for the UDP flows a busy node opens within k_udp_reply_window_ns
enum { k_max_udp_opens = 1 << 13 };

// Key: the initiating end of a UDP flow its first packet directed, and the
// address it sent to.
// Value: that first packet.
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __type(key, udp_open_key);
    __type(value, udp_open);
    __uint(max_entries, k_max_udp_opens);
    __uint(pinning, OBI_PIN_INTERNAL);
} udp_opens SEC(".maps");

// How long after a socket sends a UDP flow's first packet to an address a new
// flow from that address to the socket counts as a reply. The reply comes one
// round trip after the send: wyze cameras answer from their session port 3 to
// 144 ms after the bridge's first packet to their discovery port. A longer
// window only adds time for an unrelated flow to the socket to be taken for
// one.
enum : u64 { k_udp_reply_window_ns = 1000000000ULL };

// A UDP socket that sent to a broadcast address, and the port it sent to
typedef struct udp_broadcast_key_t {
    struct in6_addr sender_ip;
    u16 sender_port;
    u16 port;
} udp_broadcast_key;

// When a UDP socket last sent to a broadcast address, and the IPv4 addresses
// that broadcast reached: those whose bits under mask equal subnet's. Both are
// in network byte order.
typedef struct udp_broadcast_t {
    u64 sent_ns;
    u32 subnet;
    u32 mask;
} udp_broadcast;

// Sized for the broadcasts the links of a busy node carry within
// k_udp_reply_window_ns
enum { k_max_udp_broadcasts = 1 << 10 };

// Key: a UDP socket that sent to a broadcast address, and the port it sent to.
// Value: its last such send.
struct {
    __uint(type, BPF_MAP_TYPE_LRU_HASH);
    __type(key, udp_broadcast_key);
    __type(value, udp_broadcast);
    __uint(max_entries, k_max_udp_broadcasts);
    __uint(pinning, OBI_PIN_INTERNAL);
} udp_broadcasts SEC(".maps");

enum : u32 { k_limited_broadcast = 0xffffffff };

// A subnet with a broadcast address has at least two host bits: /31 and /32
// have none (RFC 3021)
enum : u32 { k_min_broadcast_host_mask = 0x3 };

enum { k_max_local_addrs = 1 << 13 };

// Key: an address of a network namespace on this host, written by user space.
// Value: unused.
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __type(key, struct in6_addr);
    __type(value, u8);
    __uint(max_entries, k_max_local_addrs);
    __uint(pinning, OBI_PIN_INTERNAL);
} local_addrs SEC(".maps");

const u8 ip4in6[] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff};

// Constant definitions, to be overridden by the invoker
volatile const u32 sampling = 0;
volatile const u8 trace_messages = 0;

// Port guessing policy constants
enum { PORT_GUESSING_NONE = 0, PORT_GUESSING_ORDINAL = 1 };
volatile const u8 port_guessing = PORT_GUESSING_NONE;

// Monotonic time after which a new UDP flow's first packet names its
// initiator. Flows seen before then were already running when the agent
// started. Zero leaves UDP flows without an initiator.
volatile const u64 udp_first_packet_after_ns = 0;

// How long a UDP flow must go without packets to have ended, so that the next
// packet between its ends opens a new flow
volatile const u64 udp_flow_idle_ns = 0;

// we can safely assume that the passed address is IPv6 as long as we encode IPv4
// as IPv6 during the creation of the flow_id.
static inline s32 compare_ipv6(flow_id *fid) {
    for (int i = 0; i < 4; i++) {
        s32 diff = fid->src_ip.in6_u.u6_addr32[i] - fid->dst_ip.in6_u.u6_addr32[i];
        if (diff != 0) {
            return diff;
        }
    }
    return 0;
}

// creates a key that is consistent for both requests and responses, by
// ordering endpoints (ip:port) numerically into a lower and a higher endpoint.
// returns true if the lower address corresponds to the source address
// (false if the lower address corresponds to the destination address)
static inline u8 fill_conn_initiator_key(flow_id *id, conn_initiator_key *key) {
    s32 cmp = compare_ipv6(id);
    if (cmp < 0) {
        __builtin_memcpy(&key->low_ip, &id->src_ip, sizeof(struct in6_addr));
        key->low_ip_port = id->src_port;
        __builtin_memcpy(&key->high_ip, &id->dst_ip, sizeof(struct in6_addr));
        key->high_ip_port = id->dst_port;
        return 1;
    }
    // if the IPs are equal (cmp == 0) we will use the ports as secondary order criteria
    __builtin_memcpy(&key->high_ip, &id->src_ip, sizeof(struct in6_addr));
    __builtin_memcpy(&key->low_ip, &id->dst_ip, sizeof(struct in6_addr));
    if (cmp > 0 || id->src_port > id->dst_port) {
        key->high_ip_port = id->src_port;
        key->low_ip_port = id->dst_port;
        return 0;
    }
    key->low_ip_port = id->src_port;
    key->high_ip_port = id->dst_port;
    return 1;
}

static __always_inline bool tracks_udp_initiator(const flow_id *id) {
    return id->transport_protocol == IPPROTO_UDP && udp_first_packet_after_ns != 0;
}

static __always_inline bool is_udp_server(const struct in6_addr *addr, const u16 port) {
    udp_server_key key = {.port = port};
    __builtin_memcpy(&key.addr, addr, sizeof(key.addr));

    return bpf_map_lookup_elem(&udp_servers, &key) != NULL;
}

// Which ends of a UDP flow are servers on this host, as SERVER_END_* bits.
static __always_inline u8 udp_server_ends(const flow_id *id) {
    if (!tracks_udp_initiator(id)) {
        return 0;
    }

    u8 ends = 0;
    if (is_udp_server(&id->src_ip, id->src_port)) {
        ends |= SERVER_END_SRC;
    }
    if (is_udp_server(&id->dst_ip, id->dst_port)) {
        ends |= SERVER_END_DST;
    }
    return ends;
}

// udp_servers only knows this host's servers. A remote end on the server's own
// port may be serving that port too, as peers do (corosync, mDNS, NTP).
static __always_inline bool
may_be_peer(const struct in6_addr *addr, const u16 port, const u16 server_port) {
    return port == server_port && bpf_map_lookup_elem(&local_addrs, addr) == NULL;
}

// The end that isn't a UDP server initiated the flow. Returns INITIATOR_SRC,
// INITIATOR_DST, or INITIATOR_UNKNOWN when both ends are servers or the other
// end may be a peer.
static __always_inline u8 udp_server_initiator(const flow_id *id, const u8 server_ends) {
    switch (server_ends) {
    case SERVER_END_DST:
        return may_be_peer(&id->src_ip, id->src_port, id->dst_port) ? INITIATOR_UNKNOWN
                                                                    : INITIATOR_SRC;
    case SERVER_END_SRC:
        return may_be_peer(&id->dst_ip, id->dst_port, id->src_port) ? INITIATOR_UNKNOWN
                                                                    : INITIATOR_DST;
    default:
        return INITIATOR_UNKNOWN;
    }
}

// Whether the flow of key was already running when the agent started: it was
// first seen before udp_first_packet_after_ns, and hasn't gone udp_flow_idle_ns
// without packets since. The flow's lookups record when it was last seen. A
// lookup comes with the flow's first packet after each of the agent's reads of
// aggregated_flows, which come much more often than udp_flow_idle_ns.
static __always_inline bool udp_running_since_startup(const conn_initiator_key *key) {
    const u64 now = bpf_ktime_get_ns();
    if (now < udp_first_packet_after_ns) {
        bpf_map_update_elem(&udp_startup_flows, key, &now, BPF_ANY);
        return true;
    }

    u64 *last_seen = (u64 *)bpf_map_lookup_elem(&udp_startup_flows, key);
    if (last_seen == NULL) {
        return false;
    }
    // another CPU may have seen the flow after now was read
    const u64 seen = *last_seen;
    if (seen >= now || now - seen < udp_flow_idle_ns) {
        *last_seen = now;
        return true;
    }

    bpf_map_delete_elem(&udp_startup_flows, key);
    return false;
}

// UDP has no handshake, so the first packet's source initiated the flow, as
// conntrack assumes. A flow that was already running when the agent started
// stays INITIATOR_UNKNOWN.
static __always_inline u8 udp_first_packet_initiator(const conn_initiator_key *key,
                                                     const u8 low_is_src) {
    if (udp_running_since_startup(key)) {
        return INITIATOR_UNKNOWN;
    }
    return low_is_src ? INITIATOR_LOW : INITIATOR_HIGH;
}

// Records that the source of id initiated its flow with this packet. A
// same-port flow is left out: its ends may be peers on a port they serve,
// which a later flow from the remote end may have known in advance.
static __always_inline void record_udp_open(const flow_id *id) {
    if (id->src_port == id->dst_port) {
        return;
    }

    udp_open_key key = {.initiator_port = id->src_port};
    __builtin_memcpy(&key.initiator_ip, &id->src_ip, sizeof(key.initiator_ip));
    __builtin_memcpy(&key.remote_ip, &id->dst_ip, sizeof(key.remote_ip));

    const udp_open open = {.sent_ns = bpf_ktime_get_ns(), .remote_port = id->dst_port};
    bpf_map_update_elem(&udp_opens, &key, &open, BPF_ANY);
}

// Whether the destination of id initiated a UDP flow to another port of the
// source's address within k_udp_reply_window_ns. Only the remotes a socket on
// a port the kernel picked sends to know its port, so a new flow to it from
// one of them replies to that send: a client contacts a discovery port and is
// answered from another, as TFTP and P2P cameras do. A local server's port
// takes the server rule first, and same-port flows keep the first packet's. A
// flow the destination opened to the source's own port is this one, which its
// conn_initiators entry directs.
static __always_inline bool udp_replies_to_dst_open(const flow_id *id) {
    if (id->src_port == id->dst_port) {
        return false;
    }

    udp_open_key key = {.initiator_port = id->dst_port};
    __builtin_memcpy(&key.initiator_ip, &id->dst_ip, sizeof(key.initiator_ip));
    __builtin_memcpy(&key.remote_ip, &id->src_ip, sizeof(key.remote_ip));

    const udp_open *open = (const udp_open *)bpf_map_lookup_elem(&udp_opens, &key);
    if (open == NULL || open->remote_port == id->src_port) {
        return false;
    }

    return bpf_ktime_get_ns() - open->sent_ns <= k_udp_reply_window_ns;
}

// The IPv4 address in an IPv4-mapped IPv6 address, in network byte order
static __always_inline u32 ipv4_of(const struct in6_addr *addr) {
    return addr->in6_u.u6_addr32[3];
}

// The mask, in host byte order, of the addresses a broadcast to addr reaches,
// or false if addr is no subnet's broadcast address. A limited broadcast
// stays on the sender's link, whose subnet the agent can't see, so it reaches
// every address. A directed broadcast sets every host bit of its subnet, but
// the agent can't see the subnet's prefix length, so it reaches the largest
// subnet whose broadcast address addr can be: 10.1.2.255 reaches 10.1.2.0/24.
static __always_inline bool broadcast_reach_mask(const u32 addr, u32 *mask) {
    if (addr == k_limited_broadcast) {
        *mask = 0;
        return true;
    }

    // the run of set bits at the bottom of addr
    const u32 host_mask = (addr ^ (addr + 1)) >> 1;
    if (host_mask < k_min_broadcast_host_mask) {
        return false;
    }

    *mask = ~host_mask;
    return true;
}

// Records that the source of id sent to the broadcast address that is its
// destination, which the caller saw in the frame's Ethernet broadcast
// destination. A same-port flow is left out, as record_udp_open does.
static __always_inline void record_udp_broadcast(const flow_id *id) {
    if (id->transport_protocol != IPPROTO_UDP || id->eth_protocol != ETH_P_IP ||
        id->src_port == id->dst_port) {
        return;
    }

    const u32 broadcast_addr = ipv4_of(&id->dst_ip);
    u32 mask;
    if (!broadcast_reach_mask(bpf_ntohl(broadcast_addr), &mask)) {
        return;
    }

    udp_broadcast_key key = {.sender_port = id->src_port, .port = id->dst_port};
    __builtin_memcpy(&key.sender_ip, &id->src_ip, sizeof(key.sender_ip));

    const u32 mask_be = bpf_htonl(mask);
    const udp_broadcast broadcast = {
        .sent_ns = bpf_ktime_get_ns(),
        .subnet = broadcast_addr & mask_be,
        .mask = mask_be,
    };
    bpf_map_update_elem(&udp_broadcasts, &key, &broadcast, BPF_ANY);
}

// Whether the destination of id sent a broadcast that reached the source to
// the source's port within k_udp_reply_window_ns. Only the hosts a broadcast
// reaches learn its sender's port from it, so a new flow from one of them, from
// the port the broadcast went to, answers it: a discovery client broadcasts
// and each device answers unicast, as Kasa plugs do. A local server's port
// takes the server rule first, and same-port flows keep the first packet's.
static __always_inline bool udp_replies_to_dst_broadcast(const flow_id *id) {
    if (id->eth_protocol != ETH_P_IP || id->src_port == id->dst_port) {
        return false;
    }

    udp_broadcast_key key = {.sender_port = id->dst_port, .port = id->src_port};
    __builtin_memcpy(&key.sender_ip, &id->dst_ip, sizeof(key.sender_ip));

    const udp_broadcast *broadcast =
        (const udp_broadcast *)bpf_map_lookup_elem(&udp_broadcasts, &key);
    if (broadcast == NULL || (ipv4_of(&id->src_ip) & broadcast->mask) != broadcast->subnet) {
        return false;
    }

    return bpf_ktime_get_ns() - broadcast->sent_ns <= k_udp_reply_window_ns;
}

// The index of the end that initiated a TCP connection, from a packet of its
// opening handshake, or INITIATOR_UNKNOWN for any other packet.
static __always_inline u8 handshake_initiator(const u16 flags, const u8 low_is_src) {
    // SYN and ACK is sent from the server to the client
    // The initiator is the destination address
    if ((flags & (SYN_FLAG | ACK_FLAG)) == (SYN_FLAG | ACK_FLAG)) {
        return low_is_src ? INITIATOR_HIGH : INITIATOR_LOW;
    }
    // SYN is sent from the client to the server.
    // The initiator is the source address
    if (flags & SYN_FLAG) {
        return low_is_src ? INITIATOR_LOW : INITIATOR_HIGH;
    }
    return INITIATOR_UNKNOWN;
}

// Records index as the initiator of the connection of key, named now by a
// packet of transport_protocol. update_flags are bpf_map_update_elem's.
static __always_inline void put_conn_initiator(const conn_initiator_key *key,
                                               const u8 index,
                                               const u8 transport_protocol,
                                               const u64 update_flags) {
    const conn_initiator initiator = {
        .last_seen_ns = bpf_ktime_get_ns(),
        .index = index,
        .expires_when_idle = transport_protocol == IPPROTO_UDP,
    };
    bpf_map_update_elem(&conn_initiators, key, &initiator, update_flags);
}

// The initiator index of the connection of key, or INITIATOR_UNKNOWN if
// conn_initiators has none. A UDP flow that went udp_flow_idle_ns without
// packets has ended, so its entry is removed. The lookup records when the
// connection was last seen, and whether it expires by the protocol of id. A
// lookup comes with the connection's first packet after each of the agent's
// reads of aggregated_flows, which come much more often than udp_flow_idle_ns.
static __always_inline u8 lookup_conn_initiator(const flow_id *id, const conn_initiator_key *key) {
    conn_initiator *initiator = (conn_initiator *)bpf_map_lookup_elem(&conn_initiators, key);
    if (initiator == NULL) {
        return INITIATOR_UNKNOWN;
    }

    // Another CPU may have seen the connection after now
    const u64 now = bpf_ktime_get_ns();
    if (initiator->expires_when_idle && now >= initiator->last_seen_ns + udp_flow_idle_ns) {
        bpf_map_delete_elem(&conn_initiators, key);
        return INITIATOR_UNKNOWN;
    }

    initiator->last_seen_ns = now;
    // An entry restored from a file without protocols stops expiring once
    // its TCP connection is seen
    initiator->expires_when_idle = id->transport_protocol == IPPROTO_UDP;

    return initiator->index;
}

// The initiator the socket iterators found for an open TCP connection, which
// this packet shows crosses the agent's interfaces as it is. Its entry moves
// to conn_initiators, where its FIN or RST will delete it.
static __always_inline u8 seeded_conn_initiator(const conn_initiator_key *key) {
    const seeded_initiator *seeded =
        (const seeded_initiator *)bpf_map_lookup_elem(&seeded_initiators, key);
    if (seeded == NULL) {
        return INITIATOR_UNKNOWN;
    }

    const u8 initiator_index = seeded->initiator;
    put_conn_initiator(key, initiator_index, IPPROTO_TCP, BPF_NOEXIST);
    return initiator_index;
}

// returns INITIATOR_SRC or INITIATOR_DST, but might return INITIATOR_UNKNOWN
// if the connection initiator couldn't be found. The user-space OBI pipeline
// will handle this last case heuristically. server_ends comes from
// udp_server_ends: a UDP flow with a server end takes its initiator from the
// servers alone, so peers stay INITIATOR_UNKNOWN.
static inline u8 get_connection_initiator(flow_id *id, u16 flags, const u8 server_ends) {
    if (server_ends != 0) {
        return udp_server_initiator(id, server_ends);
    }

    conn_initiator_key initiator_key;
    // from the initiator_key with sorted ip/ports, know the index of the
    // endpoint that that initiated the connection, which might be the low or the high address
    const u8 low_is_src = fill_conn_initiator_key(id, &initiator_key);
    u8 initiator_index = handshake_initiator(flags, low_is_src);
    if (initiator_index != INITIATOR_UNKNOWN) {
        // A handshake opens a new connection, so it replaces the entry of an
        // earlier one on the same ends whose close wasn't seen, such as one
        // that closed while the agent was restarting
        put_conn_initiator(&initiator_key, initiator_index, id->transport_protocol, BPF_ANY);
    } else if (tracks_udp_initiator(id) &&
               (udp_replies_to_dst_open(id) || udp_replies_to_dst_broadcast(id))) {
        // The reply replaces an entry its first packet made under an agent
        // that didn't know this rule, such as a restored one
        initiator_index = low_is_src ? INITIATOR_HIGH : INITIATOR_LOW;
        put_conn_initiator(&initiator_key, initiator_index, id->transport_protocol, BPF_ANY);
    } else {
        initiator_index = lookup_conn_initiator(id, &initiator_key);
        if (initiator_index == INITIATOR_UNKNOWN && id->transport_protocol == IPPROTO_TCP) {
            initiator_index = seeded_conn_initiator(&initiator_key);
        } else if (initiator_index == INITIATOR_UNKNOWN && tracks_udp_initiator(id)) {
            initiator_index = udp_first_packet_initiator(&initiator_key, low_is_src);
            if (initiator_index != INITIATOR_UNKNOWN) {
                put_conn_initiator(
                    &initiator_key, initiator_index, id->transport_protocol, BPF_NOEXIST);
                record_udp_open(id);
            }
        }
    }

    u8 flow_initiator = INITIATOR_UNKNOWN;
    // at this point, we should know the index of the endpoint that initiated the connection.
    // Then we accordingly set whether the initiator is the source or the destination address.
    // If not, we forward the unknown status and the userspace will take
    // heuristic actions to guess who is
    switch (initiator_index) {
    case INITIATOR_LOW:
        if (low_is_src) {
            flow_initiator = INITIATOR_SRC;
        } else {
            flow_initiator = INITIATOR_DST;
        }
        break;
    case INITIATOR_HIGH:
        if (low_is_src) {
            flow_initiator = INITIATOR_DST;
        } else {
            flow_initiator = INITIATOR_SRC;
        }
        break;
    default:
        break;
    }

    return flow_initiator;
}

// Removes the conn_initiators and seeded_initiators entries of a TCP
// connection that a packet with flags closes, so that its last packets don't
// move it back. Every packet must be checked, not only the first of its flow
// in an aggregation period, as a short connection closes in the period it
// opened in.
static __always_inline void forget_closed_conn_initiator(flow_id *id, const u16 flags) {
    if (!(flags & (FIN_FLAG | RST_FLAG | FIN_ACK_FLAG | RST_ACK_FLAG))) {
        return;
    }

    conn_initiator_key initiator_key;
    fill_conn_initiator_key(id, &initiator_key);
    bpf_map_delete_elem(&conn_initiators, &initiator_key);
    bpf_map_delete_elem(&seeded_initiators, &initiator_key);
}
