// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

// lookup_conn_initiator() (netolly/flows_common.h) removes the conn_initiators
// entry of a UDP flow that went udp_flow_idle_ns without packets, and records
// when a connection was last seen.
//
// Run from repo root:
//   make -C bpf/tests test_conn_initiator_idle && bpf/tests/test_conn_initiator_idle

#include <stdbool.h>
#include <stdio.h>

#include <bpfcore/vmlinux.h>
#include <bpfcore/bpf_helpers.h>

// The flows_common.h constants are volatile const, set from userspace at load
// time. Turning the definition into a pointer lets the tests set it.
#define udp_flow_idle_ns (*test_udp_flow_idle_ns)

static u32 test_deletes;

static long test_map_delete(void *map, const void *key) {
    test_deletes++;
    return 0;
}

#define bpf_map_delete_elem test_map_delete

// the pointer trick above turns the constant's zero initializer into a null pointer
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wnon-literal-null-conversion"
#include <netolly/flows_common.h>
#pragma clang diagnostic pop

#undef bpf_map_delete_elem

static conn_initiator test_entry;
static bool test_has_entry;

static void *test_map_lookup(void *map, const void *key) {
    if (map != &conn_initiators || !test_has_entry) {
        return NULL;
    }
    return &test_entry;
}

static const u64 k_test_idle = 120000000000ULL;
static const u64 k_test_last_seen = 1000000000000ULL;

static u64 test_idle_value;
static const conn_initiator_key test_key;

static int failures = 0;

static void check(const char *name, bool ok) {
    if (!ok) {
        fprintf(stderr, "FAIL: %s\n", name);
        failures++;
    }
}

static void test_reset(const u8 expires_when_idle) {
    test_idle_value = k_test_idle;
    test_entry = (conn_initiator){
        .last_seen_ns = k_test_last_seen,
        .index = INITIATOR_HIGH,
        .expires_when_idle = expires_when_idle,
    };
    test_has_entry = true;
    test_deletes = 0;
}

static u8 test_lookup_at(const u64 now, const u8 transport_protocol) {
    const flow_id id = {.transport_protocol = transport_protocol};
    bpf_ktime_ns_value = now;
    return lookup_conn_initiator(&id, &test_key);
}

static void test_missing_entry_is_unknown(void) {
    test_reset(true);
    test_has_entry = false;

    check("a connection without an entry is unknown",
          test_lookup_at(k_test_last_seen, IPPROTO_UDP) == INITIATOR_UNKNOWN);
}

static void test_udp_flow_within_the_idle_time_keeps_its_entry(void) {
    test_reset(true);

    const u64 now = k_test_last_seen + k_test_idle - 1;
    check("a UDP flow seen within the idle time keeps its initiator",
          test_lookup_at(now, IPPROTO_UDP) == INITIATOR_HIGH);
    check("its last-seen time moves on", test_entry.last_seen_ns == now);
    check("its entry is kept", test_deletes == 0);
}

static void test_udp_flow_idle_for_the_idle_time_has_ended(void) {
    test_reset(true);

    check("a UDP flow idle for the idle time has ended",
          test_lookup_at(k_test_last_seen + k_test_idle, IPPROTO_UDP) == INITIATOR_UNKNOWN);
    check("its entry is deleted", test_deletes == 1);
}

// Another CPU saw the flow, and recorded so, after this CPU read the time.
static void test_udp_flow_seen_by_another_cpu_after_now_keeps_its_entry(void) {
    test_reset(true);

    check("a UDP flow another CPU saw after now keeps its initiator",
          test_lookup_at(k_test_last_seen - 1, IPPROTO_UDP) == INITIATOR_HIGH);
    check("its entry is kept", test_deletes == 0);
}

static void test_tcp_connection_never_idles_out(void) {
    test_reset(false);

    check("a TCP connection keeps its initiator however long it idles",
          test_lookup_at(k_test_last_seen + 10 * k_test_idle, IPPROTO_TCP) == INITIATOR_HIGH);
    check("its entry is kept", test_deletes == 0);
}

// A version 2 file has no protocols, so its entries are restored as expiring
static void test_restored_entry_stops_expiring_once_tcp_sees_it(void) {
    test_reset(true);

    check("a restored entry seen by TCP keeps its initiator",
          test_lookup_at(k_test_last_seen + 1, IPPROTO_TCP) == INITIATOR_HIGH);
    check("it no longer expires when idle", !test_entry.expires_when_idle);
}

int main(void) {
    test_udp_flow_idle_ns = &test_idle_value;
    bpf_map_lookup_elem_hook = test_map_lookup;

    test_missing_entry_is_unknown();
    test_udp_flow_within_the_idle_time_keeps_its_entry();
    test_udp_flow_idle_for_the_idle_time_has_ended();
    test_udp_flow_seen_by_another_cpu_after_now_keeps_its_entry();
    test_tcp_connection_never_idles_out();
    test_restored_entry_stops_expiring_once_tcp_sees_it();

    if (failures) {
        fprintf(stderr, "%d failure(s)\n", failures);
        return 1;
    }
    printf("PASS: lookup_conn_initiator\n");
    return 0;
}
