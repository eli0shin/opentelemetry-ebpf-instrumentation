// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

// udp_running_since_startup() (netolly/flows_common.h) keeps a UDP flow first
// seen in the agent's startup window unknown until it goes udp_flow_idle_ns
// without packets. Every CPU that sees the flow shares its last-seen time.
//
// Run from repo root:
//   make -C bpf/tests test_udp_startup_flows && bpf/tests/test_udp_startup_flows

#include <stdbool.h>
#include <stdio.h>

#include <bpfcore/vmlinux.h>
#include <bpfcore/bpf_helpers.h>

// The flows_common.h constants are volatile const, set from userspace at load
// time. Turning each definition into a pointer lets the tests set them.
#define udp_first_packet_after_ns (*test_udp_first_packet_after_ns)
#define udp_flow_idle_ns (*test_udp_flow_idle_ns)

static bool test_has_entry;
static u64 test_last_seen;
static u32 test_deletes;

static long test_map_update(void *map, const void *key, const void *val, unsigned long long flags) {
    test_has_entry = true;
    test_last_seen = *(const u64 *)val;
    return 0;
}

static long test_map_delete(void *map, const void *key) {
    test_has_entry = false;
    test_deletes++;
    return 0;
}

#define bpf_map_update_elem test_map_update
#define bpf_map_delete_elem test_map_delete

// the pointer trick above turns the constants' zero initializers into null pointers
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wnon-literal-null-conversion"
#include <netolly/flows_common.h>
#pragma clang diagnostic pop

#undef bpf_map_update_elem
#undef bpf_map_delete_elem

static void *test_map_lookup(void *map, const void *key) {
    if (map != &udp_startup_flows || !test_has_entry) {
        return NULL;
    }
    return &test_last_seen;
}

static const u64 k_test_window_end = 120000000000ULL;
static const u64 k_test_idle = 120000000000ULL;

static u64 test_window_end_value;
static u64 test_idle_value;
static const conn_initiator_key test_key;

static int failures = 0;

static void check(const char *name, bool ok) {
    if (!ok) {
        fprintf(stderr, "FAIL: %s\n", name);
        failures++;
    }
}

static void test_reset(void) {
    test_window_end_value = k_test_window_end;
    test_idle_value = k_test_idle;
    test_has_entry = false;
    test_last_seen = 0;
    test_deletes = 0;
}

static bool test_running_at(u64 now) {
    bpf_ktime_ns_value = now;
    return udp_running_since_startup(&test_key);
}

static void test_flow_seen_in_the_window_is_running(void) {
    test_reset();

    check("a flow seen in the window was running", test_running_at(k_test_window_end - 1));
    check("its last-seen time is recorded",
          test_has_entry && test_last_seen == k_test_window_end - 1);
}

static void test_flow_first_seen_after_the_window_is_new(void) {
    test_reset();

    check("a flow first seen after the window is new", !test_running_at(k_test_window_end));
    check("nothing is recorded for it", !test_has_entry);
}

static void test_flow_seen_within_the_idle_time_keeps_running(void) {
    test_reset();
    test_running_at(k_test_window_end - 1);

    const u64 now = k_test_window_end - 1 + k_test_idle - 1;
    check("a flow seen again within the idle time keeps running", test_running_at(now));
    check("its last-seen time moves on", test_last_seen == now);
}

static void test_flow_idle_for_the_idle_time_has_ended(void) {
    test_reset();
    test_running_at(k_test_window_end - 1);

    check("a flow idle for the idle time has ended",
          !test_running_at(k_test_window_end - 1 + k_test_idle));
    check("its entry is deleted", !test_has_entry && test_deletes == 1);
}

// Another CPU saw the flow, and recorded so, after this CPU read the time.
static void test_flow_seen_by_another_cpu_after_now_keeps_running(void) {
    test_reset();
    test_running_at(k_test_window_end - 1);

    const u64 now = k_test_window_end + k_test_idle;
    test_last_seen = now + 1;

    check("a flow another CPU saw after now keeps running", test_running_at(now));
    check("its entry is kept", test_has_entry && test_deletes == 0);
}

int main(void) {
    test_udp_first_packet_after_ns = &test_window_end_value;
    test_udp_flow_idle_ns = &test_idle_value;
    bpf_map_lookup_elem_hook = test_map_lookup;

    test_flow_seen_in_the_window_is_running();
    test_flow_first_seen_after_the_window_is_new();
    test_flow_seen_within_the_idle_time_keeps_running();
    test_flow_idle_for_the_idle_time_has_ended();
    test_flow_seen_by_another_cpu_after_now_keeps_running();

    if (failures) {
        fprintf(stderr, "%d failure(s)\n", failures);
        return 1;
    }
    printf("PASS: udp_running_since_startup\n");
    return 0;
}
