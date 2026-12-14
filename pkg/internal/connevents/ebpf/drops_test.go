// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package ebpf

import (
	"testing"

	"github.com/cilium/ebpf/btf"
	"github.com/stretchr/testify/assert"
)

func TestDropReasonsAreNamedAsTheKernelNumbersThem(t *testing.T) {
	names := newDropReasonNames(&btf.Enum{Name: "skb_drop_reason", Values: []btf.EnumValue{
		{Name: "SKB_NOT_DROPPED_YET", Value: 0},
		{Name: "SKB_CONSUMED", Value: 1},
		{Name: "SKB_DROP_REASON_NOT_SPECIFIED", Value: 2},
		{Name: "SKB_DROP_REASON_TCP_OLD_SEQUENCE", Value: 107},
		{Name: "SKB_DROP_REASON_PACKET_SOCK_ERROR", Value: 108},
		{Name: "SKB_DROP_REASON_MAX", Value: 108},
		{Name: "SKB_DROP_REASON_SUBSYS_MASK", Value: 0xffff0000},
	}})

	for reason, want := range map[uint32]string{
		2:          "not_specified",
		107:        "tcp_old_sequence",
		108:        "packet_sock_error",
		0:          "skb_not_dropped_yet",
		200:        "unknown_200",
		0x00020005: "subsys_2_5",
		0xffff0000: "subsys_65535_0",
	} {
		assert.Equal(t, want, names.name(reason), "reason %#x", reason)
	}
}

func TestDropTransportsAreNamedByIPProtocol(t *testing.T) {
	for protocol, want := range map[uint8]string{
		6:   "tcp",
		17:  "udp",
		1:   "icmp",
		58:  "icmp",
		132: "other",
		0:   "other",
	} {
		assert.Equal(t, want, transport(protocol), "protocol %d", protocol)
	}
}

func kfreeSkbTracepoint(args ...btf.Type) *btf.Typedef {
	params := []btf.FuncParam{{Name: "__data", Type: &btf.Pointer{Target: &btf.Void{}}}}
	for _, a := range args {
		params = append(params, btf.FuncParam{Type: a})
	}
	return &btf.Typedef{
		Name: "btf_trace_kfree_skb",
		Type: &btf.Pointer{Target: &btf.FuncProto{Return: &btf.Void{}, Params: params}},
	}
}

func TestOnlyATracepointThatPassesAReasonCountsDrops(t *testing.T) {
	skb := &btf.Pointer{Target: &btf.Struct{Name: "sk_buff"}}
	location := &btf.Pointer{Target: &btf.Void{}}
	reason := &btf.Enum{Name: "skb_drop_reason", Size: 4}
	rxSk := &btf.Pointer{Target: &btf.Struct{Name: "sock"}}

	assert.True(t, tracepointPassesReason(kfreeSkbTracepoint(skb, location, reason)), "6.8")
	assert.True(t, tracepointPassesReason(kfreeSkbTracepoint(skb, location, reason, rxSk)), "6.12 and later")
	assert.False(t, tracepointPassesReason(kfreeSkbTracepoint(skb, location)), "before 5.17")
	assert.False(t, tracepointPassesReason(kfreeSkbTracepoint(skb, location, &btf.Int{Name: "int", Size: 4})),
		"a third argument that isn't a drop reason")
}
