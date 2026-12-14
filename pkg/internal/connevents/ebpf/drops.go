// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package ebpf // import "go.opentelemetry.io/obi/pkg/internal/connevents/ebpf"

import (
	"errors"
	"fmt"
	"strings"

	"github.com/cilium/ebpf/btf"
	"golang.org/x/sys/unix"
)

const (
	dropReasonPrefix = "SKB_DROP_REASON_"

	// A drop reason's top 16 bits name a subsystem, whose own enum the
	// kernel's BTF may not carry: SKB_DROP_REASON_SUBSYS_SHIFT and
	// SKB_DROP_REASON_SUBSYS_MASK in include/net/dropreason.h.
	dropReasonSubsysShift = 16
	dropReasonCodeMask    = 1<<dropReasonSubsysShift - 1
)

// dropReasonNames names the values of the running kernel's enum
// skb_drop_reason, whose numbers differ by kernel.
type dropReasonNames map[uint32]string

// kernelDropReasons reads the drop reasons from the running kernel's BTF. It
// fails when the kernel's kfree_skb tracepoint passes no reason.
func kernelDropReasons() (dropReasonNames, error) {
	spec, err := btf.LoadKernelSpec()
	if err != nil {
		return nil, fmt.Errorf("loading the kernel's BTF: %w", err)
	}

	var tracepoint *btf.Typedef
	if err := spec.TypeByName("btf_trace_kfree_skb", &tracepoint); err != nil {
		return nil, fmt.Errorf("finding the kfree_skb tracepoint: %w", err)
	}
	if !tracepointPassesReason(tracepoint) {
		return nil, errors.New("the kfree_skb tracepoint passes no drop reason")
	}

	var reasons *btf.Enum
	if err := spec.TypeByName("skb_drop_reason", &reasons); err != nil {
		return nil, fmt.Errorf("finding enum skb_drop_reason: %w", err)
	}
	return newDropReasonNames(reasons), nil
}

// tracepointPassesReason reads a tracepoint's btf_trace_ typedef, a pointer to
// a function whose first parameter is the tracepoint's data and the rest its
// arguments. kfree_skb's third argument is the reason.
func tracepointPassesReason(tracepoint *btf.Typedef) bool {
	const reasonParam = 3

	ptr, ok := btf.UnderlyingType(tracepoint.Type).(*btf.Pointer)
	if !ok {
		return false
	}
	proto, ok := btf.UnderlyingType(ptr.Target).(*btf.FuncProto)
	if !ok || len(proto.Params) <= reasonParam {
		return false
	}
	reason, ok := btf.UnderlyingType(proto.Params[reasonParam].Type).(*btf.Enum)
	return ok && reason.Name == "skb_drop_reason"
}

// newDropReasonNames names each value lowercased without its
// SKB_DROP_REASON_ prefix, such as tcp_old_sequence. Where two names share a
// value, the first is kept.
func newDropReasonNames(reasons *btf.Enum) dropReasonNames {
	names := make(dropReasonNames, len(reasons.Values))
	for _, v := range reasons.Values {
		value := uint32(v.Value)
		if _, ok := names[value]; ok {
			continue
		}
		names[value] = strings.ToLower(strings.TrimPrefix(v.Name, dropReasonPrefix))
	}
	return names
}

// name names a reason with subsystem bits subsys_<n>_<code>, and a reason the
// kernel's enum doesn't name unknown_<n>.
func (n dropReasonNames) name(reason uint32) string {
	if subsys := reason >> dropReasonSubsysShift; subsys != 0 {
		return fmt.Sprintf("subsys_%d_%d", subsys, reason&dropReasonCodeMask)
	}
	if name, ok := n[reason]; ok {
		return name
	}
	return fmt.Sprintf("unknown_%d", reason)
}

// transport names a dropped packet's IP protocol.
func transport(protocol uint8) string {
	switch protocol {
	case unix.IPPROTO_TCP:
		return "tcp"
	case unix.IPPROTO_UDP:
		return "udp"
	case unix.IPPROTO_ICMP, unix.IPPROTO_ICMPV6:
		return "icmp"
	default:
		return "other"
	}
}
