// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package flow // import "go.opentelemetry.io/obi/pkg/internal/netolly/flow"

import (
	"context"
	"log/slog"
	"net/netip"
	"time"

	"go.opentelemetry.io/obi/pkg/internal/netolly/ebpf"
	"go.opentelemetry.io/obi/pkg/pipe/msg"
	"go.opentelemetry.io/obi/pkg/pipe/swarm"
)

// natRefreshInterval is the least time between two conntrack reads. The map
// tracer sends a batch each eviction period, but the ring buffer tracer sends
// one record at a time.
const natRefreshInterval = time.Second

func natLog() *slog.Logger {
	return slog.With("component", "flow/NATResolver")
}

// NATTuple is one direction of a connection: its transport protocol and ends.
// Addresses are in their 16-byte form, IPv4 ones IPv4-mapped, as in flows.
type NATTuple struct {
	Protocol uint8
	Src      netip.AddrPort
	Dst      netip.AddrPort
}

func (t NATTuple) reverse() NATTuple {
	return NATTuple{Protocol: t.Protocol, Src: t.Dst, Dst: t.Src}
}

// NATEntry is a conntrack entry whose reply tuple isn't the reverse of its
// original one: the kernel rewrote an address or port.
type NATEntry struct {
	Original NATTuple
	Reply    NATTuple
}

// ReadNATFunc reads the NAT'd entries of the kernel's connection tracking.
type ReadNATFunc func() ([]NATEntry, error)

// natFlow is what a flow seen on the wire resolves to: its connection's true
// ends in the flow's own direction, and which of them initiated it.
type natFlow struct {
	ends      NATTuple
	initiator uint8
}

// natTable maps each tuple a NAT'd connection shows on the wire to its true
// ends.
type natTable map[NATTuple]natFlow

// A NAT'd connection from A to B, which the kernel sends to C and makes come
// from D, has the original tuple A→B and the reply tuple C→D. Its true ends
// are A, which initiated it, and C, which serves it. Its packets show A→B
// before NAT, A→C between DNAT and SNAT, and D→C after NAT, and the reverse
// of each for replies.
func newNATTable(entries []NATEntry) natTable {
	table := natTable{}
	for _, entry := range entries {
		request := NATTuple{Protocol: entry.Original.Protocol, Src: entry.Original.Src, Dst: entry.Reply.Src}
		response := request.reverse()

		for _, wire := range []NATTuple{entry.Original, request, entry.Reply.reverse()} {
			table[wire] = natFlow{ends: request, initiator: ebpf.InitiatorSrc}
			table[wire.reverse()] = natFlow{ends: response, initiator: ebpf.InitiatorDst}
		}
	}

	return table
}

// resolve gives a NAT'd flow its connection's true ends, and its initiator
// when the flow has none.
func (t natTable) resolve(record *ebpf.Record) {
	wire := NATTuple{
		Protocol: record.NetAttrs.TransportProtocol,
		Src:      netip.AddrPortFrom(netip.AddrFrom16(record.CommonAttrs.SrcAddr), record.CommonAttrs.SrcPort),
		Dst:      netip.AddrPortFrom(netip.AddrFrom16(record.CommonAttrs.DstAddr), record.CommonAttrs.DstPort),
	}

	resolved, ok := t[wire]
	if !ok {
		return
	}

	if resolved.ends != wire {
		record.SetEnds(resolved.ends.Src, resolved.ends.Dst)
	}
	if record.Metrics.Initiator != ebpf.InitiatorSrc && record.Metrics.Initiator != ebpf.InitiatorDst {
		record.Metrics.Initiator = resolved.initiator
	}
}

// NATResolverProvider gives every NAT'd flow its connection's true ends, read
// from conntrack, so that the deduper counts the copies of its packets before
// and after NAT once. Without readNAT, or while conntrack can't be read,
// flows pass unchanged.
func NATResolverProvider(readNAT ReadNATFunc, input, output *msg.Queue[[]*ebpf.Record]) swarm.InstanceFunc {
	return func(_ context.Context) (swarm.RunFunc, error) {
		if readNAT == nil {
			return swarm.Bypass(input, output)
		}

		resolver := &natResolver{log: natLog(), readNAT: readNAT}
		in := input.Subscribe(msg.SubscriberName("flow.NATResolver"))
		return func(_ context.Context) {
			defer output.Close()
			for records := range in {
				table := resolver.table()
				for _, record := range records {
					table.resolve(record)
				}
				output.Send(records)
			}
		}, nil
	}
}

type natResolver struct {
	log     *slog.Logger
	readNAT ReadNATFunc

	current  natTable
	readAt   time.Time
	unusable bool
}

// table returns the NAT table, read again once natRefreshInterval has passed.
func (r *natResolver) table() natTable {
	now := timeNow()
	if now.Sub(r.readAt) < natRefreshInterval {
		return r.current
	}
	r.readAt = now

	entries, err := r.readNAT()
	if err != nil {
		if !r.unusable {
			r.log.Warn("can't read conntrack; NAT'd flows keep the ends seen on each interface",
				"error", err)
		}
		r.unusable = true
		r.current = nil
		return nil
	}
	if r.unusable {
		r.log.Info("reading conntrack again")
	}
	r.unusable = false
	r.current = newNATTable(entries)

	return r.current
}
