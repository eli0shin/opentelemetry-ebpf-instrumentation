// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package flow // import "go.opentelemetry.io/obi/pkg/internal/netolly/flow"

import (
	"errors"
	"fmt"
	"net"
	"net/netip"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

// ReadConntrackNAT reads the NAT'd TCP and UDP entries of the agent's network
// namespace's conntrack table. Dumping the table needs CAP_NET_ADMIN.
func ReadConntrackNAT() ([]NATEntry, error) {
	var entries []NATEntry
	for _, family := range []netlink.InetFamily{unix.AF_INET, unix.AF_INET6} {
		flows, err := netlink.ConntrackTableList(netlink.ConntrackTable, family)
		// an interrupted dump still lists the entries that didn't change
		if err != nil && !errors.Is(err, netlink.ErrDumpInterrupted) {
			return nil, fmt.Errorf("listing conntrack entries: %w", err)
		}
		entries = append(entries, natEntries(flows)...)
	}

	return entries, nil
}

func natEntries(flows []*netlink.ConntrackFlow) []NATEntry {
	var entries []NATEntry
	for _, flow := range flows {
		protocol := flow.Forward.Protocol
		if protocol != unix.IPPROTO_TCP && protocol != unix.IPPROTO_UDP {
			continue
		}

		entry := NATEntry{Original: natTuple(&flow.Forward), Reply: natTuple(&flow.Reverse)}
		if entry.Reply == entry.Original.reverse() {
			continue
		}
		entries = append(entries, entry)
	}

	return entries
}

func natTuple(t *netlink.IPTuple) NATTuple {
	return NATTuple{
		Protocol: t.Protocol,
		Src:      netip.AddrPortFrom(addr16(t.SrcIP), t.SrcPort),
		Dst:      netip.AddrPortFrom(addr16(t.DstIP), t.DstPort),
	}
}

func addr16(ip net.IP) netip.Addr {
	addr, _ := netip.AddrFromSlice(ip.To16())
	return addr
}
