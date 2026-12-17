// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package flow

import (
	"net"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

func conntrackFlow(protocol uint8, orig, reply [2]string, origPorts, replyPorts [2]uint16) *netlink.ConntrackFlow {
	return &netlink.ConntrackFlow{
		Forward: netlink.IPTuple{
			Protocol: protocol,
			SrcIP:    net.ParseIP(orig[0]).To4(),
			DstIP:    net.ParseIP(orig[1]).To4(),
			SrcPort:  origPorts[0],
			DstPort:  origPorts[1],
		},
		Reverse: netlink.IPTuple{
			Protocol: protocol,
			SrcIP:    net.ParseIP(reply[0]).To4(),
			DstIP:    net.ParseIP(reply[1]).To4(),
			SrcPort:  replyPorts[0],
			DstPort:  replyPorts[1],
		},
	}
}

func TestNATEntriesKeepOnlyNATdTCPAndUDP(t *testing.T) {
	entries := natEntries([]*netlink.ConntrackFlow{
		conntrackFlow(unix.IPPROTO_TCP,
			[2]string{"10.244.10.213", "10.96.0.1"}, [2]string{"10.77.10.51", "10.77.10.68"},
			[2]uint16{47694, 443}, [2]uint16{6443, 56020}),
		// not NAT'd
		conntrackFlow(unix.IPPROTO_TCP,
			[2]string{"10.244.10.213", "10.244.1.7"}, [2]string{"10.244.1.7", "10.244.10.213"},
			[2]uint16{40000, 8080}, [2]uint16{8080, 40000}),
		// neither TCP nor UDP
		conntrackFlow(unix.IPPROTO_ICMP,
			[2]string{"10.244.10.213", "10.96.0.1"}, [2]string{"10.77.10.51", "10.77.10.68"},
			[2]uint16{0, 0}, [2]uint16{0, 0}),
	})

	assert.Equal(t, []NATEntry{apiServerEntry}, entries)
}
