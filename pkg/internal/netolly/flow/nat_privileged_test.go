// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux && privileged_tests

package flow

import (
	"net"
	"net/netip"
	"runtime"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netlink/nl"
	"golang.org/x/sys/unix"

	"go.opentelemetry.io/obi/pkg/internal/netolly/ebpf"
)

// A NAT'd connection that no socket on this host holds, such as a pod's
// connection masqueraded on its way to another host, is directed and given
// its true ends from conntrack alone.
func TestReadConntrackNATResolvesAConnectionWithoutASocket(t *testing.T) {
	inNewNetNS(t, func() {
		require.NoError(t, netlink.ConntrackCreate(netlink.ConntrackTable, unix.AF_INET, &netlink.ConntrackFlow{
			FamilyType: unix.AF_INET,
			Forward: netlink.IPTuple{
				Protocol: unix.IPPROTO_TCP,
				SrcIP:    net.ParseIP("10.244.10.213").To4(), SrcPort: 47694,
				DstIP: net.ParseIP("10.96.0.1").To4(), DstPort: 443,
			},
			Reverse: netlink.IPTuple{
				Protocol: unix.IPPROTO_TCP,
				SrcIP:    net.ParseIP("10.77.10.51").To4(), SrcPort: 6443,
				DstIP: net.ParseIP("10.77.10.68").To4(), DstPort: 56020,
			},
			TimeOut:   60,
			ProtoInfo: &netlink.ProtoInfoTCP{State: nl.TCP_CONNTRACK_ESTABLISHED},
		}))

		entries, err := ReadConntrackNAT()
		require.NoError(t, err)
		assert.Equal(t, []NATEntry{apiServerEntry}, entries)

		record := tcpRecord(eth0IfIndex, natWorker, natControlPlane, 0)
		newNATTable(entries).resolve(record)
		assert.Equal(t, [2]netip.AddrPort{natPod, natControlPlane}, ends(record))
		assert.Equal(t, uint8(ebpf.InitiatorSrc), record.Metrics.Initiator)
	})
}

// inNewNetNS runs fn on a thread in a new network namespace, whose conntrack
// table starts empty.
func inNewNetNS(t *testing.T, fn func()) {
	t.Helper()

	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	own, err := unix.Open("/proc/thread-self/ns/net", unix.O_RDONLY|unix.O_CLOEXEC, 0)
	require.NoError(t, err)
	defer unix.Close(own)

	require.NoError(t, unix.Unshare(unix.CLONE_NEWNET))
	defer func() { require.NoError(t, unix.Setns(own, unix.CLONE_NEWNET)) }()

	fn()
}
