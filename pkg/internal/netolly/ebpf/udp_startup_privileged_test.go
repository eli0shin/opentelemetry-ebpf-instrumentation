// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux && privileged_tests

package ebpf // import "go.opentelemetry.io/obi/pkg/internal/netolly/ebpf"

import (
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// testStartupWindow is long enough for the fetcher to load and see a flow's
// first packet within it
const testStartupWindow = 4 * time.Second

// A UDP flow already running when the agent started stays unknown while it
// runs, and its unknown initiator isn't saved. Once it has gone the startup
// window without packets it has ended, and the next flow between its ends is
// directed by its own first packet.
func TestUDPFlowAfterOneRunningAtStartupIsDirectedByItsFirstPacket(t *testing.T) {
	setUDPFirstPacketDelay(t, testStartupWindow)
	peerNS := newPeerNetNS(t)

	local := listenUDP(t, netip.AddrPortFrom(testHostAddr, 0).String())
	t.Cleanup(func() { local.Close() })
	hostEnd := localEnd(local)

	var remote *net.UDPConn
	inNetNS(t, peerNS, func() {
		remote = listenUDP(t, netip.AddrPortFrom(testPeerAddr, 0).String())
	})
	t.Cleanup(func() { remote.Close() })
	peerEnd := localEnd(remote)

	fetcher := newTestSockFlowFetcher(t)
	windowEnd := time.Now().Add(testStartupWindow)

	// The running flow outlasts the startup window. Each read of the flow
	// map makes the next packet look its initiator up again, as the agent's
	// periodic reads do.
	for time.Now().Before(windowEnd) {
		sendAndReceive(t, remote, local)
		require.Equal(t, uint8(0), waitForFlow(t, fetcher, peerEnd, hostEnd).Initiator,
			"a flow seen in the startup window was already running")
		time.Sleep(testStartupWindow / 4)
	}

	sendAndReceive(t, local, remote)
	assert.Equal(t, uint8(0), waitForFlow(t, fetcher, hostEnd, peerEnd).Initiator,
		"the running flow's packets after the startup window")
	assert.False(t, hasInitiator(t, fetcher.objects.ConnInitiators, hostEnd, peerEnd),
		"the running flow's unknown initiator is kept out of conn_initiators, which is saved")

	time.Sleep(testStartupWindow)

	sendAndReceive(t, local, remote)
	sendAndReceive(t, remote, local)
	flows := waitForFlows(t, fetcher, [][2]netip.AddrPort{{hostEnd, peerEnd}, {peerEnd, hostEnd}})
	assert.Equal(t, uint8(InitiatorSrc), flows[0].Initiator, "the new flow's first packet")
	assert.Equal(t, uint8(InitiatorDst), flows[1].Initiator, "the new flow's reply")
}

// hasInitiator returns whether m has an entry for the flow between a and b.
func hasInitiator(t *testing.T, m *ebpf.Map, a, b netip.AddrPort) bool {
	t.Helper()

	var key NetSkConnInitiatorKeyT
	var value uint8
	entries := m.Iterate()
	for entries.Next(&key, &value) {
		if isInitiatorKey(&key, a, b) {
			return true
		}
	}
	require.NoError(t, entries.Err())

	return false
}
