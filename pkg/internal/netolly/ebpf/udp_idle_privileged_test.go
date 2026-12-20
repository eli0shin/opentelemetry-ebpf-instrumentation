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

	"go.opentelemetry.io/obi/pkg/ebpf/timing"
)

// testFlowIdle is long enough for the fetcher to see a flow's packets well
// within it
const testFlowIdle = 3 * time.Second

// A UDP flow that goes the idle window without packets leaves
// conn_initiators and the saved initiators, while one that keeps sending
// stays, and keeps its direction under the next agent, however long no agent
// ran.
func TestIdleUDPFlowLeavesTheSavedInitiators(t *testing.T) {
	setUDPFlowIdle(t, testFlowIdle)
	startUDPFirstPacketRuleNow(t)
	stateDir := t.TempDir()
	peerNS := newPeerNetNS(t)

	idleLocal, idleRemote := udpPair(t, peerNS)
	activeLocal, activeRemote := udpPair(t, peerNS)
	idleHost, idlePeer := localEnd(idleLocal), localEnd(idleRemote)
	activeHost, activePeer := localEnd(activeLocal), localEnd(activeRemote)

	fetcher := newStatefulSockFlowFetcher(t, stateDir)

	sendAndReceive(t, idleLocal, idleRemote)
	sendAndReceive(t, activeLocal, activeRemote)
	waitForFlows(t, fetcher, [][2]netip.AddrPort{{idleHost, idlePeer}, {activeHost, activePeer}})
	require.True(t, hasInitiator(t, fetcher.objects.ConnInitiators, idleHost, idlePeer), "idle flow")
	require.True(t, hasInitiator(t, fetcher.objects.ConnInitiators, activeHost, activePeer), "active flow")

	// Each read of the flow map makes the active flow's next packet look its
	// initiator up again, as the agent's periodic reads do
	idleEnd := time.Now().Add(testFlowIdle + testFlowIdle/2)
	for time.Now().Before(idleEnd) {
		sendAndReceive(t, activeRemote, activeLocal)
		waitForFlow(t, fetcher, activePeer, activeHost)
		time.Sleep(testFlowIdle / 4)
	}

	require.True(t, fetcher.saveInitiators())
	assert.False(t, hasInitiator(t, fetcher.objects.ConnInitiators, idleHost, idlePeer),
		"idle flow still in conn_initiators")
	assert.False(t, hasSavedInitiator(t, stateDir, idleHost, idlePeer), "idle flow still saved")
	assert.True(t, hasInitiator(t, fetcher.objects.ConnInitiators, activeHost, activePeer),
		"active flow left conn_initiators")
	assert.True(t, hasSavedInitiator(t, stateDir, activeHost, activePeer), "active flow not saved")

	require.NoError(t, fetcher.Close())

	// The active flow keeps sending for longer than the idle window while no
	// agent runs, as through a pod roll: the time the agent is down isn't
	// time the flow was idle
	downEnd := time.Now().Add(testFlowIdle + testFlowIdle/2)
	for time.Now().Before(downEnd) {
		sendAndReceive(t, activeRemote, activeLocal)
		time.Sleep(testFlowIdle / 4)
	}

	// The next agent can't take the flow's initiator from a first packet,
	// so only the saved entry can direct it
	setUDPFirstPacketDelay(t, time.Minute)
	next := newStatefulSockFlowFetcher(t, stateDir)

	sendAndReceive(t, activeRemote, activeLocal)
	sendAndReceive(t, activeLocal, activeRemote)
	flows := waitForFlows(t, next, [][2]netip.AddrPort{{activePeer, activeHost}, {activeHost, activePeer}})
	assert.Equal(t, uint8(InitiatorDst), flows[0].Initiator, "the active flow's reply")
	assert.Equal(t, uint8(InitiatorSrc), flows[1].Initiator, "the active flow's request")
}

// A UDP flow that went the idle window without packets has ended, even
// before the agent removes its entry, so the next packet between its ends
// opens a new flow and names its initiator.
func TestUDPFlowAfterAnIdleOneIsDirectedByItsFirstPacket(t *testing.T) {
	setUDPFlowIdle(t, testFlowIdle)
	startUDPFirstPacketRuleNow(t)
	peerNS := newPeerNetNS(t)

	local, remote := udpPair(t, peerNS)
	hostEnd, peerEnd := localEnd(local), localEnd(remote)

	fetcher := newTestSockFlowFetcher(t)

	sendAndReceive(t, local, remote)
	sendAndReceive(t, remote, local)
	flows := waitForFlows(t, fetcher, [][2]netip.AddrPort{{hostEnd, peerEnd}, {peerEnd, hostEnd}})
	require.Equal(t, uint8(InitiatorSrc), flows[0].Initiator, "the first flow's first packet")
	require.Equal(t, uint8(InitiatorDst), flows[1].Initiator, "the first flow's reply")

	time.Sleep(testFlowIdle)

	sendAndReceive(t, remote, local)
	sendAndReceive(t, local, remote)
	flows = waitForFlows(t, fetcher, [][2]netip.AddrPort{{peerEnd, hostEnd}, {hostEnd, peerEnd}})
	assert.Equal(t, uint8(InitiatorSrc), flows[0].Initiator, "the new flow's first packet")
	assert.Equal(t, uint8(InitiatorDst), flows[1].Initiator, "the new flow's reply")
}

// A save removes the entries it read as idle only if they still are: a packet
// may have replaced one since, for a new flow between the same ends, whose
// reply would otherwise be taken for its first packet.
func TestSaveKeepsAnIdleEntryReplacedDuringIt(t *testing.T) {
	setUDPFlowIdle(t, testFlowIdle)
	fetcher := newStatefulSockFlowFetcher(t, t.TempDir())
	m := fetcher.objects.ConnInitiators

	var replaced, ended NetSkConnInitiatorKeyT
	replaced.LowIpPort, replaced.HighIpPort = 40020, 40021
	ended.LowIpPort, ended.HighIpPort = 40022, 40023

	nowNs := uint64(timing.MonoTimeNow())
	idle := NetSkConnInitiatorT{LastSeenNs: nowNs - uint64(testFlowIdle), Index: initiatorLow, ExpiresWhenIdle: 1}
	require.NoError(t, m.Put(&ended, &idle))
	newFlow := NetSkConnInitiatorT{LastSeenNs: nowNs + 1, Index: initiatorHigh, ExpiresWhenIdle: 1}
	require.NoError(t, m.Put(&replaced, &newFlow))

	// both were idle when the save read them
	require.NoError(t, fetcher.initiators.removeIdle(m, []NetSkConnInitiatorKeyT{replaced, ended}, nowNs))

	var value NetSkConnInitiatorT
	require.NoError(t, m.Lookup(&replaced, &value), "the new flow's entry was removed")
	assert.Equal(t, newFlow, value)
	assert.ErrorIs(t, m.Lookup(&ended, &value), ebpf.ErrKeyNotExist, "the ended flow's entry wasn't removed")
}

// udpPair returns a UDP socket on the host and one in peerNS, each on a port
// the kernel picked, so neither is a UDP server.
func udpPair(t *testing.T, peerNS int) (local, remote *net.UDPConn) {
	t.Helper()

	local = listenUDP(t, netip.AddrPortFrom(testHostAddr, 0).String())
	t.Cleanup(func() { local.Close() })

	inNetNS(t, peerNS, func() {
		remote = listenUDP(t, netip.AddrPortFrom(testPeerAddr, 0).String())
	})
	t.Cleanup(func() { remote.Close() })

	return local, remote
}

// setUDPFlowIdle gives the fetchers the test creates next an idle window of
// idle.
func setUDPFlowIdle(t *testing.T, idle time.Duration) {
	t.Helper()

	previous := udpFlowIdle
	udpFlowIdle = idle
	t.Cleanup(func() { udpFlowIdle = previous })
}
