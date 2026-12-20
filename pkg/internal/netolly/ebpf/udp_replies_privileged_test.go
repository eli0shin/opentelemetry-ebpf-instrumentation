// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux && privileged_tests

package ebpf // import "go.opentelemetry.io/obi/pkg/internal/netolly/ebpf"

import (
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/vishvananda/netlink"
)

const (
	discoveryPort          = 32761
	broadcastDiscoveryPort = 9999
	receiveWait            = 2 * time.Second
)

// The sequence of wyze-bridge-go and its cameras: the bridge sends from a port
// the kernel picked to a camera's discovery port, the camera answers from its
// session port, and the stream runs between the session port and the bridge's.
// The camera's answer is the session's first packet, yet the bridge opened it.
func TestUDPReplyFromAnotherPortIsDirectedFromTheContactedSocket(t *testing.T) {
	for _, tc := range []struct {
		name string
		// whether the session's ends had a flow, directed from its first
		// packet, before the bridge contacted the camera, as an entry saved
		// under an agent without this rule or a reused port leaves
		earlierFlow bool
	}{
		{name: "new session"},
		{name: "replaces an entry its first packet made", earlierFlow: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			startUDPFirstPacketRuleNow(t)
			peerNS := newPeerNetNS(t)

			bridge := listenUDP(t, netip.AddrPortFrom(testHostAddr, 0).String())
			t.Cleanup(func() { bridge.Close() })
			bridgeEnd := localEnd(bridge)

			var discovery, session *net.UDPConn
			inNetNS(t, peerNS, func() {
				discovery = listenUDP(t, netip.AddrPortFrom(testPeerAddr, discoveryPort).String())
				session = listenUDP(t, netip.AddrPortFrom(testPeerAddr, 0).String())
			})
			t.Cleanup(func() { discovery.Close() })
			t.Cleanup(func() { session.Close() })
			discoveryEnd := localEnd(discovery)
			sessionEnd := localEnd(session)

			fetcher := newTestSockFlowFetcher(t)

			if tc.earlierFlow {
				sendAndReceive(t, session, bridge)
				require.Equal(t, uint8(InitiatorSrc), waitForFlow(t, fetcher, sessionEnd, bridgeEnd).Initiator,
					"the earlier flow's first packet names the camera")
			}

			sendAndReceive(t, bridge, discovery)
			sendAndReceive(t, session, bridge)
			sendAndReceive(t, bridge, session)

			flows := waitForFlows(t, fetcher, [][2]netip.AddrPort{
				{bridgeEnd, discoveryEnd},
				{sessionEnd, bridgeEnd},
				{bridgeEnd, sessionEnd},
			})
			assert.Equal(t, uint8(InitiatorSrc), flows[0].Initiator, "discovery flow")
			assert.Equal(t, uint8(InitiatorDst), flows[1].Initiator, "the camera's answer")
			assert.Equal(t, uint8(InitiatorSrc), flows[2].Initiator, "the bridge's stream packets")
		})
	}
}

// A server on a port bind() chose keeps the server rule after it sent to a
// client's address first: the client's later flow to it is the client's.
func TestUDPServerThatContactedAClientFirstStillServes(t *testing.T) {
	startUDPFirstPacketRuleNow(t)
	peerNS := newPeerNetNS(t)

	server := listenUDP(t, netip.AddrPortFrom(testHostAddr, 5540).String())
	t.Cleanup(func() { server.Close() })
	serverEnd := localEnd(server)

	var contacted, client *net.UDPConn
	inNetNS(t, peerNS, func() {
		contacted = listenUDP(t, netip.AddrPortFrom(testPeerAddr, 0).String())
		client = listenUDP(t, netip.AddrPortFrom(testPeerAddr, 0).String())
	})
	t.Cleanup(func() { contacted.Close() })
	t.Cleanup(func() { client.Close() })
	contactedEnd := localEnd(contacted)
	clientEnd := localEnd(client)

	fetcher := newTestSockFlowFetcher(t)

	// before seeding, the agent knows no servers, so the first packet names
	// the server as this flow's initiator
	sendAndReceive(t, server, contacted)
	require.Equal(t, uint8(InitiatorSrc), waitForFlow(t, fetcher, serverEnd, contactedEnd).Initiator)

	fetcher.seedInitiators()

	sendAndReceive(t, client, server)
	sendAndReceive(t, server, client)
	flows := waitForFlows(t, fetcher, [][2]netip.AddrPort{{clientEnd, serverEnd}, {serverEnd, clientEnd}})
	assert.Equal(t, uint8(InitiatorSrc), flows[0].Initiator, "request flow")
	assert.Equal(t, uint8(InitiatorDst), flows[1].Initiator, "response flow")
	assert.Equal(t, uint8(ServerEndDst), flows[0].ServerEnds)
}

// A flow between the same port at both ends may be between peers on a port
// they serve, which the sender knew without any earlier contact, so its first
// packet still names its initiator.
func TestUDPSamePortFlowAfterAContactKeepsItsFirstPacketRule(t *testing.T) {
	startUDPFirstPacketRuleNow(t)
	peerNS := newPeerNetNS(t)

	const peerPort = 5405
	local := listenUDP(t, netip.AddrPortFrom(testHostAddr, peerPort).String())
	t.Cleanup(func() { local.Close() })
	localPeerEnd := localEnd(local)

	var contacted, remote *net.UDPConn
	inNetNS(t, peerNS, func() {
		contacted = listenUDP(t, netip.AddrPortFrom(testPeerAddr, 0).String())
		remote = listenUDP(t, netip.AddrPortFrom(testPeerAddr, peerPort).String())
	})
	t.Cleanup(func() { contacted.Close() })
	t.Cleanup(func() { remote.Close() })
	remotePeerEnd := localEnd(remote)

	// no seeding: neither end is known for a server, as for two peers that
	// both run on other hosts
	fetcher := newTestSockFlowFetcher(t)

	sendAndReceive(t, local, contacted)
	sendAndReceive(t, remote, local)

	assert.Equal(t, uint8(InitiatorSrc), waitForFlow(t, fetcher, remotePeerEnd, localPeerEnd).Initiator)
}

// The sequence of a Kasa discovery round: the client broadcasts from a port
// the kernel picked to the devices' discovery port, and each device answers
// unicast from that port. The answer is its flow's first packet, yet the
// client opened it.
func TestUDPReplyToABroadcastIsDirectedFromTheBroadcaster(t *testing.T) {
	for _, tc := range []struct {
		name      string
		broadcast netip.Addr
	}{
		{name: "limited broadcast", broadcast: netip.MustParseAddr("255.255.255.255")},
		// the broadcast address of the /24 newPeerNetNS joins the ends on
		{name: "directed broadcast", broadcast: netip.MustParseAddr("10.99.0.255")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			startUDPFirstPacketRuleNow(t)
			peerNS := newPeerNetNS(t)

			client := listenUDP(t, netip.AddrPortFrom(testHostAddr, 0).String())
			t.Cleanup(func() { client.Close() })
			clientEnd := localEnd(client)

			// only a socket bound to the wildcard address receives broadcasts
			var device *net.UDPConn
			inNetNS(t, peerNS, func() {
				device = listenUDP(t, netip.AddrPortFrom(netip.IPv4Unspecified(), broadcastDiscoveryPort).String())
			})
			t.Cleanup(func() { device.Close() })
			deviceEnd := netip.AddrPortFrom(testPeerAddr, broadcastDiscoveryPort)
			broadcastEnd := netip.AddrPortFrom(tc.broadcast, broadcastDiscoveryPort)

			fetcher := newTestSockFlowFetcher(t)

			require.Equal(t, clientEnd, sendTo(t, client, broadcastEnd, device))
			require.Equal(t, deviceEnd, sendTo(t, device, clientEnd, client))

			flows := waitForFlows(t, fetcher, [][2]netip.AddrPort{
				{clientEnd, broadcastEnd},
				{deviceEnd, clientEnd},
			})
			assert.Equal(t, uint8(InitiatorSrc), flows[0].Initiator, "the client's broadcast")
			assert.Equal(t, uint8(InitiatorDst), flows[1].Initiator, "the device's answer")
		})
	}
}

// A directed broadcast reaches only its subnet. A host outside it never got
// the broadcast, so a flow it opens to the broadcaster's port is no answer, and
// keeps the first packet's rule.
func TestUDPFlowFromOutsideABroadcastsSubnetKeepsItsFirstPacketRule(t *testing.T) {
	startUDPFirstPacketRuleNow(t)
	peerNS := newPeerNetNS(t)

	// 10.99.0.128/26, whose broadcast address is 10.99.0.191, leaves out
	// testPeerAddr
	subnetAddr := netip.MustParseAddr("10.99.0.129")
	broadcastEnd := netip.AddrPortFrom(netip.MustParseAddr("10.99.0.191"), broadcastDiscoveryPort)
	link, err := netlink.LinkByName(testVethHost)
	require.NoError(t, err)
	require.NoError(t, netlink.AddrAdd(link, &netlink.Addr{IPNet: &net.IPNet{
		IP:   subnetAddr.AsSlice(),
		Mask: net.CIDRMask(26, 32),
	}}))

	client := listenUDP(t, netip.AddrPortFrom(testHostAddr, 0).String())
	t.Cleanup(func() { client.Close() })
	clientEnd := localEnd(client)

	var outsider *net.UDPConn
	inNetNS(t, peerNS, func() {
		outsider = listenUDP(t, netip.AddrPortFrom(testPeerAddr, broadcastDiscoveryPort).String())
	})
	t.Cleanup(func() { outsider.Close() })
	outsiderEnd := localEnd(outsider)

	fetcher := newTestSockFlowFetcher(t)

	_, err = client.WriteToUDPAddrPort([]byte("ping"), broadcastEnd)
	require.NoError(t, err)
	sendAndReceive(t, outsider, client)

	flows := waitForFlows(t, fetcher, [][2]netip.AddrPort{
		{clientEnd, broadcastEnd},
		{outsiderEnd, clientEnd},
	})
	assert.Equal(t, uint8(InitiatorSrc), flows[0].Initiator, "the client's broadcast")
	assert.Equal(t, uint8(InitiatorSrc), flows[1].Initiator, "the outsider's flow")
}

// startUDPFirstPacketRuleNow makes the next fetcher take a UDP flow's
// initiator from its first packet from the start, as a running agent does.
func startUDPFirstPacketRuleNow(t *testing.T) {
	t.Helper()

	setUDPFirstPacketDelay(t, 0)
}

// setUDPFirstPacketDelay gives the fetchers the test creates next a startup
// window of delay.
func setUDPFirstPacketDelay(t *testing.T, delay time.Duration) {
	t.Helper()

	previous := udpFirstPacketDelay
	udpFirstPacketDelay = delay
	t.Cleanup(func() { udpFirstPacketDelay = previous })
}

func localEnd(conn *net.UDPConn) netip.AddrPort {
	end := conn.LocalAddr().(*net.UDPAddr).AddrPort()
	return netip.AddrPortFrom(end.Addr().Unmap(), end.Port())
}

// sendAndReceive sends a datagram from one socket to the other and waits
// until it arrives.
func sendAndReceive(t *testing.T, from, to *net.UDPConn) {
	t.Helper()

	require.Equal(t, localEnd(from), sendTo(t, from, localEnd(to), to))
}

// sendTo sends a datagram from one socket to dst, waits until receiver gets
// it, and returns the end it came from.
func sendTo(t *testing.T, from *net.UDPConn, dst netip.AddrPort, receiver *net.UDPConn) netip.AddrPort {
	t.Helper()

	_, err := from.WriteToUDPAddrPort([]byte("ping"), dst)
	require.NoError(t, err)

	require.NoError(t, receiver.SetReadDeadline(time.Now().Add(receiveWait)))
	buf := make([]byte, 4)
	_, sender, err := receiver.ReadFromUDPAddrPort(buf)
	require.NoError(t, err)

	return netip.AddrPortFrom(sender.Addr().Unmap(), sender.Port())
}
