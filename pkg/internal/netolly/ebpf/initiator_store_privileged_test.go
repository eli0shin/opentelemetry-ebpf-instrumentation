// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux && privileged_tests

package ebpf // import "go.opentelemetry.io/obi/pkg/internal/netolly/ebpf"

import (
	"encoding/binary"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/rlimit"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/vishvananda/netlink"

	"go.opentelemetry.io/obi/pkg/config"
	"go.opentelemetry.io/obi/pkg/netolly/flowdef"
)

// initiatorLow is INITIATOR_LOW in flows_common.h
const initiatorLow uint8 = 1

// A TCP connection and a UDP flow opened under one agent stay directed under
// the next, which sees neither's start. Neither is seeded from the sockets,
// so only the saved initiators can direct them.
func TestRestartKeepsConnectionInitiators(t *testing.T) {
	for _, tc := range []struct {
		name string
		stop func(t *testing.T, fetcher *SockFlowFetcher)
	}{
		{name: "closed agent", stop: func(t *testing.T, fetcher *SockFlowFetcher) {
			require.NoError(t, fetcher.Close())
		}},
		// an agent killed before it could close keeps its last periodic save
		{name: "killed agent", stop: func(t *testing.T, fetcher *SockFlowFetcher) {
			require.True(t, fetcher.saveInitiators())
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			testRestartKeepsInitiators(t, tc.stop)
		})
	}
}

func testRestartKeepsInitiators(t *testing.T, stop func(t *testing.T, fetcher *SockFlowFetcher)) {
	stateDir := t.TempDir()
	peerNS := newPeerNetNS(t)

	tcpClient := netip.AddrPortFrom(testHostAddr, 40010)
	tcpServer := netip.AddrPortFrom(testPeerAddr, 63345)
	udpClient := netip.AddrPortFrom(testPeerAddr, 40011)
	udpServer := netip.AddrPortFrom(testHostAddr, 40012)

	// The previous agent has run long enough to take a UDP flow's initiator
	// from its first packet. The next has just started, so it can't.
	startupDelay := udpFirstPacketDelay
	startUDPFirstPacketRuleNow(t)
	previous := newStatefulSockFlowFetcher(t, stateDir)
	setUDPFirstPacketDelay(t, startupDelay)

	var ln net.Listener
	inNetNS(t, peerNS, func() {
		var err error
		ln, err = net.Listen("tcp4", tcpServer.String())
		require.NoError(t, err)
	})
	t.Cleanup(func() { ln.Close() })

	dialer := net.Dialer{LocalAddr: net.TCPAddrFromAddrPort(tcpClient)}
	tcpClientConn, err := dialer.Dial("tcp4", tcpServer.String())
	require.NoError(t, err)
	require.NoError(t, tcpClientConn.(*net.TCPConn).SetLinger(0))
	t.Cleanup(func() { tcpClientConn.Close() })

	tcpServerConn, err := ln.Accept()
	require.NoError(t, err)
	t.Cleanup(func() { tcpServerConn.Close() })

	exchangeTCP(t, tcpClientConn, tcpServerConn)
	flows := waitForFlows(t, previous, [][2]netip.AddrPort{{tcpClient, tcpServer}, {tcpServer, tcpClient}})
	require.Equal(t, uint8(InitiatorSrc), flows[0].Initiator, "the previous agent saw the handshake")

	udpServerConn := listenUDP(t, udpServer.String())
	t.Cleanup(func() { udpServerConn.Close() })

	var udpClientConn *net.UDPConn
	inNetNS(t, peerNS, func() {
		var err error
		udpClientConn, err = net.DialUDP("udp4", net.UDPAddrFromAddrPort(udpClient), net.UDPAddrFromAddrPort(udpServer))
		require.NoError(t, err)
	})
	t.Cleanup(func() { udpClientConn.Close() })

	exchangeUDP(t, udpClientConn, udpServerConn)
	require.Equal(t, uint8(InitiatorSrc), waitForFlow(t, previous, udpClient, udpServer).Initiator,
		"the previous agent saw the first packet")

	stop(t, previous)

	next := newStatefulSockFlowFetcher(t, stateDir)

	exchangeTCP(t, tcpClientConn, tcpServerConn)
	exchangeUDP(t, udpClientConn, udpServerConn)
	flows = waitForFlows(t, next, [][2]netip.AddrPort{
		{tcpClient, tcpServer},
		{tcpServer, tcpClient},
		{udpClient, udpServer},
		{udpServer, udpClient},
	})
	assert.Equal(t, uint8(InitiatorSrc), flows[0].Initiator, "TCP request flow")
	assert.Equal(t, uint8(InitiatorDst), flows[1].Initiator, "TCP response flow")
	assert.Equal(t, uint8(InitiatorSrc), flows[2].Initiator, "UDP request flow")
	assert.Equal(t, uint8(InitiatorDst), flows[3].Initiator, "UDP response flow")
}

// The saved entry of a connection that closed while no agent ran can't
// direct a new connection between the same ends: its handshake does.
func TestHandshakeReplacesAStaleInitiator(t *testing.T) {
	peerNS := newPeerNetNS(t)

	client := netip.AddrPortFrom(testHostAddr, 40013)
	server := netip.AddrPortFrom(testPeerAddr, 63346)

	startUDPFirstPacketRuleNow(t)
	fetcher := newTestSockFlowFetcher(t)

	// a UDP flow between the same ends makes the entry, as entries have no
	// protocol, which then names the server's end as if it had opened an
	// earlier connection
	udpConn, err := net.DialUDP("udp4", net.UDPAddrFromAddrPort(client), net.UDPAddrFromAddrPort(server))
	require.NoError(t, err)
	sendUDP(t, udpConn)
	require.NoError(t, udpConn.Close())
	waitForFlow(t, fetcher, client, server)
	recordInitiator(t, fetcher.objects.ConnInitiators, server, client)

	var ln net.Listener
	inNetNS(t, peerNS, func() {
		var err error
		ln, err = net.Listen("tcp4", server.String())
		require.NoError(t, err)
	})
	t.Cleanup(func() { ln.Close() })

	dialer := net.Dialer{LocalAddr: net.TCPAddrFromAddrPort(client)}
	clientConn, err := dialer.Dial("tcp4", server.String())
	require.NoError(t, err)
	require.NoError(t, clientConn.(*net.TCPConn).SetLinger(0))
	t.Cleanup(func() { clientConn.Close() })

	serverConn, err := ln.Accept()
	require.NoError(t, err)
	t.Cleanup(func() { serverConn.Close() })

	exchangeTCP(t, clientConn, serverConn)
	flows := waitForFlows(t, fetcher, [][2]netip.AddrPort{{client, server}, {server, client}})
	assert.Equal(t, uint8(InitiatorSrc), flows[0].Initiator, "request flow")
	assert.Equal(t, uint8(InitiatorDst), flows[1].Initiator, "response flow")
}

// A TCP connection that closes leaves conn_initiators and the next save, even
// when it closes in the aggregation period its other packets came in, as a
// short request does. A closed connection's entry would otherwise fill the
// map, and be saved and restored, until LRU eviction took live ones.
func TestClosedConnectionLeavesTheSavedInitiators(t *testing.T) {
	for _, tc := range []struct {
		name   string
		client netip.AddrPort
		server netip.AddrPort
		// abort closes the server with a RST rather than a FIN
		abort bool
	}{
		{
			name:   "FIN",
			client: netip.AddrPortFrom(testHostAddr, 40014),
			server: netip.AddrPortFrom(testPeerAddr, 63347),
		},
		{
			name:   "RST",
			client: netip.AddrPortFrom(testHostAddr, 40015),
			server: netip.AddrPortFrom(testPeerAddr, 63348),
			abort:  true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			testClosedConnectionLeavesInitiators(t, tc.client, tc.server, tc.abort)
		})
	}
}

func testClosedConnectionLeavesInitiators(t *testing.T, client, server netip.AddrPort, abort bool) {
	stateDir := t.TempDir()
	peerNS := newPeerNetNS(t)
	fetcher := newStatefulSockFlowFetcher(t, stateDir)

	var ln net.Listener
	inNetNS(t, peerNS, func() {
		var err error
		ln, err = net.Listen("tcp4", server.String())
		require.NoError(t, err)
	})
	t.Cleanup(func() { ln.Close() })

	dialer := net.Dialer{LocalAddr: net.TCPAddrFromAddrPort(client)}
	clientConn, err := dialer.Dial("tcp4", server.String())
	require.NoError(t, err)
	t.Cleanup(func() { clientConn.Close() })

	serverConn, err := ln.Accept()
	require.NoError(t, err)
	t.Cleanup(func() { serverConn.Close() })

	exchangeTCP(t, clientConn, serverConn)
	require.True(t, hasInitiator(t, fetcher.objects.ConnInitiators, client, server), "open connection")
	require.True(t, fetcher.saveInitiators())
	require.True(t, hasSavedInitiator(t, stateDir, client, server), "open connection")

	// The server closes first, so that its throwaway namespace rather than
	// the client's keeps the TIME_WAIT of the client's port
	if abort {
		require.NoError(t, serverConn.(*net.TCPConn).SetLinger(0))
	}
	require.NoError(t, serverConn.Close())
	_, err = clientConn.Read(make([]byte, 1))
	require.Error(t, err, "the client sees the server's close")
	require.NoError(t, clientConn.Close())

	assert.Eventually(t, func() bool {
		return !hasInitiator(t, fetcher.objects.ConnInitiators, client, server)
	}, flowWait, 100*time.Millisecond, "closed connection still in conn_initiators")
	require.True(t, fetcher.saveInitiators())
	assert.False(t, hasSavedInitiator(t, stateDir, client, server), "closed connection still saved")
}

const (
	testVethBridge    = "obinat0"
	testVethContainer = "obinat1"
)

var (
	testBridgeAddr    = netip.MustParseAddr("172.18.0.1")
	testContainerAddr = netip.MustParseAddr("172.18.0.3")
)

// A container in an LXC, as Docker runs one, connects out through the LXC's
// NAT. The agent sees only the NAT'd connection on its interfaces, but the
// socket iterators find the container's socket, whose ends the agent's
// packets never show and whose close it never sees. Once the connection
// closes, neither leaves an entry in conn_initiators or the next save.
func TestClosedConnectionThroughANestedNATLeavesNoInitiator(t *testing.T) {
	stateDir := t.TempDir()
	lxcNS := newPeerNetNS(t)
	containerNS := newNATContainerNetNS(t, lxcNS)

	server := netip.AddrPortFrom(testHostAddr, 63349)
	ln, err := net.Listen("tcp4", server.String())
	require.NoError(t, err)
	t.Cleanup(func() { ln.Close() })

	fetcher := newStatefulSockFlowFetcher(t, stateDir)

	var clientConn net.Conn
	inNetNS(t, containerNS, func() {
		var err error
		clientConn, err = net.Dial("tcp4", server.String())
		require.NoError(t, err)
	})
	t.Cleanup(func() { clientConn.Close() })
	client := clientConn.LocalAddr().(*net.TCPAddr).AddrPort()
	require.Equal(t, testContainerAddr, client.Addr())

	serverConn, err := ln.Accept()
	require.NoError(t, err)
	t.Cleanup(func() { serverConn.Close() })
	natClient := serverConn.RemoteAddr().(*net.TCPAddr).AddrPort()
	require.Equal(t, testPeerAddr, natClient.Addr(), "the LXC's NAT rewrites the container's address")

	fetcher.seedInitiators()

	exchangeTCP(t, clientConn, serverConn)
	flows := waitForFlows(t, fetcher, [][2]netip.AddrPort{{natClient, server}, {server, natClient}})
	require.Equal(t, uint8(InitiatorSrc), flows[0].Initiator, "request flow")
	require.Equal(t, uint8(InitiatorDst), flows[1].Initiator, "response flow")
	assert.False(t, hasInitiator(t, fetcher.objects.ConnInitiators, client, server),
		"the container's connection, whose ends the agent's packets never show")

	require.NoError(t, clientConn.Close())
	_, err = serverConn.Read(make([]byte, 1))
	require.Error(t, err, "the server sees the client's close")
	require.NoError(t, serverConn.Close())

	assert.Eventually(t, func() bool {
		return !hasInitiator(t, fetcher.objects.ConnInitiators, natClient, server)
	}, flowWait, 100*time.Millisecond, "closed NAT'd connection still in conn_initiators")

	fetcher.seedInitiators()
	for _, ends := range [][2]netip.AddrPort{{client, server}, {natClient, server}} {
		assert.False(t, hasInitiator(t, fetcher.objects.ConnInitiators, ends[0], ends[1]),
			"closed connection %v in conn_initiators", ends)
		assert.False(t, hasSeededInitiator(t, fetcher.objects.SeededInitiators, ends[0], ends[1]),
			"closed connection %v in seeded_initiators", ends)
	}

	require.True(t, fetcher.saveInitiators())
	assert.False(t, hasSavedInitiator(t, stateDir, client, server), "container's connection saved")
	assert.False(t, hasSavedInitiator(t, stateDir, natClient, server), "closed NAT'd connection saved")
}

// newNATContainerNetNS creates a network namespace inside lxcNS, as Docker
// creates a container's in an LXC: testContainerAddr on its side of a veth
// pair, and testBridgeAddr on lxcNS's, which masquerades the container's
// connections out of lxcNS as testPeerAddr.
func newNATContainerNetNS(t *testing.T, lxcNS int) int {
	t.Helper()

	containerNS := unshareNetNS(t)

	inNetNS(t, lxcNS, func() {
		veth := &netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: testVethBridge}, PeerName: testVethContainer}
		require.NoError(t, netlink.LinkAdd(veth))

		container, err := netlink.LinkByName(testVethContainer)
		require.NoError(t, err)
		require.NoError(t, netlink.LinkSetNsFd(container, containerNS))

		linkUp(t, testVethBridge, testBridgeAddr)
		require.NoError(t, os.WriteFile("/proc/sys/net/ipv4/ip_forward", []byte("1"), 0o644))

		out, err := exec.Command("iptables", "-t", "nat", "-A", "POSTROUTING",
			"-s", testContainerAddr.String(), "-o", testVethPeer, "-j", "MASQUERADE").CombinedOutput()
		require.NoError(t, err, "adding the LXC's NAT rule: %s", out)
	})

	inNetNS(t, containerNS, func() {
		linkUp(t, testVethContainer, testContainerAddr)

		require.NoError(t, netlink.RouteAdd(&netlink.Route{Gw: testBridgeAddr.AsSlice()}))
	})

	return containerNS
}

func hasSeededInitiator(t *testing.T, m *ebpf.Map, a, b netip.AddrPort) bool {
	t.Helper()

	var key NetSkConnInitiatorKeyT
	var value NetSkSeededInitiatorT
	entries := m.Iterate()
	for entries.Next(&key, &value) {
		if isInitiatorKey(&key, a, b) {
			return true
		}
	}
	require.NoError(t, entries.Err())

	return false
}

func hasInitiator(t *testing.T, m *ebpf.Map, a, b netip.AddrPort) bool {
	t.Helper()

	var key NetSkConnInitiatorKeyT
	var value NetSkConnInitiatorT
	entries := m.Iterate()
	for entries.Next(&key, &value) {
		if isInitiatorKey(&key, a, b) {
			return true
		}
	}
	require.NoError(t, entries.Err())

	return false
}

func hasSavedInitiator(t *testing.T, stateDir string, a, b netip.AddrPort) bool {
	t.Helper()

	file, err := os.Open(filepath.Join(stateDir, initiatorsFileName))
	require.NoError(t, err)
	defer file.Close()

	var header initiatorsFileHeader
	require.NoError(t, binary.Read(file, binary.LittleEndian, &header))
	records := make([]initiatorRecord, header.Count)
	require.NoError(t, binary.Read(file, binary.LittleEndian, records))

	for _, record := range records {
		key := record.key()
		if isInitiatorKey(&key, a, b) {
			return true
		}
	}

	return false
}

func newStatefulSockFlowFetcher(t *testing.T, stateDir string) *SockFlowFetcher {
	t.Helper()
	require.Equal(t, 0, os.Geteuid(), "privileged eBPF test must run as root")
	require.NoError(t, rlimit.RemoveMemlock())

	fetcher, err := NewSockFlowFetcher(0, testCacheMax, flowdef.PortGuessDisable, stateDir, &config.EBPFTracer{})
	require.NoError(t, err)
	t.Cleanup(func() { fetcher.Close() })
	require.NotNil(t, fetcher.initiators)

	return fetcher
}

// recordInitiator sets the entry the filter keeps for initiator's flow with
// other to name initiator.
func recordInitiator(t *testing.T, m *ebpf.Map, initiator, other netip.AddrPort) {
	t.Helper()

	var key NetSkConnInitiatorKeyT
	var value NetSkConnInitiatorT
	entries := m.Iterate()
	for entries.Next(&key, &value) {
		if isInitiatorKey(&key, initiator, other) {
			value.Index = initiatorIndex(&key, initiator)
			require.NoError(t, m.Put(key, value))
			return
		}
	}
	require.NoError(t, entries.Err())
	require.FailNow(t, "no entry for the flow", "%v and %v", initiator, other)
}

func isInitiatorKey(key *NetSkConnInitiatorKeyT, a, b netip.AddrPort) bool {
	return isKeyEnds(key, a, b) || isKeyEnds(key, b, a)
}

func isKeyEnds(key *NetSkConnInitiatorKeyT, low, high netip.AddrPort) bool {
	return key.LowIp.In6U.U6Addr8 == low.Addr().As16() && key.LowIpPort == low.Port() &&
		key.HighIp.In6U.U6Addr8 == high.Addr().As16() && key.HighIpPort == high.Port()
}

func initiatorIndex(key *NetSkConnInitiatorKeyT, initiator netip.AddrPort) uint8 {
	if key.LowIp.In6U.U6Addr8 == initiator.Addr().As16() && key.LowIpPort == initiator.Port() {
		return initiatorLow
	}

	return initiatorHigh
}
