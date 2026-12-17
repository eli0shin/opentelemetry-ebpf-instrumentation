// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux && privileged_tests

package ebpf // import "go.opentelemetry.io/obi/pkg/internal/netolly/ebpf"

import (
	"context"
	"io"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"runtime"
	"testing"
	"time"

	"github.com/cilium/ebpf/rlimit"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"

	"go.opentelemetry.io/obi/pkg/config"
	"go.opentelemetry.io/obi/pkg/netolly/flowdef"
)

const (
	testVethHost = "obiseed0"
	testVethPeer = "obiseed1"
	testCacheMax = 5000
	flowWait     = 5 * time.Second
)

var (
	testHostAddr = netip.MustParseAddr("10.99.0.1")
	testPeerAddr = netip.MustParseAddr("10.99.0.2")
	// a second address in the peer's namespace, as a macvlan leg gives a pod
	testPeerSecondaryAddr = netip.MustParseAddr("10.99.0.3")
)

// The server listens above its client's port, where the ordinal port guess
// gets the direction wrong, and the connection opens before the agent
// starts, so the socket filter never sees its SYN.
func TestSeedInitiatorsDirectsTCPOpenBeforeTheAgent(t *testing.T) {
	server := netip.AddrPortFrom(testPeerAddr, 63344)

	for _, tc := range []struct {
		name      string
		network   string
		bind      string
		multipath bool
		protocol  int
	}{
		{name: "TCP listener", network: "tcp4", bind: server.String(), protocol: unix.IPPROTO_TCP},
		// Go listens with MPTCP by default, and a TCP client falls back to TCP
		{name: "MPTCP listener", network: "tcp4", bind: server.String(), multipath: true, protocol: unix.IPPROTO_MPTCP},
		{name: "IPv4 wildcard listener", network: "tcp4", bind: "0.0.0.0:63344", protocol: unix.IPPROTO_TCP},
		// a dual-stack socket accepts IPv4 connections as IPv4-mapped addresses
		{name: "dual-stack wildcard listener", network: "tcp", bind: "[::]:63344", protocol: unix.IPPROTO_TCP},
	} {
		t.Run(tc.name, func(t *testing.T) {
			testSeedTCP(t, server, tc.network, tc.bind, tc.multipath, tc.protocol)
		})
	}
}

func testSeedTCP(t *testing.T, server netip.AddrPort, network, bind string, multipath bool, protocol int) {
	peerNS := newPeerNetNS(t)

	client := netip.AddrPortFrom(testHostAddr, 40000)

	// iter/task_file visits a process's files in descriptor order. Holding the
	// server's socket below the client's makes the seeding direct the
	// connection from the server's end, through the listener rule.
	serverFd, err := unix.Open(os.DevNull, unix.O_RDONLY|unix.O_CLOEXEC, 0)
	require.NoError(t, err)
	t.Cleanup(func() { unix.Close(serverFd) })

	var ln net.Listener
	inNetNS(t, peerNS, func() {
		var lc net.ListenConfig
		lc.SetMultipathTCP(multipath)

		var err error
		ln, err = lc.Listen(t.Context(), network, bind)
		require.NoError(t, err)
	})
	t.Cleanup(func() { ln.Close() })
	require.Equal(t, protocol, socketProtocol(t, ln.(*net.TCPListener)))

	dialer := net.Dialer{LocalAddr: net.TCPAddrFromAddrPort(client)}
	clientConn, err := dialer.Dial("tcp4", server.String())
	require.NoError(t, err)
	// closing with a reset leaves no TIME_WAIT to block the client's port
	require.NoError(t, clientConn.(*net.TCPConn).SetLinger(0))
	t.Cleanup(func() { clientConn.Close() })

	serverConn, err := ln.Accept()
	require.NoError(t, err)
	t.Cleanup(func() { serverConn.Close() })
	dupConn(t, serverConn, serverFd)

	fetcher := newTestSockFlowFetcher(t)

	exchangeTCP(t, clientConn, serverConn)
	assert.Equal(t, uint8(0), waitForFlow(t, fetcher, client, server).Initiator,
		"without seeding, a connection whose SYN wasn't seen has no initiator")

	fetcher.seedInitiators()

	exchangeTCP(t, clientConn, serverConn)
	flows := waitForFlows(t, fetcher, [][2]netip.AddrPort{{client, server}, {server, client}})
	assert.Equal(t, uint8(InitiatorSrc), flows[0].Initiator, "request flow")
	assert.Equal(t, uint8(InitiatorDst), flows[1].Initiator, "response flow")
}

func socketProtocol(t *testing.T, ln *net.TCPListener) int {
	t.Helper()

	raw, err := ln.SyscallConn()
	require.NoError(t, err)

	var protocol int
	var sockErr error
	require.NoError(t, raw.Control(func(fd uintptr) {
		protocol, sockErr = unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_PROTOCOL)
	}))
	require.NoError(t, sockErr)

	return protocol
}

func TestSeedInitiatorsDirectsUDPToABoundServer(t *testing.T) {
	peerNS := newPeerNetNS(t)

	client := netip.AddrPortFrom(testPeerAddr, 40002)
	server := netip.AddrPortFrom(testHostAddr, 5353)

	// a wildcard bind in the agent's own namespace serves on the host's addresses
	serverConn, err := net.ListenPacket("udp4", "0.0.0.0:5353")
	require.NoError(t, err)
	t.Cleanup(func() { serverConn.Close() })

	var clientConn *net.UDPConn
	inNetNS(t, peerNS, func() {
		var err error
		clientConn, err = net.DialUDP("udp4", net.UDPAddrFromAddrPort(client), net.UDPAddrFromAddrPort(server))
		require.NoError(t, err)
	})
	t.Cleanup(func() { clientConn.Close() })

	fetcher := newTestSockFlowFetcher(t)

	exchangeUDP(t, clientConn, serverConn)
	assert.Equal(t, uint8(0), waitForFlow(t, fetcher, client, server).Initiator,
		"a UDP flow seen right after startup was already running")

	fetcher.seedInitiators()

	exchangeUDP(t, clientConn, serverConn)
	flows := waitForFlows(t, fetcher, [][2]netip.AddrPort{{client, server}, {server, client}})
	assert.Equal(t, uint8(InitiatorSrc), flows[0].Initiator, "request flow")
	assert.Equal(t, uint8(InitiatorDst), flows[1].Initiator, "response flow")
}

// A wildcard bind in a container serves every address of its network
// namespace, such as a macvlan leg's, not only its Kubernetes address.
func TestSeedInitiatorsDirectsUDPToAWildcardBindOnASecondaryAddress(t *testing.T) {
	peerNS := newPeerNetNS(t)
	inNetNS(t, peerNS, func() {
		addAddr(t, testVethPeer, testPeerSecondaryAddr)
	})

	client := netip.AddrPortFrom(testHostAddr, 40004)
	server := netip.AddrPortFrom(testPeerSecondaryAddr, 5540)

	inNetNS(t, peerNS, func() {
		holdInChild(t, listenUDP(t, "0.0.0.0:5540"))
	})

	clientConn, err := net.DialUDP("udp4", net.UDPAddrFromAddrPort(client), net.UDPAddrFromAddrPort(server))
	require.NoError(t, err)
	t.Cleanup(func() { clientConn.Close() })

	fetcher := newTestSockFlowFetcher(t)
	fetcher.seedInitiators()

	sendUDP(t, clientConn)
	flow := waitForFlow(t, fetcher, client, server)
	assert.Equal(t, uint8(InitiatorSrc), flow.Initiator)
	assert.Equal(t, uint8(ServerEndDst), flow.ServerEnds)
}

// An unconnected socket on a port the kernel picked is a client, not a server.
func TestSeedInitiatorsTakesAKernelPickedPortForAClient(t *testing.T) {
	peerNS := newPeerNetNS(t)

	server := netip.AddrPortFrom(testPeerAddr, 5540)
	inNetNS(t, peerNS, func() {
		holdInChild(t, listenUDP(t, "0.0.0.0:5540"))
	})

	// bind() to port 0 lets the kernel pick the port
	clientConn := listenUDP(t, netip.AddrPortFrom(testHostAddr, 0).String())
	t.Cleanup(func() { clientConn.Close() })
	client := clientConn.LocalAddr().(*net.UDPAddr).AddrPort()

	fetcher := newTestSockFlowFetcher(t)
	fetcher.seedInitiators()

	_, err := clientConn.WriteToUDPAddrPort([]byte("ping"), server)
	require.NoError(t, err)
	flow := waitForFlow(t, fetcher, client, server)
	assert.Equal(t, uint8(InitiatorSrc), flow.Initiator)
	assert.Equal(t, uint8(ServerEndDst), flow.ServerEnds)
}

// Peers such as corosync, mDNS or NTP send from and to the port they serve.
// A remote end on the local server's port may serve it too, so neither end
// initiated the flow. A local end on that port that isn't bound to it is a
// client.
func TestSeedInitiatorsLeavesSamePortPeersUndirected(t *testing.T) {
	for _, tc := range []struct {
		name      string
		peerLocal bool
		initiator uint8
	}{
		{name: "remote peer", initiator: 0},
		{name: "local client", peerLocal: true, initiator: InitiatorSrc},
	} {
		t.Run(tc.name, func(t *testing.T) {
			peerNS := newPeerNetNS(t)

			local := netip.AddrPortFrom(testHostAddr, 5405)
			peer := netip.AddrPortFrom(testPeerAddr, 5405)

			serverConn := listenUDP(t, "0.0.0.0:5405")
			t.Cleanup(func() { serverConn.Close() })

			// a connected socket isn't a server, so the peer's namespace
			// has no bind and its addresses aren't read, as another host's
			var peerConn *net.UDPConn
			inNetNS(t, peerNS, func() {
				var err error
				peerConn, err = net.DialUDP("udp4", net.UDPAddrFromAddrPort(peer), net.UDPAddrFromAddrPort(local))
				require.NoError(t, err)

				if tc.peerLocal {
					holdInChild(t, listenUDP(t, "0.0.0.0:5406"))
				}
			})
			t.Cleanup(func() { peerConn.Close() })

			fetcher := newTestSockFlowFetcher(t)
			fetcher.seedInitiators()

			sendUDP(t, peerConn)
			flow := waitForFlow(t, fetcher, peer, local)
			assert.Equal(t, tc.initiator, flow.Initiator)
			assert.Equal(t, uint8(ServerEndDst), flow.ServerEnds)
		})
	}
}

func listenUDP(t *testing.T, addr string) *net.UDPConn {
	t.Helper()

	conn, err := net.ListenPacket("udp4", addr)
	require.NoError(t, err)

	return conn.(*net.UDPConn)
}

// holdInChild hands conn's socket to a child process started on this thread,
// so in its network namespace, and closes conn. The child alone holds the
// socket, as a process in a container does.
func holdInChild(t *testing.T, conn *net.UDPConn) {
	t.Helper()

	file, err := conn.File()
	require.NoError(t, err)
	defer file.Close()
	require.NoError(t, conn.Close())

	child := exec.Command("sleep", "300")
	child.ExtraFiles = []*os.File{file}
	require.NoError(t, child.Start())
	t.Cleanup(func() {
		_ = child.Process.Kill()
		_ = child.Wait()
	})
}

func sendUDP(t *testing.T, conn *net.UDPConn) {
	t.Helper()

	_, err := conn.Write([]byte("ping"))
	require.NoError(t, err)
}

func TestSeedInitiatorsWhileTheFetcherCloses(t *testing.T) {
	fetcher := newTestSockFlowFetcher(t)

	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() {
		fetcher.SeedInitiators(ctx)
		close(done)
	}()

	require.NoError(t, fetcher.Close())
	fetcher.seedInitiators()

	cancel()
	<-done
}

func newTestSockFlowFetcher(t *testing.T) *SockFlowFetcher {
	t.Helper()
	require.Equal(t, 0, os.Geteuid(), "privileged eBPF test must run as root")
	require.NoError(t, rlimit.RemoveMemlock())

	fetcher, err := NewSockFlowFetcher(0, testCacheMax, flowdef.PortGuessDisable, "", &config.EBPFTracer{})
	require.NoError(t, err)
	t.Cleanup(func() { fetcher.Close() })
	require.NotNil(t, fetcher.seeder, "the socket iterators must load")

	return fetcher
}

// newPeerNetNS creates a network namespace joined to the test's own by a veth
// pair, testHostAddr on this side and testPeerAddr on the other, and returns
// a descriptor of it.
func newPeerNetNS(t *testing.T) int {
	t.Helper()

	peerNS := unshareNetNS(t)

	veth := &netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: testVethHost}, PeerName: testVethPeer}
	require.NoError(t, netlink.LinkAdd(veth))
	t.Cleanup(func() { _ = netlink.LinkDel(veth) })

	peer, err := netlink.LinkByName(testVethPeer)
	require.NoError(t, err)
	require.NoError(t, netlink.LinkSetNsFd(peer, peerNS))

	linkUp(t, testVethHost, testHostAddr)
	inNetNS(t, peerNS, func() {
		linkUp(t, testVethPeer, testPeerAddr)
	})

	return peerNS
}

func unshareNetNS(t *testing.T) int {
	t.Helper()

	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	own := openThreadNetNS(t)
	defer unix.Close(own)

	require.NoError(t, unix.Unshare(unix.CLONE_NEWNET))
	peerNS := openThreadNetNS(t)
	t.Cleanup(func() { unix.Close(peerNS) })
	require.NoError(t, unix.Setns(own, unix.CLONE_NEWNET))

	return peerNS
}

func openThreadNetNS(t *testing.T) int {
	t.Helper()

	fd, err := unix.Open("/proc/thread-self/ns/net", unix.O_RDONLY|unix.O_CLOEXEC, 0)
	require.NoError(t, err)

	return fd
}

// inNetNS runs fn on a thread in the network namespace nsFd. Sockets fn
// opens stay in that namespace.
func inNetNS(t *testing.T, nsFd int, fn func()) {
	t.Helper()

	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	own := openThreadNetNS(t)
	defer unix.Close(own)

	require.NoError(t, unix.Setns(nsFd, unix.CLONE_NEWNET))
	defer func() { require.NoError(t, unix.Setns(own, unix.CLONE_NEWNET)) }()

	fn()
}

func linkUp(t *testing.T, name string, addr netip.Addr) {
	t.Helper()

	addAddr(t, name, addr)

	link, err := netlink.LinkByName(name)
	require.NoError(t, err)
	require.NoError(t, netlink.LinkSetUp(link))
}

func addAddr(t *testing.T, name string, addr netip.Addr) {
	t.Helper()

	link, err := netlink.LinkByName(name)
	require.NoError(t, err)
	require.NoError(t, netlink.AddrAdd(link, &netlink.Addr{IPNet: &net.IPNet{
		IP:   addr.AsSlice(),
		Mask: net.CIDRMask(24, 32),
	}}))
}

// dupConn makes fd another descriptor of conn's socket.
func dupConn(t *testing.T, conn net.Conn, fd int) {
	t.Helper()

	raw, err := conn.(*net.TCPConn).SyscallConn()
	require.NoError(t, err)

	var dupErr error
	require.NoError(t, raw.Control(func(connFd uintptr) {
		dupErr = unix.Dup3(int(connFd), fd, unix.O_CLOEXEC)
	}))
	require.NoError(t, dupErr)
}

func exchangeTCP(t *testing.T, client, server net.Conn) {
	t.Helper()

	buf := make([]byte, 4)
	_, err := client.Write([]byte("ping"))
	require.NoError(t, err)
	_, err = io.ReadFull(server, buf)
	require.NoError(t, err)
	_, err = server.Write([]byte("pong"))
	require.NoError(t, err)
	_, err = io.ReadFull(client, buf)
	require.NoError(t, err)
}

func exchangeUDP(t *testing.T, client *net.UDPConn, server net.PacketConn) {
	t.Helper()

	buf := make([]byte, 4)
	_, err := client.Write([]byte("ping"))
	require.NoError(t, err)
	_, from, err := server.ReadFrom(buf)
	require.NoError(t, err)
	_, err = server.WriteTo([]byte("pong"), from)
	require.NoError(t, err)
	_, err = client.Read(buf)
	require.NoError(t, err)
}

func waitForFlow(t *testing.T, fetcher *SockFlowFetcher, src, dst netip.AddrPort) *NetFlowMetrics {
	t.Helper()

	return waitForFlows(t, fetcher, [][2]netip.AddrPort{{src, dst}})[0]
}

// waitForFlows drains the flow map until it has seen a flow for each
// source and destination pair, and returns their metrics in order.
func waitForFlows(t *testing.T, fetcher *SockFlowFetcher, pairs [][2]netip.AddrPort) []*NetFlowMetrics {
	t.Helper()

	found := make([]*NetFlowMetrics, len(pairs))
	deadline := time.Now().Add(flowWait)
	for time.Now().Before(deadline) {
		for id, metrics := range fetcher.LookupAndDeleteMap() {
			for i, pair := range pairs {
				if isFlow(id, pair[0], pair[1]) {
					found[i] = metrics
				}
			}
		}
		if !containsNil(found) {
			return found
		}
		time.Sleep(100 * time.Millisecond)
	}

	require.FailNow(t, "flows not seen", "pairs %v, found %v", pairs, found)
	return nil
}

func isFlow(id NetFlowId, src, dst netip.AddrPort) bool {
	return id.SrcIp.In6U.U6Addr8 == src.Addr().As16() && id.SrcPort == src.Port() &&
		id.DstIp.In6U.U6Addr8 == dst.Addr().As16() && id.DstPort == dst.Port()
}

func containsNil(metrics []*NetFlowMetrics) bool {
	for _, m := range metrics {
		if m == nil {
			return true
		}
	}
	return false
}
