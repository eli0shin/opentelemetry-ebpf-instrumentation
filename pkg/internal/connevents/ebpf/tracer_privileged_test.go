// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux && privileged_tests

package ebpf // import "go.opentelemetry.io/obi/pkg/internal/connevents/ebpf"

import (
	"io"
	"net"
	"runtime"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"

	"go.opentelemetry.io/obi/pkg/config"
	"go.opentelemetry.io/obi/pkg/ebpf/ringbuf"
	"go.opentelemetry.io/obi/pkg/internal/connevents"
)

const (
	serverIP = "10.99.0.1"
	clientIP = "10.99.0.2"

	clientSends = 1000
	serverSends = 2000
)

// conn is one connection with both ends in a test network namespace, whose
// two addresses keep it from being filtered out as loopback or self traffic.
type conn struct {
	client, server *net.TCPConn
}

func (c *conn) Close() {
	c.client.Close()
	c.server.Close()
}

// exchange sends clientSends bytes to the server and serverSends back, and
// reads both in full.
func (c *conn) exchange(t *testing.T) {
	t.Helper()
	_, err := c.client.Write(make([]byte, clientSends))
	require.NoError(t, err)
	_, err = io.ReadFull(c.server, make([]byte, clientSends))
	require.NoError(t, err)
	_, err = c.server.Write(make([]byte, serverSends))
	require.NoError(t, err)
	_, err = io.ReadFull(c.client, make([]byte, serverSends))
	require.NoError(t, err)
}

// testNetNS creates a network namespace with serverIP and clientIP on its
// loopback interface, and runs fn inside it.
func testNetNS(t *testing.T, fn func()) {
	t.Helper()
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	orig, err := netns.Get()
	require.NoError(t, err)
	defer orig.Close()

	ns, err := netns.New()
	require.NoError(t, err)
	defer func() {
		require.NoError(t, netns.Set(orig))
		ns.Close()
	}()

	lo, err := netlink.LinkByName("lo")
	require.NoError(t, err)
	require.NoError(t, netlink.LinkSetUp(lo))
	for _, ip := range []string{serverIP, clientIP} {
		addr, err := netlink.ParseAddr(ip + "/32")
		require.NoError(t, err)
		require.NoError(t, netlink.AddrAdd(lo, addr))
	}

	fn()
}

func listen(t *testing.T) *net.TCPListener {
	t.Helper()
	l, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.ParseIP(serverIP)})
	require.NoError(t, err)
	return l
}

func dial(t *testing.T, l *net.TCPListener) *conn {
	t.Helper()
	client, err := net.DialTCP("tcp4", &net.TCPAddr{IP: net.ParseIP(clientIP)}, l.Addr().(*net.TCPAddr))
	require.NoError(t, err)
	server, err := l.AcceptTCP()
	require.NoError(t, err)
	return &conn{client: client, server: server}
}

func localPort(c *net.TCPConn) uint16 {
	return uint16(c.LocalAddr().(*net.TCPAddr).Port)
}

func newTestTracer(t *testing.T) *Tracer {
	t.Helper()
	tr, err := NewTracer(&config.EBPFTracer{})
	require.NoError(t, err)
	t.Cleanup(func() { tr.Close() })
	return tr
}

// socketsOf returns the client's and the server's socket of c from a
// checkpoint, once both have seen all of the exchange acknowledged.
func socketsOf(t *testing.T, tr *Tracer, c *conn) (client, server connevents.Socket) {
	t.Helper()
	clientPort, serverPort := localPort(c.client), localPort(c.server)
	require.Eventually(t, func() bool {
		sockets, err := tr.Checkpoint()
		require.NoError(t, err)
		var foundClient, foundServer bool
		for _, s := range sockets {
			switch {
			case s.LocalPort == clientPort && s.RemotePort == serverPort:
				client, foundClient = s, true
			case s.LocalPort == serverPort && s.RemotePort == clientPort:
				server, foundServer = s, true
			}
		}
		return foundClient && foundServer &&
			client.BytesAcked >= clientSends && server.BytesAcked >= serverSends
	}, 5*time.Second, 10*time.Millisecond)
	return client, server
}

func assertEnds(t *testing.T, c *conn, client, server connevents.Socket) {
	t.Helper()
	assert.Equal(t, connevents.RoleClient, client.Role)
	assert.Equal(t, connevents.RoleServer, server.Role)

	assert.Equal(t, clientIP, client.LocalAddr.IP().String())
	assert.Equal(t, serverIP, client.RemoteAddr.IP().String())
	assert.Equal(t, serverIP, server.LocalAddr.IP().String())
	assert.Equal(t, clientIP, server.RemoteAddr.IP().String())
	assert.Equal(t, localPort(c.server), client.RemotePort)
	assert.Equal(t, localPort(c.client), server.RemotePort)

	assert.Equal(t, uint64(clientSends), client.BytesAcked)
	assert.Equal(t, uint64(serverSends), client.BytesReceived)
	assert.Equal(t, uint64(serverSends), server.BytesAcked)
	assert.Equal(t, uint64(clientSends), server.BytesReceived)
	assert.NotZero(t, client.NetNS)
	assert.NotEqual(t, client.ID, server.ID)
}

// readCloses reads close records until it has seen those of ids. The tracer
// sees every socket on the kernel, so it skips other connections' records.
func readCloses(t *testing.T, closes *ringbuf.Reader, ids ...uint64) map[uint64]connevents.Socket {
	t.Helper()
	wanted := map[uint64]bool{}
	for _, id := range ids {
		wanted[id] = true
	}

	closed := map[uint64]connevents.Socket{}
	closes.SetDeadline(time.Now().Add(5 * time.Second))
	for len(closed) < len(wanted) {
		rec, err := closes.Read()
		require.NoError(t, err)
		s, err := ParseRecord(rec.RawSample)
		require.NoError(t, err)
		if wanted[s.ID] {
			closed[s.ID] = s
		}
	}
	return closed
}

func TestTracerFindsConnectionsOpenAtStartup(t *testing.T) {
	var c *conn
	testNetNS(t, func() {
		l := listen(t)
		t.Cleanup(func() { l.Close() })
		c = dial(t, l)
	})
	t.Cleanup(c.Close)
	c.exchange(t)

	tr := newTestTracer(t)

	client, server := socketsOf(t, tr, c)
	assertEnds(t, c, client, server)
	assert.Equal(t, connevents.RoleSourceListener, client.RoleSource)
	assert.Equal(t, connevents.RoleSourceListener, server.RoleSource)
	assert.True(t, client.OpenedAt.IsZero())
	assert.True(t, server.OpenedAt.IsZero())
}

func TestTracerFollowsConnectionsFromHandshakeToClose(t *testing.T) {
	tr := newTestTracer(t)
	closes, err := ringbuf.NewReader(tr.ClosesMap())
	require.NoError(t, err)
	t.Cleanup(func() { closes.Close() })

	var c *conn
	testNetNS(t, func() {
		l := listen(t)
		t.Cleanup(func() { l.Close() })
		c = dial(t, l)
	})
	c.exchange(t)

	client, server := socketsOf(t, tr, c)
	assertEnds(t, c, client, server)
	assert.Equal(t, connevents.RoleSourceHandshake, client.RoleSource)
	assert.Equal(t, connevents.RoleSourceHandshake, server.RoleSource)
	assert.WithinDuration(t, time.Now(), client.OpenedAt, 10*time.Second)

	c.Close()

	closed := readCloses(t, closes, client.ID, server.ID)
	closedClient, closedServer := closed[client.ID], closed[server.ID]
	assertEnds(t, c, closedClient, closedServer)
	assert.Equal(t, uint64(clientSends), closedClient.BytesAcked)
	assert.Equal(t, uint64(serverSends), closedServer.BytesAcked)
	assert.Equal(t, connevents.CloseReasonNormal, closedClient.CloseReason)
	assert.Equal(t, connevents.CloseReasonNormal, closedServer.CloseReason)
	assert.False(t, closedClient.ClosedAt.Before(closedClient.OpenedAt))

	sockets, err := tr.Checkpoint()
	require.NoError(t, err)
	for _, s := range sockets {
		assert.NotContains(t, []uint64{client.ID, server.ID}, s.ID, "closed sockets keep no storage")
	}
}

func TestTracerReportsAResetConnection(t *testing.T) {
	tr := newTestTracer(t)
	closes, err := ringbuf.NewReader(tr.ClosesMap())
	require.NoError(t, err)
	t.Cleanup(func() { closes.Close() })

	var c *conn
	testNetNS(t, func() {
		l := listen(t)
		t.Cleanup(func() { l.Close() })
		c = dial(t, l)
	})
	c.exchange(t)
	client, server := socketsOf(t, tr, c)

	// Closing with a zero linger sends a reset instead of a FIN.
	require.NoError(t, c.client.SetLinger(0))
	require.NoError(t, c.client.Close())
	_, err = c.server.Read(make([]byte, 1))
	require.Error(t, err)
	require.NoError(t, c.server.Close())

	closed := readCloses(t, closes, client.ID, server.ID)
	assert.Equal(t, connevents.CloseReasonReset, closed[server.ID].CloseReason)
	assert.Equal(t, connevents.CloseReasonNormal, closed[client.ID].CloseReason, "the side that sent the reset saw no error")

	// No FIN moved either way, so nothing is subtracted for one.
	closedClient, closedServer := closed[client.ID], closed[server.ID]
	assert.Equal(t, uint64(clientSends), closedClient.BytesAcked)
	assert.Equal(t, uint64(serverSends), closedClient.BytesReceived)
	assert.Equal(t, uint64(serverSends), closedServer.BytesAcked)
	assert.Equal(t, uint64(clientSends), closedServer.BytesReceived)
}

func TestTracerSkipsLoopbackConnections(t *testing.T) {
	tr := newTestTracer(t)

	l, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	require.NoError(t, err)
	t.Cleanup(func() { l.Close() })
	client, err := net.DialTCP("tcp4", nil, l.Addr().(*net.TCPAddr))
	require.NoError(t, err)
	t.Cleanup(func() { client.Close() })
	server, err := l.AcceptTCP()
	require.NoError(t, err)
	t.Cleanup(func() { server.Close() })

	sockets, err := tr.Checkpoint()
	require.NoError(t, err)
	for _, s := range sockets {
		if s.LocalAddr.IP().IsLoopback() {
			assert.NotContains(t, []uint16{localPort(client), localPort(server)}, s.LocalPort)
		}
	}
}

func TestTracerCountsOnlyTheFinsThatMoved(t *testing.T) {
	tr := newTestTracer(t)
	closes, err := ringbuf.NewReader(tr.ClosesMap())
	require.NoError(t, err)
	t.Cleanup(func() { closes.Close() })

	var c *conn
	testNetNS(t, func() {
		l := listen(t)
		t.Cleanup(func() { l.Close() })
		c = dial(t, l)
	})
	t.Cleanup(func() { c.server.Close() })
	c.exchange(t)
	client, server := socketsOf(t, tr, c)

	// The client closes and the server doesn't. Once the server acknowledges
	// the client's FIN, the orphaned client goes from FIN_WAIT2 to time-wait
	// and closes, with its FIN sent and acknowledged and no FIN back.
	require.NoError(t, c.client.Close())
	_, err = c.server.Read(make([]byte, 1))
	require.ErrorIs(t, err, io.EOF)

	closedClient, ok := readCloses(t, closes, client.ID)[client.ID]
	require.True(t, ok, "the client's socket closed")
	assert.Equal(t, uint64(clientSends), closedClient.BytesAcked, "the client's FIN isn't payload")
	assert.Equal(t, uint64(serverSends), closedClient.BytesReceived, "no FIN came back")

	// The server stays in CLOSE_WAIT, with the client's FIN received.
	sockets, err := tr.Checkpoint()
	require.NoError(t, err)
	var found bool
	for _, s := range sockets {
		if s.ID != server.ID {
			continue
		}
		found = true
		assert.Equal(t, uint64(serverSends), s.BytesAcked)
		assert.Equal(t, uint64(clientSends), s.BytesReceived, "the client's FIN isn't payload")
	}
	assert.True(t, found, "the server's socket is still open")
}

// readFailure reads close records until it sees the failed connect attempt to
// server, and returns it with the failed attempts read before it. The tracer
// sees every socket on the kernel, so it skips other connections' records.
func readFailure(t *testing.T, closes *ringbuf.Reader, server *net.TCPAddr) (failed connevents.Socket, before []connevents.Socket) {
	t.Helper()
	closes.SetDeadline(time.Now().Add(5 * time.Second))
	for {
		rec, err := closes.Read()
		require.NoError(t, err)
		s, err := ParseRecord(rec.RawSample)
		require.NoError(t, err)
		if s.FailureReason == 0 {
			continue
		}
		if s.RemoteAddr.IP().Equal(server.IP) && int(s.RemotePort) == server.Port {
			return s, before
		}
		before = append(before, s)
	}
}

// closedPort returns a port on ip that nothing listens on.
func closedPort(t *testing.T, ip string) uint16 {
	t.Helper()
	l, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.ParseIP(ip)})
	require.NoError(t, err)
	port := uint16(l.Addr().(*net.TCPAddr).Port)
	require.NoError(t, l.Close())
	return port
}

func TestTracerReportsARefusedConnectAttempt(t *testing.T) {
	tr := newTestTracer(t)
	closes, err := ringbuf.NewReader(tr.ClosesMap())
	require.NoError(t, err)
	t.Cleanup(func() { closes.Close() })

	loopback := &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(closedPort(t, "127.0.0.1"))}
	_, err = net.DialTCP("tcp4", nil, loopback)
	require.Error(t, err)

	var server *net.TCPAddr
	testNetNS(t, func() {
		server = &net.TCPAddr{IP: net.ParseIP(serverIP), Port: int(closedPort(t, serverIP))}
		_, err := net.DialTCP("tcp4", &net.TCPAddr{IP: net.ParseIP(clientIP)}, server)
		require.Error(t, err)
	})

	failed, before := readFailure(t, closes, server)
	for _, s := range before {
		assert.False(t, s.RemoteAddr.IP().IsLoopback() && int(s.RemotePort) == loopback.Port,
			"a loopback attempt was reported")
	}
	assert.Equal(t, connevents.FailureReasonRefused, failed.FailureReason)
	assert.Equal(t, connevents.RoleClient, failed.Role)
	assert.Equal(t, clientIP, failed.LocalAddr.IP().String())
	assert.Equal(t, serverIP, failed.RemoteAddr.IP().String())
	assert.NotZero(t, failed.NetNS)

	sockets, err := tr.Checkpoint()
	require.NoError(t, err)
	for _, s := range sockets {
		assert.NotEqual(t, server.Port, int(s.RemotePort), "a failed attempt keeps no storage")
	}
}

func TestTracerReportsAnAbortedConnectAttemptAsOther(t *testing.T) {
	tr := newTestTracer(t)
	closes, err := ringbuf.NewReader(tr.ClosesMap())
	require.NoError(t, err)
	t.Cleanup(func() { closes.Close() })

	// A route through the loopback interface to an address no interface
	// holds: the SYN is dropped, and the dial gives up before any answer.
	server := &net.TCPAddr{IP: net.ParseIP("10.99.0.3"), Port: 443}
	testNetNS(t, func() {
		lo, err := netlink.LinkByName("lo")
		require.NoError(t, err)
		dst := &net.IPNet{IP: server.IP, Mask: net.CIDRMask(32, 32)}
		require.NoError(t, netlink.RouteAdd(&netlink.Route{LinkIndex: lo.Attrs().Index, Dst: dst}))

		d := net.Dialer{
			LocalAddr: &net.TCPAddr{IP: net.ParseIP(clientIP)},
			Timeout:   200 * time.Millisecond,
		}
		_, err = d.Dial("tcp4", server.String())
		require.Error(t, err)
	})

	failed, _ := readFailure(t, closes, server)
	assert.Equal(t, connevents.FailureReasonOther, failed.FailureReason)
	assert.Equal(t, connevents.RoleClient, failed.Role)
	assert.Equal(t, clientIP, failed.LocalAddr.IP().String())
}
