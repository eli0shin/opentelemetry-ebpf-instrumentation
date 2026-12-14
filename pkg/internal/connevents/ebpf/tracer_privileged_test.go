// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux && privileged_tests

package ebpf // import "go.opentelemetry.io/obi/pkg/internal/connevents/ebpf"

import (
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
	"unsafe"

	"github.com/cilium/ebpf"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"

	"go.opentelemetry.io/obi/pkg/config"
	"go.opentelemetry.io/obi/pkg/ebpf/ringbuf"
	"go.opentelemetry.io/obi/pkg/internal/connevents"
	"go.opentelemetry.io/obi/pkg/internal/ebpf/kprobe"
)

const (
	serverIP = "10.99.0.1"
	clientIP = "10.99.0.2"

	clientSends = 1000
	serverSends = 2000
)

// Locking the main goroutine to the main thread keeps every test off the
// thread-group leader, so a test that renames its locked thread never renames
// the process.
func init() {
	runtime.LockOSThread()
}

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

func newEventsReader(t *testing.T, tr *Tracer) *ringbuf.Reader {
	t.Helper()
	events, err := ringbuf.NewReader(tr.EventsMap())
	require.NoError(t, err)
	t.Cleanup(func() { events.Close() })
	return events
}

// readCloses reads events until it has seen the close records of ids, and
// returns those and the ClientHellos of ids before them. The tracer sees every
// socket on the kernel, so it skips other connections' events.
func readCloses(t *testing.T, events *ringbuf.Reader, ids ...uint64) (map[uint64]connevents.Socket, map[uint64][]*connevents.ClientHello) {
	t.Helper()
	wanted := map[uint64]bool{}
	for _, id := range ids {
		wanted[id] = true
	}

	closed := map[uint64]connevents.Socket{}
	hellos := map[uint64][]*connevents.ClientHello{}
	events.SetDeadline(time.Now().Add(5 * time.Second))
	for len(closed) < len(wanted) {
		rec, err := events.Read()
		require.NoError(t, err)
		ev, err := ParseEvent(rec.RawSample)
		require.NoError(t, err)
		switch {
		case ev.Closed != nil && wanted[ev.Closed.ID]:
			closed[ev.Closed.ID] = *ev.Closed
		case ev.ClientHello != nil && wanted[ev.ClientHello.ID]:
			hellos[ev.ClientHello.ID] = append(hellos[ev.ClientHello.ID], ev.ClientHello)
		}
	}
	return closed, hellos
}

// initialPIDNamespace is the kernel's fixed inode of the initial PID namespace
// (PROC_PID_INIT_INO).
const initialPIDNamespace = "pid:[4026531836]"

// selfOwner is the owner the tracer records for a socket this test process
// opened, accepted or held.
func selfOwner(t *testing.T) connevents.Owner {
	t.Helper()
	pidNS, err := os.Readlink("/proc/self/ns/pid")
	require.NoError(t, err)
	require.Equal(t, initialPIDNamespace, pidNS,
		"the tracer records host PIDs, so run the test in the host's PID namespace (docker run --pid=host)")

	comm, err := os.ReadFile("/proc/self/comm")
	require.NoError(t, err)

	cgroups, err := os.ReadFile("/proc/self/cgroup")
	require.NoError(t, err)
	var cgroupPath string
	for line := range strings.Lines(string(cgroups)) {
		if p, ok := strings.CutPrefix(line, "0::"); ok {
			cgroupPath = strings.TrimSpace(p)
		}
	}
	require.NotEmpty(t, cgroupPath, "the test runs on cgroup v2")
	var cgroup unix.Stat_t
	require.NoError(t, unix.Stat(filepath.Join("/sys/fs/cgroup", cgroupPath), &cgroup))

	return connevents.Owner{
		PID:      uint32(os.Getpid()),
		Comm:     strings.TrimSpace(string(comm)),
		CgroupID: cgroup.Ino,
	}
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

	owner := selfOwner(t)
	assert.Equal(t, owner, client.Owner, "the walk records the task holding the socket")
	assert.Equal(t, owner, server.Owner, "the walk records the task holding the socket")
}

func TestTracerFollowsConnectionsFromHandshakeToClose(t *testing.T) {
	tr := newTestTracer(t)
	events := newEventsReader(t, tr)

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

	owner := selfOwner(t)
	assert.Equal(t, owner, client.Owner, "the connecting task owns the client")
	assert.Equal(t, owner, server.Owner, "the accepting task owns the server")

	c.Close()

	closed, _ := readCloses(t, events, client.ID, server.ID)
	closedClient, closedServer := closed[client.ID], closed[server.ID]
	assertEnds(t, c, closedClient, closedServer)
	assert.Equal(t, uint64(clientSends), closedClient.BytesAcked)
	assert.Equal(t, uint64(serverSends), closedServer.BytesAcked)
	assert.Equal(t, connevents.CloseReasonNormal, closedClient.CloseReason)
	assert.Equal(t, connevents.CloseReasonNormal, closedServer.CloseReason)
	assert.False(t, closedClient.ClosedAt.Before(closedClient.OpenedAt))
	assert.Equal(t, owner, closedClient.Owner)
	assert.Equal(t, owner, closedServer.Owner)

	sockets, err := tr.Checkpoint()
	require.NoError(t, err)
	for _, s := range sockets {
		assert.NotContains(t, []uint64{client.ID, server.ID}, s.ID, "closed sockets keep no storage")
	}
}

func TestTracerReportsAResetConnection(t *testing.T) {
	tr := newTestTracer(t)
	events := newEventsReader(t, tr)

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
	_, err := c.server.Read(make([]byte, 1))
	require.Error(t, err)
	require.NoError(t, c.server.Close())

	closed, _ := readCloses(t, events, client.ID, server.ID)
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
	events := newEventsReader(t, tr)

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
	_, err := c.server.Read(make([]byte, 1))
	require.ErrorIs(t, err, io.EOF)

	closes, _ := readCloses(t, events, client.ID)
	closedClient, ok := closes[client.ID]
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

// readFailure reads events until it sees the failed connect attempt to server,
// and returns it with the failed attempts read before it. The tracer sees every
// socket on the kernel, so it skips other connections' events.
func readFailure(t *testing.T, events *ringbuf.Reader, server *net.TCPAddr) (failed connevents.Socket, before []connevents.Socket) {
	t.Helper()
	events.SetDeadline(time.Now().Add(5 * time.Second))
	for {
		rec, err := events.Read()
		require.NoError(t, err)
		ev, err := ParseEvent(rec.RawSample)
		require.NoError(t, err)
		if ev.Closed == nil || ev.Closed.FailureReason == 0 {
			continue
		}
		s := *ev.Closed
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
	events := newEventsReader(t, tr)

	loopback := &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(closedPort(t, "127.0.0.1"))}
	_, err := net.DialTCP("tcp4", nil, loopback)
	require.Error(t, err)

	var server *net.TCPAddr
	testNetNS(t, func() {
		server = &net.TCPAddr{IP: net.ParseIP(serverIP), Port: int(closedPort(t, serverIP))}
		_, err := net.DialTCP("tcp4", &net.TCPAddr{IP: net.ParseIP(clientIP)}, server)
		require.Error(t, err)
	})

	failed, before := readFailure(t, events, server)
	for _, s := range before {
		assert.False(t, s.RemoteAddr.IP().IsLoopback() && int(s.RemotePort) == loopback.Port,
			"a loopback attempt was reported")
	}
	assert.Equal(t, connevents.FailureReasonRefused, failed.FailureReason)
	assert.Equal(t, connevents.RoleClient, failed.Role)
	assert.Equal(t, clientIP, failed.LocalAddr.IP().String())
	assert.Equal(t, serverIP, failed.RemoteAddr.IP().String())
	assert.NotZero(t, failed.NetNS)
	assert.Equal(t, selfOwner(t), failed.Owner, "the connecting task owns the attempt")

	sockets, err := tr.Checkpoint()
	require.NoError(t, err)
	for _, s := range sockets {
		assert.NotEqual(t, server.Port, int(s.RemotePort), "a failed attempt keeps no storage")
	}
}

func TestTracerReportsAnAbortedConnectAttemptAsOther(t *testing.T) {
	tr := newTestTracer(t)
	events := newEventsReader(t, tr)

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

	failed, _ := readFailure(t, events, server)
	assert.Equal(t, connevents.FailureReasonOther, failed.FailureReason)
	assert.Equal(t, connevents.RoleClient, failed.Role)
	assert.Equal(t, clientIP, failed.LocalAddr.IP().String())
}

// clientHello returns the first send of a Go TLS client connecting to
// serverName.
func clientHello(t *testing.T, serverName string) []byte {
	t.Helper()
	client, server := net.Pipe()
	t.Cleanup(func() { server.Close() })

	go func() {
		conn := tls.Client(client, &tls.Config{ServerName: serverName, MinVersion: tls.VersionTLS12})
		_ = conn.Handshake()
	}()

	buf := make([]byte, 64*1024)
	n, err := server.Read(buf)
	require.NoError(t, err)
	client.Close()
	return buf[:n]
}

func socketIDs(t *testing.T, tr *Tracer, c *conn) (client, server uint64) {
	t.Helper()
	clientPort, serverPort := localPort(c.client), localPort(c.server)
	sockets, err := tr.Checkpoint()
	require.NoError(t, err)
	for _, s := range sockets {
		switch {
		case s.LocalPort == clientPort && s.RemotePort == serverPort:
			client = s.ID
		case s.LocalPort == serverPort && s.RemotePort == clientPort:
			server = s.ID
		}
	}
	require.NotZero(t, client)
	require.NotZero(t, server)
	return client, server
}

func TestTracerReportsOnlyTheClientsFirstSend(t *testing.T) {
	tr := newTestTracer(t)
	events := newEventsReader(t, tr)

	var c *conn
	testNetNS(t, func() {
		l := listen(t)
		t.Cleanup(func() { l.Close() })
		c = dial(t, l)
	})
	clientID, serverID := socketIDs(t, tr, c)

	hello := clientHello(t, "sni.test.example")
	for _, w := range []*net.TCPConn{c.client, c.client, c.server} {
		_, err := w.Write(hello)
		require.NoError(t, err)
	}
	c.Close()

	_, hellos := readCloses(t, events, clientID, serverID)
	require.Len(t, hellos[clientID], 1, "a client reports its first send only")
	assert.Empty(t, hellos[serverID], "a server reports no sends")

	captured := hellos[clientID][0].Data
	assert.Equal(t, hello[:min(len(hello), len(BpfConnClientHelloEventT{}.Data))], captured)
	name, ok := connevents.ServerNameFromClientHello(captured)
	require.True(t, ok)
	assert.Equal(t, "sni.test.example", name)
}

func TestTracerSkipsAFirstSendThatIsNoClientHello(t *testing.T) {
	tr := newTestTracer(t)
	events := newEventsReader(t, tr)

	var c *conn
	testNetNS(t, func() {
		l := listen(t)
		t.Cleanup(func() { l.Close() })
		c = dial(t, l)
	})
	clientID, serverID := socketIDs(t, tr, c)

	c.exchange(t)
	c.Close()

	_, hellos := readCloses(t, events, clientID, serverID)
	assert.Empty(t, hellos)
}

// cookie is the kernel's socket cookie of c, which the tracer uses as its id.
func cookie(t *testing.T, c *net.TCPConn) uint64 {
	t.Helper()
	raw, err := c.SyscallConn()
	require.NoError(t, err)
	var id uint64
	var sockErr error
	require.NoError(t, raw.Control(func(fd uintptr) {
		id, sockErr = unix.GetsockoptUint64(int(fd), unix.SOL_SOCKET, unix.SO_COOKIE)
	}))
	require.NoError(t, sockErr)
	return id
}

func TestTracerOwnsAConnectionThatClosesBeforeAnyCheckpoint(t *testing.T) {
	tr := newTestTracer(t)
	events := newEventsReader(t, tr)

	var c *conn
	testNetNS(t, func() {
		l := listen(t)
		t.Cleanup(func() { l.Close() })
		c = dial(t, l)
	})
	c.exchange(t)
	clientID, serverID := cookie(t, c.client), cookie(t, c.server)
	c.Close()

	closed, _ := readCloses(t, events, clientID, serverID)
	owner := selfOwner(t)
	assert.Equal(t, owner, closed[clientID].Owner, "the connecting task owns the client")
	assert.Equal(t, owner, closed[serverID].Owner, "the close takes the accepting task")
}

func TestTracerKeepsAConnectInProgressOutOfCheckpoints(t *testing.T) {
	tr := newTestTracer(t)
	events := newEventsReader(t, tr)

	// As in the aborted attempt above, the SYN is dropped, so the connect
	// stays in SYN_SENT until the socket closes.
	server := &net.TCPAddr{IP: net.ParseIP("10.99.0.3"), Port: 443}
	var fd int
	testNetNS(t, func() {
		lo, err := netlink.LinkByName("lo")
		require.NoError(t, err)
		dst := &net.IPNet{IP: server.IP, Mask: net.CIDRMask(32, 32)}
		require.NoError(t, netlink.RouteAdd(&netlink.Route{LinkIndex: lo.Attrs().Index, Dst: dst}))

		fd, err = unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_NONBLOCK, 0)
		require.NoError(t, err)
		require.NoError(t, unix.Bind(fd, &unix.SockaddrInet4{Addr: [4]byte(net.ParseIP(clientIP).To4())}))
		err = unix.Connect(fd, &unix.SockaddrInet4{Port: server.Port, Addr: [4]byte(server.IP.To4())})
		require.ErrorIs(t, err, unix.EINPROGRESS)
	})

	sockets, err := tr.Checkpoint()
	require.NoError(t, err)
	for _, s := range sockets {
		assert.False(t, s.RemoteAddr.IP().Equal(server.IP), "a connect in progress isn't a connection yet")
	}

	require.NoError(t, unix.Close(fd))
	failed, _ := readFailure(t, events, server)
	assert.Equal(t, connevents.FailureReasonOther, failed.FailureReason)
	assert.Equal(t, selfOwner(t), failed.Owner, "the connecting task owns the attempt")
}

func TestTracerNamesTheOwnerAfterItsProcessNotItsThread(t *testing.T) {
	tr := newTestTracer(t)
	events := newEventsReader(t, tr)

	// testNetNS runs on a locked thread, so connect() and accept() run on the
	// renamed thread.
	var c *conn
	testNetNS(t, func() {
		name := make([]byte, 16)
		require.NoError(t, unix.Prctl(unix.PR_GET_NAME, uintptr(unsafe.Pointer(&name[0])), 0, 0, 0))
		renamed := []byte("worker-thread\x00")
		require.NoError(t, unix.Prctl(unix.PR_SET_NAME, uintptr(unsafe.Pointer(&renamed[0])), 0, 0, 0))
		defer func() {
			require.NoError(t, unix.Prctl(unix.PR_SET_NAME, uintptr(unsafe.Pointer(&name[0])), 0, 0, 0))
		}()

		l := listen(t)
		t.Cleanup(func() { l.Close() })
		c = dial(t, l)
	})
	clientID, serverID := cookie(t, c.client), cookie(t, c.server)
	c.Close()

	closed, _ := readCloses(t, events, clientID, serverID)
	owner := selfOwner(t)
	assert.Equal(t, owner, closed[clientID].Owner, "the connecting thread's process names the client's owner")
	assert.Equal(t, owner, closed[serverID].Owner, "the accepting thread's process names the server's owner")
}

func TestTracerRunsWithoutTheKprobesWhenTheyAreRefused(t *testing.T) {
	var refused []string
	t.Cleanup(func() { attachKprobe = kprobe.Attach })
	attachKprobe = func(symbol string, _ *ebpf.Program, _ bool) (io.Closer, error) {
		refused = append(refused, symbol)
		return nil, fmt.Errorf("injected kprobe refusal: %w", unix.EACCES)
	}

	var preexisting *conn
	testNetNS(t, func() {
		l := listen(t)
		t.Cleanup(func() { l.Close() })
		preexisting = dial(t, l)
	})
	t.Cleanup(preexisting.Close)
	preexisting.exchange(t)

	tr := newTestTracer(t)
	assert.ElementsMatch(t, []string{"tcp_sendmsg", "tcp_sendmsg_locked", "inet_csk_accept"}, refused)
	events := newEventsReader(t, tr)

	client, server := socketsOf(t, tr, preexisting)
	assertEnds(t, preexisting, client, server)
	assert.Equal(t, connevents.RoleSourceListener, client.RoleSource, "the startup walk still runs")

	var c *conn
	testNetNS(t, func() {
		l := listen(t)
		t.Cleanup(func() { l.Close() })
		c = dial(t, l)
	})
	_, err := c.client.Write(clientHello(t, "sni.test.example"))
	require.NoError(t, err)

	clientID, serverID := socketIDs(t, tr, c)
	c.Close()

	closed, hellos := readCloses(t, events, clientID, serverID)
	assert.Empty(t, hellos, "TLS server names need the send kprobes")
	assert.Equal(t, connevents.RoleSourceHandshake, closed[clientID].RoleSource)
	assert.Equal(t, connevents.RoleServer, closed[serverID].Role)
	assert.Equal(t, selfOwner(t), closed[clientID].Owner, "the tracepoint still owns the client at connect")
	assert.Zero(t, closed[serverID].Owner, "accept-side owners need the accept probe")

	var refusedServer *net.TCPAddr
	testNetNS(t, func() {
		refusedServer = &net.TCPAddr{IP: net.ParseIP(serverIP), Port: int(closedPort(t, serverIP))}
		_, err := net.DialTCP("tcp4", &net.TCPAddr{IP: net.ParseIP(clientIP)}, refusedServer)
		require.Error(t, err)
	})
	failed, _ := readFailure(t, events, refusedServer)
	assert.Equal(t, connevents.FailureReasonRefused, failed.FailureReason)
}

// listenWith listens on addr, with or without MPTCP. Go listens with MPTCP by
// default where the kernel enables it.
func listenWith(t *testing.T, addr string, mptcp bool) *net.TCPListener {
	t.Helper()
	var lc net.ListenConfig
	lc.SetMultipathTCP(mptcp)
	l, err := lc.Listen(t.Context(), "tcp4", addr)
	require.NoError(t, err)
	t.Cleanup(func() { l.Close() })

	tl := l.(*net.TCPListener)
	if mptcp && listenerProtocol(t, tl) != unix.IPPROTO_MPTCP {
		t.Skip("the kernel doesn't enable MPTCP")
	}
	return tl
}

func listenerProtocol(t *testing.T, l *net.TCPListener) int {
	t.Helper()
	raw, err := l.SyscallConn()
	require.NoError(t, err)
	var protocol int
	var sockErr error
	require.NoError(t, raw.Control(func(fd uintptr) {
		protocol, sockErr = unix.GetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_PROTOCOL)
	}))
	require.NoError(t, sockErr)
	return protocol
}

func listenerCookie(t *testing.T, l *net.TCPListener) uint64 {
	t.Helper()
	raw, err := l.SyscallConn()
	require.NoError(t, err)
	var id uint64
	var sockErr error
	require.NoError(t, raw.Control(func(fd uintptr) {
		id, sockErr = unix.GetsockoptUint64(int(fd), unix.SOL_SOCKET, unix.SO_COOKIE)
	}))
	require.NoError(t, sockErr)
	return id
}

func listenerPort(l *net.TCPListener) uint16 {
	return uint16(l.Addr().(*net.TCPAddr).Port)
}

// currentNetNS returns the inode of the calling thread's network namespace.
// Run it on a locked thread, such as inside testNetNS.
func currentNetNS(t *testing.T) uint32 {
	t.Helper()
	var st unix.Stat_t
	require.NoError(t, unix.Stat("/proc/thread-self/ns/net", &st))
	return uint32(st.Ino)
}

// listenersOn returns the listeners the startup walk found on port in netns.
// Ports are per network namespace, and the walk sees them all.
func listenersOn(tr *Tracer, netns uint32, port uint16) []connevents.Listener {
	var found []connevents.Listener
	for _, l := range tr.Listeners() {
		if l.NetNS == netns && l.Port == port {
			found = append(found, l)
		}
	}
	return found
}

// readListenerUntilStopped reads listener events until the one reporting that
// id stopped listening, and returns them all. The tracer sees every socket on
// the kernel, so it skips other events.
func readListenerUntilStopped(t *testing.T, events *ringbuf.Reader, id uint64) []connevents.Listener {
	t.Helper()
	var read []connevents.Listener
	events.SetDeadline(time.Now().Add(5 * time.Second))
	for {
		rec, err := events.Read()
		require.NoError(t, err)
		ev, err := ParseEvent(rec.RawSample)
		require.NoError(t, err)
		if ev.Listener == nil {
			continue
		}
		read = append(read, *ev.Listener)
		if ev.Listener.ID == id && ev.Listener.State == connevents.ListenerStopped {
			return read
		}
	}
}

func TestTracerFindsListenersOpenAtStartup(t *testing.T) {
	for _, mptcp := range []bool{false, true} {
		t.Run(fmt.Sprintf("mptcp=%t", mptcp), func(t *testing.T) {
			var l *net.TCPListener
			var netns uint32
			testNetNS(t, func() {
				l = listenWith(t, serverIP+":0", mptcp)
				netns = currentNetNS(t)
			})

			tr := newTestTracer(t)

			found := listenersOn(tr, netns, listenerPort(l))
			require.Len(t, found, 1, "an MPTCP listener is reported once, as its MPTCP socket")
			got := found[0]
			assert.Equal(t, listenerCookie(t, l), got.ID)
			assert.Equal(t, connevents.ListenerListening, got.State)
			assert.True(t, got.Time.IsZero())
			assert.Equal(t, serverIP, got.Addr.IP().String())
			assert.Equal(t, selfOwner(t), got.Owner, "the walk records the task holding the socket")
		})
	}
}

// agentNetNS returns the inode of the test process's own network namespace,
// which testNetNS never changes for the process.
func agentNetNS(t *testing.T) uint32 {
	t.Helper()
	var st unix.Stat_t
	require.NoError(t, unix.Stat("/proc/self/ns/net", &st))
	return uint32(st.Ino)
}

// The walk's iter/tcp pass also sees the TCP listeners in the agent's own
// network namespace, without an owner.
func TestTracerFindsListenersInItsOwnNetworkNamespace(t *testing.T) {
	l := listenWith(t, "127.0.0.1:0", false)

	tr := newTestTracer(t)

	found := listenersOn(tr, agentNetNS(t), listenerPort(l))
	require.Len(t, found, 2, "the task_file and tcp passes each find it")
	for _, got := range found {
		assert.Equal(t, listenerCookie(t, l), got.ID)
		assert.Equal(t, "127.0.0.1", got.Addr.IP().String())
	}
	assert.Equal(t, selfOwner(t), found[0].Owner, "the task_file pass runs first")
	assert.Zero(t, found[1].Owner)
}

// The tcp pass sees only an MPTCP listener's TCP subflow, which isn't reported:
// the task_file pass reports its MPTCP socket.
func TestTracerSkipsTheSubflowOfAnMPTCPListener(t *testing.T) {
	l := listenWith(t, "127.0.0.1:0", true)

	tr := newTestTracer(t)

	found := listenersOn(tr, agentNetNS(t), listenerPort(l))
	require.Len(t, found, 1)
	assert.Equal(t, listenerCookie(t, l), found[0].ID)
	assert.Equal(t, selfOwner(t), found[0].Owner)
}

func TestTracerReportsListenersStartingAndStopping(t *testing.T) {
	for _, mptcp := range []bool{false, true} {
		t.Run(fmt.Sprintf("mptcp=%t", mptcp), func(t *testing.T) {
			tr := newTestTracer(t)
			events := newEventsReader(t, tr)

			var l *net.TCPListener
			var netns uint32
			testNetNS(t, func() {
				l = listenWith(t, ":0", mptcp)
				netns = currentNetNS(t)
			})
			id, port := listenerCookie(t, l), listenerPort(l)
			require.NoError(t, l.Close())

			var started []connevents.Listener
			var stopped connevents.Listener
			for _, ev := range readListenerUntilStopped(t, events, id) {
				switch {
				case ev.State == connevents.ListenerListening && ev.NetNS == netns && ev.Port == port:
					started = append(started, ev)
				case ev.State == connevents.ListenerStopped && ev.ID == id:
					stopped = ev
				}
			}

			require.Len(t, started, 1, "an MPTCP listener's subflow isn't reported")
			assert.Equal(t, id, started[0].ID)
			assert.Equal(t, "0.0.0.0", started[0].Addr.IP().String(), "a wildcard bind")
			assert.Equal(t, selfOwner(t), started[0].Owner, "the task calling listen() owns it")
			assert.WithinDuration(t, time.Now(), started[0].Time, 10*time.Second)

			assert.False(t, stopped.Time.Before(started[0].Time))
		})
	}
}

// socketByID returns the socket id from a checkpoint.
func socketByID(tr *Tracer, id uint64) (connevents.Socket, bool) {
	sockets, err := tr.Checkpoint()
	if err != nil {
		return connevents.Socket{}, false
	}
	for _, s := range sockets {
		if s.ID == id {
			return s, true
		}
	}
	return connevents.Socket{}, false
}

// addNetem puts a netem qdisc on the loopback interface of the test network
// namespace, which both ends of its connections share, and returns a function
// that removes it. Call both inside testNetNS.
func addNetem(t *testing.T, attrs netlink.NetemQdiscAttrs) (remove func()) {
	t.Helper()
	lo, err := netlink.LinkByName("lo")
	require.NoError(t, err)
	qdisc := netlink.NewNetem(netlink.QdiscAttrs{
		LinkIndex: lo.Attrs().Index,
		Handle:    netlink.MakeHandle(1, 0),
		Parent:    netlink.HANDLE_ROOT,
	}, attrs)
	require.NoError(t, netlink.QdiscAdd(qdisc))
	return func() { require.NoError(t, netlink.QdiscDel(qdisc)) }
}

func TestTracerReadsTheRTTOfEachEnd(t *testing.T) {
	tr := newTestTracer(t)
	events := newEventsReader(t, tr)

	var c *conn
	testNetNS(t, func() {
		l := listen(t)
		t.Cleanup(func() { l.Close() })
		c = dial(t, l)
	})
	c.exchange(t)

	client, server := socketsOf(t, tr, c)
	for _, s := range []connevents.Socket{client, server} {
		assert.Positive(t, s.TCP.RTT, "role %s", s.Role)
		assert.Positive(t, s.TCP.RTTMin, "role %s", s.Role)
	}

	c.Close()
	closed, _ := readCloses(t, events, client.ID, server.ID)
	assert.Positive(t, closed[client.ID].TCP.RTT, "the close reads the RTT too")
	assert.Positive(t, closed[server.ID].TCP.RTT, "the close reads the RTT too")
}

func TestTracerCountsTheRetransmitsOfAStalledConnection(t *testing.T) {
	tr := newTestTracer(t)

	testNetNS(t, func() {
		l := listen(t)
		t.Cleanup(func() { l.Close() })
		c := dial(t, l)
		t.Cleanup(c.Close)
		c.exchange(t)
		clientID, _ := socketIDs(t, tr, c)

		removeLoss := addNetem(t, netlink.NetemQdiscAttrs{Loss: 100})
		_, err := c.client.Write(make([]byte, clientSends))
		require.NoError(t, err)

		var stalled connevents.Socket
		require.Eventually(t, func() bool {
			var ok bool
			stalled, ok = socketByID(tr, clientID)
			return ok && stalled.TCP.RTOs > 0
		}, 10*time.Second, 50*time.Millisecond, "the retransmission timer fires")
		assert.Equal(t, uint64(clientSends), stalled.BytesAcked, "nothing more was acknowledged")
		assert.GreaterOrEqual(t, stalled.TCP.Retransmits, stalled.TCP.RTOs)
		assert.GreaterOrEqual(t, stalled.TCP.RetransmittedBytes, uint64(clientSends))

		removeLoss()
		_, err = io.ReadFull(c.server, make([]byte, clientSends))
		require.NoError(t, err)
	})
}

func TestTracerCountsTheSegmentsEachEndDrops(t *testing.T) {
	tr := newTestTracer(t)

	testNetNS(t, func() {
		l := listen(t)
		t.Cleanup(func() { l.Close() })
		c := dial(t, l)
		t.Cleanup(c.Close)
		clientID, serverID := socketIDs(t, tr, c)

		// Each segment arrives twice, and its receiver drops the copy as old
		// data.
		removeDuplicates := addNetem(t, netlink.NetemQdiscAttrs{Duplicate: 100})
		c.exchange(t)

		for _, id := range []uint64{clientID, serverID} {
			require.Eventually(t, func() bool {
				s, ok := socketByID(tr, id)
				return ok && s.TCP.Drops > 0
			}, 5*time.Second, 10*time.Millisecond, "socket %d drops the copies it receives", id)
		}

		removeDuplicates()
	})
}

func TestTracerCountsTheSYNRetriesOfAFailedConnectAttempt(t *testing.T) {
	tr := newTestTracer(t)
	events := newEventsReader(t, tr)

	// As in the aborted attempt above, the SYN is dropped. The dial outlasts
	// the initial 1 s retransmission timeout, so the SYN is sent again.
	server := &net.TCPAddr{IP: net.ParseIP("10.99.0.3"), Port: 443}
	testNetNS(t, func() {
		lo, err := netlink.LinkByName("lo")
		require.NoError(t, err)
		dst := &net.IPNet{IP: server.IP, Mask: net.CIDRMask(32, 32)}
		require.NoError(t, netlink.RouteAdd(&netlink.Route{LinkIndex: lo.Attrs().Index, Dst: dst}))

		d := net.Dialer{
			LocalAddr: &net.TCPAddr{IP: net.ParseIP(clientIP)},
			Timeout:   1500 * time.Millisecond,
		}
		_, err = d.Dial("tcp4", server.String())
		require.Error(t, err)
	})

	failed, _ := readFailure(t, events, server)
	assert.Equal(t, uint64(1), failed.TCP.Retransmits, "one SYN retry, at 1 s")
}

func TestTracerLeavesTheRTTOfASocketWithNoSampleAtZero(t *testing.T) {
	tr := newTestTracer(t)

	testNetNS(t, func() {
		// Without timestamps, a handshake whose SYN was sent again gives the
		// client no RTT sample (Karn's rule), and an idle client takes none
		// after it.
		require.NoError(t, os.WriteFile("/proc/sys/net/ipv4/tcp_timestamps", []byte("0"), 0o644))

		// A backlog of 0 holds one connection, so the server drops the second
		// client's SYN until the first is accepted.
		fd, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM, 0)
		require.NoError(t, err)
		t.Cleanup(func() { unix.Close(fd) })
		require.NoError(t, unix.Bind(fd, &unix.SockaddrInet4{Addr: [4]byte(net.ParseIP(serverIP).To4())}))
		require.NoError(t, unix.Listen(fd, 0))
		sa, err := unix.Getsockname(fd)
		require.NoError(t, err)
		server := &net.TCPAddr{IP: net.ParseIP(serverIP), Port: sa.(*unix.SockaddrInet4).Port}

		first, err := net.DialTCP("tcp4", &net.TCPAddr{IP: net.ParseIP(clientIP)}, server)
		require.NoError(t, err)
		t.Cleanup(func() { first.Close() })

		retried, err := unix.Socket(unix.AF_INET, unix.SOCK_STREAM|unix.SOCK_NONBLOCK, 0)
		require.NoError(t, err)
		t.Cleanup(func() { unix.Close(retried) })
		require.NoError(t, unix.Bind(retried, &unix.SockaddrInet4{Addr: [4]byte(net.ParseIP(clientIP).To4())}))
		err = unix.Connect(retried, &unix.SockaddrInet4{Port: server.Port, Addr: [4]byte(server.IP.To4())})
		require.ErrorIs(t, err, unix.EINPROGRESS)

		// The second SYN arrives while the queue is full, and is dropped.
		time.Sleep(300 * time.Millisecond)
		accepted, _, err := unix.Accept(fd)
		require.NoError(t, err)
		t.Cleanup(func() { unix.Close(accepted) })

		// The retried SYN, at 1 s, finds room.
		fds := []unix.PollFd{{Fd: int32(retried), Events: unix.POLLOUT}}
		n, err := unix.Poll(fds, 5000)
		require.NoError(t, err)
		require.Equal(t, 1, n, "the connect completes")
		soErr, err := unix.GetsockoptInt(retried, unix.SOL_SOCKET, unix.SO_ERROR)
		require.NoError(t, err)
		require.Zero(t, soErr)
		id, err := unix.GetsockoptUint64(retried, unix.SOL_SOCKET, unix.SO_COOKIE)
		require.NoError(t, err)

		s, ok := socketByID(tr, id)
		require.True(t, ok)
		require.Equal(t, uint64(1), s.TCP.Retransmits, "the SYN was sent again")
		assert.Zero(t, s.TCP.RTT)
		assert.Zero(t, s.TCP.RTTVariation, "not tcp_init_sock's 1 s placeholder")
		assert.Zero(t, s.TCP.RTTMin, "not rtt_min's ~0U placeholder")
	})
}

// sendToClosedUDPPort sends datagrams from clientIP to a port on serverIP that
// nothing listens on, from an unconnected socket so no ICMP error stops it.
func sendToClosedUDPPort(t *testing.T, datagrams int) {
	t.Helper()
	l, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP(serverIP)})
	require.NoError(t, err)
	closed := l.LocalAddr().(*net.UDPAddr)
	require.NoError(t, l.Close())

	client, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.ParseIP(clientIP)})
	require.NoError(t, err)
	defer client.Close()
	for range datagrams {
		_, err := client.WriteToUDP([]byte("dropped"), closed)
		require.NoError(t, err)
	}
}

// dropsBetween sums the packets the tracer drained, until it has seen want,
// dropped from src to dst for reason over transport.
func dropsBetween(t *testing.T, tr *Tracer, src, dst, reason, transport string, want uint64) {
	t.Helper()
	var packets uint64
	require.Eventually(t, func() bool {
		drops, err := tr.Drops()
		require.NoError(t, err)
		for _, d := range drops {
			if d.Attrs.SrcAddr.IP().String() == src && d.Attrs.DstAddr.IP().String() == dst &&
				d.Reason == reason && d.Transport == transport {
				packets += d.Packets
			}
		}
		return packets >= want
	}, 5*time.Second, 10*time.Millisecond)
	assert.Equal(t, want, packets)
}

func TestTracerCountsDroppedPacketsByReasonAndEnds(t *testing.T) {
	tr := newTestTracer(t)

	const datagrams = 5
	testNetNS(t, func() {
		sendToClosedUDPPort(t, datagrams)
	})

	dropsBetween(t, tr, clientIP, serverIP, "no_socket", "udp", datagrams)

	drops, err := tr.Drops()
	require.NoError(t, err)
	for _, d := range drops {
		assert.False(t, d.Attrs.SrcAddr.IP().String() == clientIP && d.Attrs.DstAddr.IP().String() == serverIP,
			"a drained drop is counted again: %+v", d)
	}
}

func TestTracerRunsWithoutDropsWhenTheKernelNamesNoReasons(t *testing.T) {
	t.Cleanup(func() { readDropReasons = kernelDropReasons })
	readDropReasons = func() (dropReasonNames, error) {
		return nil, errors.New("injected: no drop reasons")
	}

	tr := newTestTracer(t)
	events := newEventsReader(t, tr)

	testNetNS(t, func() {
		sendToClosedUDPPort(t, 1)
	})
	drops, err := tr.Drops()
	require.NoError(t, err)
	assert.Empty(t, drops)

	var c *conn
	testNetNS(t, func() {
		l := listen(t)
		t.Cleanup(func() { l.Close() })
		c = dial(t, l)
	})
	c.exchange(t)
	clientID, serverID := socketIDs(t, tr, c)
	c.Close()

	closed, _ := readCloses(t, events, clientID, serverID)
	assert.Equal(t, uint64(clientSends), closed[clientID].BytesAcked, "connections are still reported")
}
