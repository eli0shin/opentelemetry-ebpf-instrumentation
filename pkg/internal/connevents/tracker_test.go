// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package connevents

import (
	"net"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/obi/pkg/internal/pipe"
)

var (
	start     = time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)
	interval  = time.Minute
	heartbeat = 5 * time.Minute
)

func ip(s string) pipe.IPAddr {
	return pipe.IPAddr(net.ParseIP(s).To16())
}

func tickAt(n int) time.Time {
	return start.Add(time.Duration(n) * interval)
}

// clientSocket is a client's socket of a connection to 10.0.0.2:443.
func clientSocket(id uint64, sent, received uint64) Socket {
	return Socket{
		ID:            id,
		Role:          RoleClient,
		RoleSource:    RoleSourceHandshake,
		LocalAddr:     ip("10.0.0.1"),
		RemoteAddr:    ip("10.0.0.2"),
		LocalPort:     40000,
		RemotePort:    443,
		NetNS:         4026531840,
		OpenedAt:      start.Add(10 * time.Second),
		BytesAcked:    sent,
		BytesReceived: received,
	}
}

// serverSocket is a server's socket at 10.0.0.2:443, reached from 10.0.0.1.
func serverSocket(id uint64, sent, received uint64) Socket {
	return Socket{
		ID:            id,
		Role:          RoleServer,
		RoleSource:    RoleSourceHandshake,
		LocalAddr:     ip("10.0.0.2"),
		RemoteAddr:    ip("10.0.0.1"),
		LocalPort:     443,
		RemotePort:    40000,
		OpenedAt:      start.Add(10 * time.Second),
		BytesAcked:    sent,
		BytesReceived: received,
	}
}

func closedAt(s Socket, at time.Time, reason CloseReason) *Socket {
	s.ClosedAt = at
	s.CloseReason = reason
	return &s
}

func TestFirstCheckpointOpensAConnectionWithItsBytesSinceTheHandshake(t *testing.T) {
	tr := NewTracker(start, interval, heartbeat)

	records := tr.Tick(tickAt(1), []Socket{clientSocket(1, 100, 200)})

	require.Len(t, records, 1)
	r := records[0]
	assert.Equal(t, EventOpened, r.Event)
	assert.Equal(t, tickAt(1), r.Time)
	assert.Equal(t, uint64(1), r.ID)
	assert.Equal(t, RoleClient, r.Role)
	assert.Equal(t, RoleSourceHandshake, r.RoleSource)
	assert.False(t, r.Preexisting)
	assert.Equal(t, start.Add(10*time.Second), r.OpenedAt)
	assert.Equal(t, Counter{Delta: 100, Total: 100}, r.FromClient)
	assert.Equal(t, Counter{Delta: 200, Total: 200}, r.FromServer)

	assert.Equal(t, "10.0.0.1", r.Attrs.SrcAddr.IP().String(), "the client is the source")
	assert.Equal(t, uint16(40000), r.Attrs.SrcPort)
	assert.Equal(t, "10.0.0.2", r.Attrs.DstAddr.IP().String(), "the server is the destination")
	assert.Equal(t, uint16(443), r.Attrs.DstPort)
}

func TestServerSocketStatesBytesFromTheConnectionsPointOfView(t *testing.T) {
	tr := NewTracker(start, interval, heartbeat)

	records := tr.Tick(tickAt(1), []Socket{serverSocket(1, 300, 50)})

	require.Len(t, records, 1)
	r := records[0]
	assert.Equal(t, RoleServer, r.Role)
	assert.Equal(t, Counter{Delta: 50, Total: 50}, r.FromClient)
	assert.Equal(t, Counter{Delta: 300, Total: 300}, r.FromServer)
	assert.Equal(t, "10.0.0.1", r.Attrs.SrcAddr.IP().String())
	assert.Equal(t, uint16(40000), r.Attrs.SrcPort)
	assert.Equal(t, "10.0.0.2", r.Attrs.DstAddr.IP().String())
	assert.Equal(t, uint16(443), r.Attrs.DstPort)
}

func TestConnectionOpenAtStartupOpensWithZeroDeltas(t *testing.T) {
	tr := NewTracker(start, interval, heartbeat)
	s := clientSocket(1, 5000, 7000)
	s.RoleSource = RoleSourceListener
	s.OpenedAt = time.Time{}

	records := tr.Tick(start, []Socket{s})

	require.Len(t, records, 1)
	r := records[0]
	assert.Equal(t, EventOpened, r.Event)
	assert.True(t, r.Preexisting)
	assert.Equal(t, RoleSourceListener, r.RoleSource)
	assert.Equal(t, start, r.OpenedAt, "opened at the agent's start")
	assert.Equal(t, Counter{Delta: 0, Total: 5000}, r.FromClient)
	assert.Equal(t, Counter{Delta: 0, Total: 7000}, r.FromServer)
}

func TestCheckpointCarriesBytesSincePreviousRecord(t *testing.T) {
	tr := NewTracker(start, interval, heartbeat)
	tr.Tick(tickAt(1), []Socket{clientSocket(1, 100, 200)})

	records := tr.Tick(tickAt(2), []Socket{clientSocket(1, 150, 260)})

	require.Len(t, records, 1)
	r := records[0]
	assert.Equal(t, EventCheckpoint, r.Event)
	assert.Equal(t, tickAt(2), r.Time)
	assert.Equal(t, Counter{Delta: 50, Total: 150}, r.FromClient)
	assert.Equal(t, Counter{Delta: 60, Total: 260}, r.FromServer)
}

func TestIdleConnectionSendsAHeartbeatEveryFiveMinutes(t *testing.T) {
	tr := NewTracker(start, interval, heartbeat)
	tr.Tick(tickAt(1), []Socket{clientSocket(1, 100, 200)})

	for n := 2; n <= 5; n++ {
		assert.Empty(t, tr.Tick(tickAt(n), []Socket{clientSocket(1, 100, 200)}), "tick %d", n)
	}

	records := tr.Tick(tickAt(6), []Socket{clientSocket(1, 100, 200)})
	require.Len(t, records, 1)
	assert.Equal(t, EventCheckpoint, records[0].Event)
	assert.Equal(t, Counter{Delta: 0, Total: 100}, records[0].FromClient)

	assert.Empty(t, tr.Tick(tickAt(7), []Socket{clientSocket(1, 100, 200)}), "the heartbeat restarts the idle count")
}

func TestMovingBytesRestartsTheIdleCount(t *testing.T) {
	tr := NewTracker(start, interval, heartbeat)
	tr.Tick(tickAt(1), []Socket{clientSocket(1, 100, 200)})
	tr.Tick(tickAt(2), []Socket{clientSocket(1, 100, 200)})
	tr.Tick(tickAt(3), []Socket{clientSocket(1, 100, 200)})
	require.Len(t, tr.Tick(tickAt(4), []Socket{clientSocket(1, 101, 200)}), 1)

	for n := 5; n <= 8; n++ {
		assert.Empty(t, tr.Tick(tickAt(n), []Socket{clientSocket(1, 101, 200)}), "tick %d", n)
	}
	assert.Len(t, tr.Tick(tickAt(9), []Socket{clientSocket(1, 101, 200)}), 1)
}

func TestReportedConnectionClosesWithBytesSinceItsLastRecord(t *testing.T) {
	tr := NewTracker(start, interval, heartbeat)
	tr.Tick(tickAt(1), []Socket{clientSocket(1, 100, 200)})
	tr.Tick(tickAt(2), []Socket{clientSocket(1, 150, 260)})

	r := tr.Close(closedAt(clientSocket(1, 170, 300), tickAt(2).Add(30*time.Second), CloseReasonNormal))

	require.NotNil(t, r)
	assert.Equal(t, EventClosed, r.Event)
	assert.Equal(t, tickAt(2).Add(30*time.Second), r.Time)
	assert.Equal(t, Counter{Delta: 20, Total: 170}, r.FromClient)
	assert.Equal(t, Counter{Delta: 40, Total: 300}, r.FromServer)
	assert.Equal(t, 140*time.Second, r.Duration)
	assert.Equal(t, CloseReasonNormal, r.CloseReason)

	assert.Empty(t, tr.Tick(tickAt(3), nil), "a closed connection sends nothing more")
}

func TestShortConnectionsFoldIntoASummaryAtTheNextCheckpoint(t *testing.T) {
	tr := NewTracker(start, interval, heartbeat)

	first := clientSocket(1, 10, 20)
	first.OpenedAt = start.Add(5 * time.Second)
	assert.Nil(t, tr.Close(closedAt(first, start.Add(7*time.Second), CloseReasonNormal)))

	second := clientSocket(2, 30, 40)
	second.LocalPort = 40001
	second.OpenedAt = start.Add(20 * time.Second)
	assert.Nil(t, tr.Close(closedAt(second, start.Add(25*time.Second), CloseReasonReset)))

	other := clientSocket(3, 1, 1)
	other.RemotePort = 80
	assert.Nil(t, tr.Close(closedAt(other, start.Add(30*time.Second), CloseReasonNormal)))

	records := tr.Tick(tickAt(1), nil)

	require.Len(t, records, 2)
	byPort := map[uint16]*Record{}
	for _, r := range records {
		byPort[r.Attrs.DstPort] = r
	}

	r := byPort[443]
	require.NotNil(t, r)
	assert.Equal(t, EventSummary, r.Event)
	assert.Equal(t, tickAt(1), r.Time)
	assert.Equal(t, RoleClient, r.Role)
	assert.Equal(t, uint64(2), r.Count)
	assert.Equal(t, uint64(1), r.ResetCount)
	assert.Equal(t, 2*time.Second, r.DurationMin)
	assert.Equal(t, 5*time.Second, r.DurationMax)
	assert.Equal(t, 7*time.Second, r.DurationSum)
	assert.Equal(t, Counter{Delta: 40, Total: 40}, r.FromClient)
	assert.Equal(t, Counter{Delta: 60, Total: 60}, r.FromServer)
	assert.Equal(t, "10.0.0.1", r.Attrs.SrcAddr.IP().String())
	assert.Zero(t, r.Attrs.SrcPort, "a summary has no client port")
	assert.Zero(t, r.ID)

	assert.Equal(t, uint64(1), byPort[80].Count)

	assert.Empty(t, tr.Tick(tickAt(2), nil), "summaries are sent once")
}

func TestSummaryGroupsTheTwoRolesApart(t *testing.T) {
	tr := NewTracker(start, interval, heartbeat)
	tr.Close(closedAt(clientSocket(1, 10, 20), start.Add(20*time.Second), CloseReasonNormal))
	tr.Close(closedAt(serverSocket(2, 20, 10), start.Add(20*time.Second), CloseReasonNormal))

	records := tr.Tick(tickAt(1), nil)

	require.Len(t, records, 2)
	assert.NotEqual(t, records[0].Role, records[1].Role)
	for _, r := range records {
		assert.Equal(t, Counter{Delta: 10, Total: 10}, r.FromClient)
		assert.Equal(t, Counter{Delta: 20, Total: 20}, r.FromServer)
	}
}

// ownedSocket is a client's closed socket, opened by pid in a cgroup named
// names.
func ownedSocket(id uint64, pid uint32, comm string, names OwnerNames) *Socket {
	s := clientSocket(id, 10, 20)
	s.LocalPort += uint16(id)
	s.Owner = Owner{PID: pid, Comm: comm, CgroupID: 7}
	s.OwnerNames = names
	return closedAt(s, start.Add(20*time.Second), CloseReasonNormal)
}

func TestSummaryFoldsTheProcessesOfAPodIntoOneRow(t *testing.T) {
	tr := NewTracker(start, interval, heartbeat)
	pod := OwnerNames{ContainerID: "c1", PodName: "web-abc", PodNamespace: "default"}
	tr.Close(ownedSocket(1, 100, "nginx", pod))
	tr.Close(ownedSocket(2, 101, "nginx", pod))
	sidecar := pod
	sidecar.ContainerID = "c2"
	tr.Close(ownedSocket(3, 200, "envoy", sidecar))

	records := tr.Tick(tickAt(1), nil)

	require.Len(t, records, 1, "every container of the pod folds into one row")
	r := records[0]
	assert.Equal(t, uint64(3), r.Count)
	assert.Equal(t, OwnerNames{PodName: "web-abc", PodNamespace: "default"}, r.OwnerNames)
	assert.Equal(t, Owner{}, r.Owner, "a row folding several processes names none")
}

func TestSummaryFoldsTheProcessesOfAUnitIntoOneRow(t *testing.T) {
	tr := NewTracker(start, interval, heartbeat)
	unit := OwnerNames{Unit: "postgresql.service"}
	tr.Close(ownedSocket(1, 100, "postgres", unit))
	tr.Close(ownedSocket(2, 101, "postgres", unit))

	records := tr.Tick(tickAt(1), nil)

	require.Len(t, records, 1)
	assert.Equal(t, uint64(2), records[0].Count)
	assert.Equal(t, unit, records[0].OwnerNames)
	assert.Equal(t, Owner{}, records[0].Owner)
}

func TestSummaryFoldsAContainerWithoutAKnownPodByItsContainer(t *testing.T) {
	tr := NewTracker(start, interval, heartbeat)
	tr.Close(ownedSocket(1, 100, "app", OwnerNames{ContainerID: "c1"}))
	tr.Close(ownedSocket(2, 101, "app", OwnerNames{ContainerID: "c1"}))
	tr.Close(ownedSocket(3, 200, "app", OwnerNames{ContainerID: "c2"}))

	records := tr.Tick(tickAt(1), nil)

	counts := map[string]uint64{}
	for _, r := range records {
		counts[r.OwnerNames.ContainerID] = r.Count
		assert.Equal(t, Owner{}, r.Owner)
	}
	assert.Equal(t, map[string]uint64{"c1": 2, "c2": 1}, counts)
}

func TestSummaryFoldsDockerInsideAnLXCContainerAsTheLXCContainer(t *testing.T) {
	tr := NewTracker(start, interval, heartbeat)
	tr.Close(ownedSocket(1, 100, "immich", OwnerNames{ContainerID: "c1", Unit: "lxc/147"}))
	tr.Close(ownedSocket(2, 200, "postgres", OwnerNames{ContainerID: "c2", Unit: "lxc/147"}))

	records := tr.Tick(tickAt(1), nil)

	require.Len(t, records, 1, "the LXC container's Docker containers fold into one row")
	assert.Equal(t, uint64(2), records[0].Count)
	assert.Equal(t, OwnerNames{Unit: "lxc/147"}, records[0].OwnerNames)
	assert.Equal(t, Owner{}, records[0].Owner)
}

func TestSummaryFoldsAnUnnamedOwnerByItsProcess(t *testing.T) {
	tr := NewTracker(start, interval, heartbeat)
	tr.Close(ownedSocket(1, 100, "curl", OwnerNames{}))
	tr.Close(ownedSocket(2, 100, "curl", OwnerNames{}))
	tr.Close(ownedSocket(3, 200, "wget", OwnerNames{}))

	records := tr.Tick(tickAt(1), nil)

	counts := map[Owner]uint64{}
	for _, r := range records {
		counts[r.Owner] = r.Count
	}
	assert.Equal(t, map[Owner]uint64{
		{PID: 100, Comm: "curl"}: 2,
		{PID: 200, Comm: "wget"}: 1,
	}, counts)
}

func TestFailedAttemptsFoldByOwner(t *testing.T) {
	tr := NewTracker(start, interval, heartbeat)
	for i, names := range []OwnerNames{{Unit: "a.service"}, {Unit: "a.service"}, {Unit: "b.service"}} {
		f := failedAttempt(40000+uint16(i), 443, FailureReasonRefused)
		f.Owner = Owner{PID: 100 + uint32(i), Comm: "app"}
		f.OwnerNames = names
		tr.Close(f)
	}

	records := tr.Tick(tickAt(1), nil)

	counts := map[string]uint64{}
	for _, r := range records {
		assert.Equal(t, EventFailed, r.Event)
		assert.Equal(t, Owner{}, r.Owner)
		counts[r.OwnerNames.Unit] = r.Count
	}
	assert.Equal(t, map[string]uint64{"a.service": 2, "b.service": 1}, counts)
}

func TestIndividualRecordsCarryTheirOwner(t *testing.T) {
	tr := NewTracker(start, interval, heartbeat)
	s := serverSocket(1, 100, 200)
	opened := tr.Tick(tickAt(1), []Socket{s})
	require.Len(t, opened, 1)
	assert.Equal(t, Owner{}, opened[0].Owner, "the accepting task isn't known yet")

	// The accepting task reaches the socket's storage after the first checkpoint.
	s.Owner = Owner{PID: 42, Comm: "nginx", CgroupID: 9}
	s.OwnerNames = OwnerNames{Unit: "nginx.service"}
	s.BytesAcked = 300
	checkpoint := tr.Tick(tickAt(2), []Socket{s})
	require.Len(t, checkpoint, 1)
	assert.Equal(t, s.Owner, checkpoint[0].Owner, "a connection's own records keep its process")
	assert.Equal(t, s.OwnerNames, checkpoint[0].OwnerNames)

	closed := tr.Close(closedAt(s, tickAt(3), CloseReasonNormal))
	require.NotNil(t, closed)
	assert.Equal(t, s.Owner, closed.Owner)
	assert.Equal(t, s.OwnerNames, closed.OwnerNames)
}

func TestConnectionMissingFromTwoCheckpointsIsForgotten(t *testing.T) {
	tr := NewTracker(start, interval, heartbeat)
	tr.Tick(tickAt(1), []Socket{clientSocket(1, 100, 200)})
	tr.Tick(tickAt(2), nil)
	tr.Tick(tickAt(3), nil)

	assert.Nil(t, tr.Close(closedAt(clientSocket(1, 100, 200), tickAt(3), CloseReasonNormal)),
		"its late close folds instead of closing a forgotten connection")
}

func TestConnectionMissingFromOneCheckpointStillCloses(t *testing.T) {
	tr := NewTracker(start, interval, heartbeat)
	tr.Tick(tickAt(1), []Socket{clientSocket(1, 100, 200)})
	tr.Tick(tickAt(2), nil)

	r := tr.Close(closedAt(clientSocket(1, 100, 200), tickAt(2), CloseReasonNormal))
	require.NotNil(t, r)
	assert.Equal(t, EventClosed, r.Event)
}

func TestConnectionOpenAtStartupThatClosesBeforeTheFirstCheckpointFoldsWithZeroDeltas(t *testing.T) {
	tr := NewTracker(start, interval, heartbeat)
	s := clientSocket(1, 5000, 7000)
	s.RoleSource = RoleSourceListener
	s.OpenedAt = time.Time{}

	assert.Nil(t, tr.Close(closedAt(s, start.Add(10*time.Second), CloseReasonNormal)))
	records := tr.Tick(tickAt(1), nil)

	require.Len(t, records, 1)
	r := records[0]
	assert.Equal(t, EventSummary, r.Event)
	assert.Equal(t, Counter{Delta: 0, Total: 5000}, r.FromClient)
	assert.Equal(t, Counter{Delta: 0, Total: 7000}, r.FromServer)
	assert.Equal(t, 10*time.Second, r.DurationSum, "it counts from the agent's start")
}

// failedAttempt is a client's connect attempt to 10.0.0.2 from port localPort
// that never established.
func failedAttempt(localPort, serverPort uint16, reason FailureReason) *Socket {
	return &Socket{
		Role:          RoleClient,
		LocalAddr:     ip("10.0.0.1"),
		RemoteAddr:    ip("10.0.0.2"),
		LocalPort:     localPort,
		RemotePort:    serverPort,
		FailureReason: reason,
	}
}

func TestFailedAttemptsFoldByGroupAndReason(t *testing.T) {
	tr := NewTracker(start, interval, heartbeat)
	assert.Nil(t, tr.Close(failedAttempt(40000, 443, FailureReasonRefused)))
	assert.Nil(t, tr.Close(failedAttempt(40001, 443, FailureReasonRefused)))
	assert.Nil(t, tr.Close(failedAttempt(40002, 443, FailureReasonTimedOut)))
	assert.Nil(t, tr.Close(failedAttempt(40003, 80, FailureReasonRefused)))

	records := tr.Tick(tickAt(1), nil)

	require.Len(t, records, 3)
	type group struct {
		port   uint16
		reason FailureReason
	}
	byGroup := map[group]*Record{}
	for _, r := range records {
		assert.Equal(t, EventFailed, r.Event)
		assert.Equal(t, tickAt(1), r.Time)
		assert.Equal(t, RoleClient, r.Role)
		assert.Equal(t, "10.0.0.1", r.Attrs.SrcAddr.IP().String())
		assert.Equal(t, "10.0.0.2", r.Attrs.DstAddr.IP().String())
		assert.Zero(t, r.Attrs.SrcPort, "a failure has no client port")
		byGroup[group{r.Attrs.DstPort, r.FailureReason}] = r
	}
	require.Contains(t, byGroup, group{443, FailureReasonRefused})
	assert.Equal(t, uint64(2), byGroup[group{443, FailureReasonRefused}].Count)
	require.Contains(t, byGroup, group{443, FailureReasonTimedOut})
	assert.Equal(t, uint64(1), byGroup[group{443, FailureReasonTimedOut}].Count)
	require.Contains(t, byGroup, group{80, FailureReasonRefused})
	assert.Equal(t, uint64(1), byGroup[group{80, FailureReasonRefused}].Count)

	assert.Empty(t, tr.Tick(tickAt(2), nil), "failures are sent once")
}

func TestFailedAttemptsAreNotSummaries(t *testing.T) {
	tr := NewTracker(start, interval, heartbeat)
	tr.Close(closedAt(clientSocket(1, 10, 20), start.Add(20*time.Second), CloseReasonNormal))
	tr.Close(failedAttempt(40001, 443, FailureReasonRefused))

	records := tr.Tick(tickAt(1), nil)

	require.Len(t, records, 2)
	events := []EventName{records[0].Event, records[1].Event}
	assert.ElementsMatch(t, []EventName{EventSummary, EventFailed}, events)
	for _, r := range records {
		assert.Equal(t, uint64(1), r.Count)
	}
}

func TestFailedAttemptsGroupTheTwoRolesApart(t *testing.T) {
	tr := NewTracker(start, interval, heartbeat)
	client := failedAttempt(40000, 443, FailureReasonReset)
	server := &Socket{
		Role:          RoleServer,
		LocalAddr:     ip("10.0.0.2"),
		RemoteAddr:    ip("10.0.0.1"),
		LocalPort:     443,
		RemotePort:    40000,
		FailureReason: FailureReasonReset,
	}
	tr.Close(client)
	tr.Close(server)

	records := tr.Tick(tickAt(1), nil)

	require.Len(t, records, 2)
	assert.NotEqual(t, records[0].Role, records[1].Role)
	for _, r := range records {
		assert.Equal(t, "10.0.0.1", r.Attrs.SrcAddr.IP().String(), "both name the same client")
		assert.Equal(t, uint16(443), r.Attrs.DstPort)
	}
}

func hello(t *testing.T, id uint64, serverName string) *ClientHello {
	t.Helper()
	return &ClientHello{ID: id, Data: clientHello(t, serverName)}
}

func TestClientHelloNamesTheConnectionsRecords(t *testing.T) {
	tr := NewTracker(start, interval, heartbeat)
	tr.ClientHello(hello(t, 1, "grafana.home.arpa"))

	opened := tr.Tick(tickAt(1), []Socket{clientSocket(1, 100, 200)})
	checkpoint := tr.Tick(tickAt(2), []Socket{clientSocket(1, 150, 250)})
	closed := tr.Close(closedAt(clientSocket(1, 150, 250), tickAt(2).Add(time.Second), CloseReasonNormal))

	require.Len(t, opened, 1)
	require.Len(t, checkpoint, 1)
	require.NotNil(t, closed)
	for _, r := range []*Record{opened[0], checkpoint[0], closed} {
		assert.Equal(t, "grafana.home.arpa", r.ServerName, r.Event)
	}
	assert.Empty(t, tr.serverNames, "the name goes with its connection")
}

func TestClientHelloNamesTheSummaryOfShortConnections(t *testing.T) {
	tr := NewTracker(start, interval, heartbeat)

	for id, name := range map[uint64]string{1: "a.example", 2: "a.example", 3: "b.example"} {
		s := clientSocket(id, 10, 20)
		s.LocalPort += uint16(id)
		tr.ClientHello(hello(t, id, name))
		assert.Nil(t, tr.Close(closedAt(s, start.Add(20*time.Second), CloseReasonNormal)))
	}
	tr.Close(closedAt(clientSocket(4, 10, 20), start.Add(20*time.Second), CloseReasonNormal))

	records := tr.Tick(tickAt(1), nil)

	counts := map[string]uint64{}
	for _, r := range records {
		counts[r.ServerName] += r.Count
	}
	assert.Equal(t, map[string]uint64{"a.example": 2, "b.example": 1, "": 1}, counts,
		"connections to one address group apart by server name")
	assert.Empty(t, tr.serverNames)
}

func TestFirstSendThatIsNoClientHelloNamesNothing(t *testing.T) {
	tr := NewTracker(start, interval, heartbeat)
	tr.ClientHello(&ClientHello{ID: 1, Data: []byte("GET / HTTP/1.1\r\n\r\n")})

	records := tr.Tick(tickAt(1), []Socket{clientSocket(1, 100, 200)})

	require.Len(t, records, 1)
	assert.Empty(t, records[0].ServerName)
}

func TestServerNameOfAConnectionNeverSeenIsForgotten(t *testing.T) {
	tr := NewTracker(start, interval, heartbeat)
	tr.ClientHello(hello(t, 1, "grafana.home.arpa"))

	tr.Tick(tickAt(1), nil)
	assert.Len(t, tr.serverNames, 1, "its close can still come")

	tr.Tick(tickAt(2), nil)
	assert.Empty(t, tr.serverNames)
}

// withTCP is s with the given TCP health.
func withTCP(s Socket, tcp TCPStats) Socket {
	s.TCP = tcp
	return s
}

// retransmitting is a socket's TCP health after n retransmits of 100 bytes
// each, one of them by timeout, and drops segments dropped on receive.
func retransmitting(n, drops uint64) TCPStats {
	return TCPStats{
		RTT:                2 * time.Millisecond,
		RTTVariation:       500 * time.Microsecond,
		RTTMin:             time.Millisecond,
		Retransmits:        n,
		RetransmittedBytes: 100 * n,
		RTOs:               min(n, 1),
		Drops:              drops,
	}
}

func TestOpenedRecordCarriesTheTCPHealthSinceTheHandshake(t *testing.T) {
	tr := NewTracker(start, interval, heartbeat)

	records := tr.Tick(tickAt(1), []Socket{withTCP(clientSocket(1, 100, 200), retransmitting(2, 3))})

	require.Len(t, records, 1)
	assert.Equal(t, TCPHealth{
		RTT:                2 * time.Millisecond,
		RTTVariation:       500 * time.Microsecond,
		RTTMin:             time.Millisecond,
		Retransmits:        Counter{Delta: 2, Total: 2},
		RetransmittedBytes: Counter{Delta: 200, Total: 200},
		RTOs:               Counter{Delta: 1, Total: 1},
		Drops:              Counter{Delta: 3, Total: 3},
	}, records[0].TCP)
}

func TestConnectionOpenAtStartupOpensWithZeroTCPDeltas(t *testing.T) {
	tr := NewTracker(start, interval, heartbeat)
	s := withTCP(clientSocket(1, 5000, 7000), retransmitting(4, 5))
	s.RoleSource = RoleSourceListener

	records := tr.Tick(start, []Socket{s})

	require.Len(t, records, 1)
	assert.Equal(t, Counter{Delta: 0, Total: 4}, records[0].TCP.Retransmits)
	assert.Equal(t, Counter{Delta: 0, Total: 400}, records[0].TCP.RetransmittedBytes)
	assert.Equal(t, Counter{Delta: 0, Total: 1}, records[0].TCP.RTOs)
	assert.Equal(t, Counter{Delta: 0, Total: 5}, records[0].TCP.Drops)
}

func TestCheckpointAndCloseCarryTCPCountersSinceThePreviousRecord(t *testing.T) {
	tr := NewTracker(start, interval, heartbeat)
	tr.Tick(tickAt(1), []Socket{withTCP(clientSocket(1, 100, 200), retransmitting(1, 1))})

	records := tr.Tick(tickAt(2), []Socket{withTCP(clientSocket(1, 150, 260), retransmitting(3, 4))})
	require.Len(t, records, 1)
	assert.Equal(t, Counter{Delta: 2, Total: 3}, records[0].TCP.Retransmits)
	assert.Equal(t, Counter{Delta: 200, Total: 300}, records[0].TCP.RetransmittedBytes)
	assert.Equal(t, Counter{Delta: 0, Total: 1}, records[0].TCP.RTOs)
	assert.Equal(t, Counter{Delta: 3, Total: 4}, records[0].TCP.Drops)

	r := tr.Close(closedAt(withTCP(clientSocket(1, 170, 300), retransmitting(6, 4)), tickAt(2).Add(time.Second), CloseReasonNormal))
	require.NotNil(t, r)
	assert.Equal(t, Counter{Delta: 3, Total: 6}, r.TCP.Retransmits)
	assert.Equal(t, Counter{Delta: 0, Total: 4}, r.TCP.Drops)
	assert.Equal(t, 2*time.Millisecond, r.TCP.RTT)
}

func TestStalledConnectionChecksInWhenItRetransmits(t *testing.T) {
	tr := NewTracker(start, interval, heartbeat)
	tr.Tick(tickAt(1), []Socket{clientSocket(1, 100, 200)})

	records := tr.Tick(tickAt(2), []Socket{withTCP(clientSocket(1, 100, 200), retransmitting(2, 0))})

	require.Len(t, records, 1, "retransmits moved, though no bytes did")
	assert.Equal(t, EventCheckpoint, records[0].Event)
	assert.Equal(t, Counter{Delta: 0, Total: 100}, records[0].FromClient)
	assert.Equal(t, Counter{Delta: 2, Total: 2}, records[0].TCP.Retransmits)

	assert.Empty(t, tr.Tick(tickAt(3), []Socket{withTCP(clientSocket(1, 100, 200), retransmitting(2, 0))}),
		"nothing moved since")
}

func TestConnectionDroppingSegmentsChecksIn(t *testing.T) {
	tr := NewTracker(start, interval, heartbeat)
	tr.Tick(tickAt(1), []Socket{clientSocket(1, 100, 200)})

	records := tr.Tick(tickAt(2), []Socket{withTCP(clientSocket(1, 100, 200), retransmitting(0, 7))})

	require.Len(t, records, 1, "drops moved, though no bytes did")
	assert.Equal(t, Counter{Delta: 7, Total: 7}, records[0].TCP.Drops)
}

func TestSummarySumsTheTCPDeltasAndKeepsEachRTT(t *testing.T) {
	tr := NewTracker(start, interval, heartbeat)

	first := withTCP(clientSocket(1, 10, 20), retransmitting(1, 2))
	first.TCP.RTT = 3 * time.Millisecond
	tr.Close(closedAt(first, start.Add(10*time.Second), CloseReasonNormal))

	second := withTCP(clientSocket(2, 10, 20), retransmitting(2, 0))
	second.LocalPort = 40001
	second.TCP.RTT = 5 * time.Millisecond
	tr.Close(closedAt(second, start.Add(20*time.Second), CloseReasonNormal))

	preexisting := withTCP(clientSocket(3, 10, 20), retransmitting(8, 8))
	preexisting.LocalPort = 40002
	preexisting.RoleSource = RoleSourceListener
	preexisting.TCP.RTT = 4 * time.Millisecond
	tr.Close(closedAt(preexisting, start.Add(30*time.Second), CloseReasonNormal))

	records := tr.Tick(tickAt(1), nil)

	require.Len(t, records, 1)
	r := records[0]
	assert.Equal(t, uint64(3), r.Count)
	assert.Equal(t, uint64(3), r.TCP.Retransmits.Delta, "a connection open at startup adds no deltas")
	assert.Equal(t, uint64(300), r.TCP.RetransmittedBytes.Delta)
	assert.Equal(t, uint64(2), r.TCP.RTOs.Delta)
	assert.Equal(t, uint64(2), r.TCP.Drops.Delta)
	assert.Equal(t, []time.Duration{3 * time.Millisecond, 5 * time.Millisecond, 4 * time.Millisecond}, r.RTTs)
}

func TestFailedAttemptsSumTheirSYNRetransmits(t *testing.T) {
	tr := NewTracker(start, interval, heartbeat)
	for port, retries := range map[uint16]uint64{40000: 2, 40001: 3} {
		s := failedAttempt(port, 443, FailureReasonTimedOut)
		s.TCP.Retransmits = retries
		tr.Close(s)
	}

	records := tr.Tick(tickAt(1), nil)

	require.Len(t, records, 1)
	assert.Equal(t, uint64(2), records[0].Count)
	assert.Equal(t, uint64(5), records[0].SYNRetransmits)
}

func TestSummaryLeavesOutTheRTTOfAConnectionWithNoSample(t *testing.T) {
	tr := NewTracker(start, interval, heartbeat)

	measured := withTCP(clientSocket(1, 10, 20), retransmitting(0, 0))
	measured.TCP.RTT = 3 * time.Millisecond
	tr.Close(closedAt(measured, start.Add(10*time.Second), CloseReasonNormal))

	unmeasured := clientSocket(2, 10, 20)
	unmeasured.LocalPort = 40001
	tr.Close(closedAt(unmeasured, start.Add(20*time.Second), CloseReasonNormal))

	records := tr.Tick(tickAt(1), nil)

	require.Len(t, records, 1)
	assert.Equal(t, uint64(2), records[0].Count)
	assert.Equal(t, []time.Duration{3 * time.Millisecond}, records[0].RTTs, "an RTT of 0 is no sample")
}
