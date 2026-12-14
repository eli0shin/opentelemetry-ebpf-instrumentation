// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package connevents // import "go.opentelemetry.io/obi/pkg/internal/connevents"

import (
	"time"

	"go.opentelemetry.io/obi/pkg/internal/pipe"
)

// forgetAfterTicks drops a connection that two checkpoints in a row didn't
// see, in case its close event was lost. A close event that is only late
// arrives well within that time.
const forgetAfterTicks = 2

// Tracker decides which records each checkpoint and each close produce.
//
// A connection alive at a checkpoint is reported individually: an opened
// record at the first checkpoint that sees it, a checkpoint record whenever its
// bytes moved or it has been idle for a heartbeat, and a closed record. A
// connection that opens and closes between two checkpoints is folded into a
// summary of its group, sent at the next checkpoint. A connect attempt that
// never established is folded the same way into a failure record of its group
// and reason.
//
// Tracker is not safe for concurrent use.
type Tracker struct {
	startedAt      time.Time
	heartbeatTicks int
	tick           uint64

	conns     map[uint64]*tracked
	summaries map[groupKey]*Record
	failures  map[failureKey]*Record

	// serverNames holds client connections' TLS server names, from their
	// ClientHello until they close. A name can come before the checkpoint that
	// first sees its connection.
	serverNames map[uint64]serverName
}

type serverName struct {
	name string
	// the tick the name came in, to forget it if its connection never shows
	tick uint64
}

type tracked struct {
	// the counters at the connection's last record
	acked    uint64
	received uint64

	idleTicks    int
	lastSeenTick uint64
}

// groupKey is what summaries and failures fold connections by: their owner and
// ends, without the client's ephemeral port, which is what folds repeats, and
// for summaries the TLS server name.
type groupKey struct {
	role       Role
	owner      ownerKey
	client     pipe.IPAddr
	server     pipe.IPAddr
	serverPort uint16
	serverName string
}

type failureKey struct {
	group  groupKey
	reason FailureReason
}

// ownerKey is who a group belongs to: the pod, else the systemd unit or LXC
// container, else the container when its pod isn't known, else the process.
// The unit comes before the container so that Docker inside an LXC container
// folds as the LXC container.
type ownerKey struct {
	podNamespace string
	podName      string
	containerID  string
	unit         string
	pid          uint32
	comm         string
}

func ownerOf(s *Socket) ownerKey {
	n := &s.OwnerNames
	switch {
	case n.PodName != "":
		return ownerKey{podNamespace: n.PodNamespace, podName: n.PodName}
	case n.Unit != "":
		return ownerKey{unit: n.Unit}
	case n.ContainerID != "":
		return ownerKey{containerID: n.ContainerID}
	default:
		return ownerKey{pid: s.Owner.PID, comm: s.Owner.Comm}
	}
}

func groupOf(s *Socket) groupKey {
	client, server, _, serverPort := s.clientServer()
	return groupKey{role: s.Role, owner: ownerOf(s), client: client, server: server, serverPort: serverPort}
}

func (k groupKey) record(event EventName) *Record {
	return &Record{
		Event: event,
		Role:  k.role,
		Owner: Owner{PID: k.owner.pid, Comm: k.owner.comm},
		OwnerNames: OwnerNames{
			ContainerID:  k.owner.containerID,
			PodName:      k.owner.podName,
			PodNamespace: k.owner.podNamespace,
			Unit:         k.owner.unit,
		},
		ServerName: k.serverName,
		Attrs:      pipe.CommonAttrs{SrcAddr: k.client, DstAddr: k.server, DstPort: k.serverPort},
	}
}

// NewTracker creates a Tracker for an agent that started at startedAt,
// checkpointing every interval and sending a heartbeat for a connection idle
// for heartbeat.
func NewTracker(startedAt time.Time, interval, heartbeat time.Duration) *Tracker {
	return &Tracker{
		startedAt:      startedAt,
		heartbeatTicks: max(1, int(heartbeat/interval)),
		conns:          map[uint64]*tracked{},
		summaries:      map[groupKey]*Record{},
		failures:       map[failureKey]*Record{},
		serverNames:    map[uint64]serverName{},
	}
}

// Tick takes the sockets alive at a checkpoint and returns the summaries and
// failures folded since the previous checkpoint, followed by the opened and
// checkpoint records.
func (t *Tracker) Tick(now time.Time, sockets []Socket) []*Record {
	t.tick++
	records := flush(t.summaries, now)
	records = append(records, flush(t.failures, now)...)

	for i := range sockets {
		if r := t.checkpoint(now, &sockets[i]); r != nil {
			records = append(records, r)
		}
	}

	for id, c := range t.conns {
		if t.tick-c.lastSeenTick >= forgetAfterTicks {
			delete(t.conns, id)
		}
	}

	for id, n := range t.serverNames {
		if _, ok := t.conns[id]; !ok && t.tick-n.tick >= forgetAfterTicks {
			delete(t.serverNames, id)
		}
	}

	return records
}

// ClientHello takes a client socket's first send, which was a TLS ClientHello,
// and names the connection's records after the server name it asks for.
func (t *Tracker) ClientHello(h *ClientHello) {
	name, ok := ServerNameFromClientHello(h.Data)
	if !ok {
		return
	}
	t.serverNames[h.ID] = serverName{name: name, tick: t.tick}
}

func (t *Tracker) checkpoint(now time.Time, s *Socket) *Record {
	c, ok := t.conns[s.ID]
	if !ok {
		t.conns[s.ID] = &tracked{acked: s.BytesAcked, received: s.BytesReceived, lastSeenTick: t.tick}
		return t.opened(now, s)
	}
	c.lastSeenTick = t.tick

	moved := s.BytesAcked != c.acked || s.BytesReceived != c.received
	if !moved {
		c.idleTicks++
		if c.idleTicks < t.heartbeatTicks {
			return nil
		}
	}

	r := t.individual(EventCheckpoint, now, s, c)
	c.acked, c.received, c.idleTicks = s.BytesAcked, s.BytesReceived, 0
	return r
}

// opened reports a connection's first record. Its deltas are the bytes since
// the handshake, so deltas sum correctly over any window. For a connection
// open when the agent started, those bytes predate the agent and the deltas
// are 0.
func (t *Tracker) opened(now time.Time, s *Socket) *Record {
	last := &tracked{}
	preexisting := s.RoleSource == RoleSourceListener
	if preexisting {
		last.acked, last.received = s.BytesAcked, s.BytesReceived
	}

	r := t.individual(EventOpened, now, s, last)
	r.OpenedAt = t.openedAt(s)
	r.Preexisting = preexisting
	return r
}

// Close takes a socket that closed. It returns the connection's closed record,
// or nil when the connection was folded into a summary or was a failed connect
// attempt.
func (t *Tracker) Close(s *Socket) *Record {
	if s.FailureReason != 0 {
		t.foldFailure(s)
		return nil
	}

	defer delete(t.serverNames, s.ID)

	c, ok := t.conns[s.ID]
	if !ok {
		t.fold(s)
		return nil
	}
	delete(t.conns, s.ID)

	r := t.individual(EventClosed, s.ClosedAt, s, c)
	r.Duration = t.duration(s)
	r.CloseReason = s.CloseReason
	return r
}

func (t *Tracker) individual(event EventName, now time.Time, s *Socket, last *tracked) *Record {
	r := &Record{
		Event:      event,
		Time:       now,
		Attrs:      socketAttrs(s),
		Role:       s.Role,
		ServerName: t.serverNames[s.ID].name,
		Owner:      s.Owner,
		OwnerNames: s.OwnerNames,
		ID:         s.ID,
		RoleSource: s.RoleSource,
		NetNS:      s.NetNS,
	}

	lastFromClient, lastFromServer := last.acked, last.received
	if s.Role == RoleServer {
		lastFromClient, lastFromServer = last.received, last.acked
	}
	r.FromClient = Bytes{Delta: delta(s.bytesFromClient(), lastFromClient), Total: s.bytesFromClient()}
	r.FromServer = Bytes{Delta: delta(s.bytesFromServer(), lastFromServer), Total: s.bytesFromServer()}

	return r
}

func (t *Tracker) fold(s *Socket) {
	key := groupOf(s)
	key.serverName = t.serverNames[s.ID].name
	r, ok := t.summaries[key]
	if !ok {
		r = key.record(EventSummary)
		t.summaries[key] = r
	}

	d := t.duration(s)
	if r.Count == 0 || d < r.DurationMin {
		r.DurationMin = d
	}
	r.DurationMax = max(r.DurationMax, d)
	r.DurationSum += d
	r.Count++
	if s.CloseReason == CloseReasonReset {
		r.ResetCount++
	}

	r.FromClient.Total += s.bytesFromClient()
	r.FromServer.Total += s.bytesFromServer()

	// A connection opened since the previous checkpoint moved all its bytes in
	// that interval. One open when the agent started, which closed before the
	// first checkpoint, moved an unknown share of them since the agent started,
	// so its deltas are 0, as an opened record's would be.
	if s.RoleSource == RoleSourceListener {
		return
	}
	r.FromClient.Delta += s.bytesFromClient()
	r.FromServer.Delta += s.bytesFromServer()
}

func (t *Tracker) foldFailure(s *Socket) {
	key := failureKey{group: groupOf(s), reason: s.FailureReason}
	r, ok := t.failures[key]
	if !ok {
		r = key.group.record(EventFailed)
		r.FailureReason = s.FailureReason
		t.failures[key] = r
	}
	r.Count++
}

// flush returns the folded records, stamped with now, and empties folded.
func flush[K comparable](folded map[K]*Record, now time.Time) []*Record {
	records := make([]*Record, 0, len(folded))
	for key, r := range folded {
		r.Time = now
		records = append(records, r)
		delete(folded, key)
	}
	return records
}

func (t *Tracker) openedAt(s *Socket) time.Time {
	if s.OpenedAt.IsZero() {
		return t.startedAt
	}
	return s.OpenedAt
}

func (t *Tracker) duration(s *Socket) time.Duration {
	return max(0, s.ClosedAt.Sub(t.openedAt(s)))
}

// delta guards against a counter that went backwards, which the kernel's
// counters never do for one socket.
func delta(now, last uint64) uint64 {
	if now < last {
		return 0
	}
	return now - last
}
