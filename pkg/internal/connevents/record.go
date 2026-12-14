// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package connevents // import "go.opentelemetry.io/obi/pkg/internal/connevents"

import (
	"time"

	"go.opentelemetry.io/obi/pkg/internal/pipe"
)

// EventName is a record's type, sent as its event.name.
type EventName string

const (
	EventOpened     EventName = "connection.opened"
	EventCheckpoint EventName = "connection.checkpoint"
	EventClosed     EventName = "connection.closed"
	EventSummary    EventName = "connection.summary"
	EventFailed     EventName = "connection.failed"
	EventListener   EventName = "listener"
)

// Counter is one of a connection's counters, such as the bytes moved in one
// direction.
type Counter struct {
	// Delta is the count since the connection's previous record.
	Delta uint64
	// Total is the count since the connection opened.
	Total uint64
}

// TCPHealth is a connection's TCP health, as its reporting socket sees it.
// Retransmits are what the socket sent again, and drops what it dropped on
// receive.
type TCPHealth struct {
	RTT          time.Duration
	RTTVariation time.Duration
	RTTMin       time.Duration

	Retransmits        Counter
	RetransmittedBytes Counter
	RTOs               Counter
	Drops              Counter
}

// Record is one connection event, or one listener event.
type Record struct {
	Event EventName
	Time  time.Time

	// Attrs names the client as the source and the server as the destination,
	// so the shared decorators fill k8s.src.*, k8s.dst.*, src.cidr and dst.cidr
	// for the client and the server. Summaries and failures have no client
	// port. A listener's listening end is the destination, and it has no
	// source.
	Attrs pipe.CommonAttrs

	Role Role

	// ServerName is the TLS server name the client asked for, when the client
	// is the reporting socket and its first send was a ClientHello.
	ServerName string

	// Owner is the process that owns the reporting socket, and OwnerNames
	// names its cgroup. A summary or failure owned by a pod or a unit can fold
	// several processes, so it has no Owner.
	Owner      Owner
	OwnerNames OwnerNames

	FromClient Counter
	FromServer Counter

	// TCP is set on opened, checkpoint and closed records. A summary has only
	// the counters' deltas, summed over the folded connections.
	TCP TCPHealth

	// Individual connections: opened, checkpoint and closed records. Listeners
	// use ID, NetNS and Preexisting too.
	ID         uint64
	RoleSource RoleSource
	NetNS      uint32
	OpenedAt   time.Time
	// Preexisting is set on a connection's opened record when it was open when
	// the agent started, and on every record of a listener the startup walk
	// found, so its heartbeats and stop say so too.
	Preexisting bool
	Duration    time.Duration
	CloseReason CloseReason

	// Summaries of short connections, and of failed connect attempts: the
	// connections or attempts folded into the record.
	Count uint64

	// Summaries of short connections.
	DurationMin time.Duration
	DurationMax time.Duration
	DurationSum time.Duration
	ResetCount  uint64
	// RTTs holds the RTT at close of each folded connection that had an RTT
	// sample.
	RTTs []time.Duration

	// Failed connect attempts.
	FailureReason FailureReason
	// SYNRetransmits sums each attempt's handshake retransmits.
	SYNRetransmits uint64

	// Listeners.
	ListenerState ListenerState
	// Heartbeat marks a listener reported again because it is still listening.
	Heartbeat bool
}

// RecordAttrs gives the pipeline's decorators access to a record's ends.
func RecordAttrs(r *Record) *pipe.CommonAttrs { return &r.Attrs }

func socketAttrs(s *Socket) pipe.CommonAttrs {
	client, server, clientPort, serverPort := s.clientServer()
	return pipe.CommonAttrs{
		SrcAddr: client,
		DstAddr: server,
		SrcPort: clientPort,
		DstPort: serverPort,
	}
}
