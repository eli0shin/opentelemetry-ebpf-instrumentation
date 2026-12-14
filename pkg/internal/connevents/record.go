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
)

// Bytes moved in one direction of a connection.
type Bytes struct {
	// Delta is the bytes since the connection's previous record.
	Delta uint64
	// Total is the bytes since the connection opened.
	Total uint64
}

// Record is one connection event.
type Record struct {
	Event EventName
	Time  time.Time

	// Attrs names the client as the source and the server as the destination,
	// so the shared decorators fill k8s.src.*, k8s.dst.*, src.cidr and dst.cidr
	// for the client and the server. A summary has no client port.
	Attrs pipe.CommonAttrs

	Role Role

	FromClient Bytes
	FromServer Bytes

	// Individual connections: opened, checkpoint and closed records.
	ID          uint64
	RoleSource  RoleSource
	NetNS       uint32
	OpenedAt    time.Time
	Preexisting bool
	Duration    time.Duration
	CloseReason CloseReason

	// Summaries of short connections.
	Count       uint64
	DurationMin time.Duration
	DurationMax time.Duration
	DurationSum time.Duration
	ResetCount  uint64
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
