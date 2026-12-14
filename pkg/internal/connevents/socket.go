// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

// Package connevents turns what the kernel reports about TCP sockets into
// connection event records: opened, checkpoint, closed and summary.
package connevents // import "go.opentelemetry.io/obi/pkg/internal/connevents"

import (
	"time"

	"go.opentelemetry.io/obi/pkg/internal/pipe"
)

// Role is the reporting socket's side of its connection.
type Role uint8

const (
	RoleClient Role = iota + 1
	RoleServer
)

func (r Role) String() string {
	switch r {
	case RoleClient:
		return "client"
	case RoleServer:
		return "server"
	default:
		return "unknown"
	}
}

// RoleSource tells how the role was decided.
type RoleSource uint8

const (
	// RoleSourceHandshake means the agent saw the connection's handshake.
	RoleSourceHandshake RoleSource = iota + 1
	// RoleSourceListener means the connection was open when the agent started,
	// and the side with a listening socket is the server.
	RoleSourceListener
)

func (r RoleSource) String() string {
	switch r {
	case RoleSourceHandshake:
		return "handshake"
	case RoleSourceListener:
		return "listener"
	default:
		return "unknown"
	}
}

// CloseReason tells why a connection closed.
type CloseReason uint8

const (
	CloseReasonNormal CloseReason = iota + 1
	CloseReasonReset
	CloseReasonTimedOut
	CloseReasonOther
)

func (r CloseReason) String() string {
	switch r {
	case CloseReasonNormal:
		return "normal"
	case CloseReasonReset:
		return "reset"
	case CloseReasonTimedOut:
		return "timed_out"
	default:
		return "other"
	}
}

// Socket is one TCP connection as its socket on this host reports it, either
// at a checkpoint or when it closes.
type Socket struct {
	// ID is unique per host: the kernel's socket cookie.
	ID         uint64
	Role       Role
	RoleSource RoleSource

	LocalAddr  pipe.IPAddr
	RemoteAddr pipe.IPAddr
	LocalPort  uint16
	RemotePort uint16
	NetNS      uint32

	// OpenedAt is the handshake's time; zero for a connection open when the
	// agent started.
	OpenedAt time.Time
	// ClosedAt is zero unless the socket closed.
	ClosedAt    time.Time
	CloseReason CloseReason

	// The kernel's per-socket payload counters: bytes the socket sent and the
	// peer acknowledged, and bytes it received.
	BytesAcked    uint64
	BytesReceived uint64
}

func (s *Socket) clientServer() (client, server pipe.IPAddr, clientPort, serverPort uint16) {
	if s.Role == RoleServer {
		return s.RemoteAddr, s.LocalAddr, s.RemotePort, s.LocalPort
	}
	return s.LocalAddr, s.RemoteAddr, s.LocalPort, s.RemotePort
}

// bytesFromClient and bytesFromServer state the socket's counters from the
// connection's point of view.
func (s *Socket) bytesFromClient() uint64 {
	if s.Role == RoleServer {
		return s.BytesReceived
	}
	return s.BytesAcked
}

func (s *Socket) bytesFromServer() uint64 {
	if s.Role == RoleServer {
		return s.BytesAcked
	}
	return s.BytesReceived
}
