// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

// Package connevents turns what the kernel reports about TCP sockets into
// connection event records: opened, checkpoint, closed, summary and failed,
// and into listener records.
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

// FailureReason tells why a connect attempt never established.
type FailureReason uint8

const (
	FailureReasonRefused FailureReason = iota + 1
	FailureReasonTimedOut
	FailureReasonReset
	FailureReasonHostUnreachable
	FailureReasonNetUnreachable
	FailureReasonOther
)

func (r FailureReason) String() string {
	switch r {
	case FailureReasonRefused:
		return "refused"
	case FailureReasonTimedOut:
		return "timed_out"
	case FailureReasonReset:
		return "reset"
	case FailureReasonHostUnreachable:
		return "host_unreachable"
	case FailureReasonNetUnreachable:
		return "net_unreachable"
	default:
		return "other"
	}
}

// Owner is the process that opened or accepted a socket, or that held it when
// the agent started. Its zero value means no owner is known.
type Owner struct {
	PID uint32
	// Comm is the kernel's name for the process, at most 15 bytes.
	Comm string
	// CgroupID is the id of the process's cgroup v2 cgroup.
	CgroupID uint64
}

// Socket is one TCP connection as its socket on this host reports it, either
// at a checkpoint or when it closes. A connect attempt that never established
// is reported when it closes, with only its ends, role and FailureReason.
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

	Owner Owner
	// OwnerNames names the owner's cgroup. The source sets it before the
	// Tracker sees the socket.
	OwnerNames OwnerNames

	// OpenedAt is the handshake's time; zero for a connection open when the
	// agent started.
	OpenedAt time.Time
	// ClosedAt is zero unless the socket closed.
	ClosedAt    time.Time
	CloseReason CloseReason
	// FailureReason is zero unless the socket never established.
	FailureReason FailureReason

	// The kernel's per-socket payload counters: bytes the socket sent and the
	// peer acknowledged, and bytes it received.
	BytesAcked    uint64
	BytesReceived uint64

	// TCP is the socket's TCP health. A connect attempt that never established
	// has only its Retransmits, which count its handshake's retries.
	TCP TCPStats
}

// TCPStats is a socket's TCP health, as the kernel exports it in tcp_info.
type TCPStats struct {
	// RTT is the smoothed round-trip time, RTTVariation its mean deviation,
	// and RTTMin the lowest RTT seen recently.
	RTT          time.Duration
	RTTVariation time.Duration
	RTTMin       time.Duration

	// Counters since the socket opened: segments and bytes the socket sent
	// again, retransmission timeouts, and segments it dropped on receive.
	Retransmits        uint64
	RetransmittedBytes uint64
	RTOs               uint64
	Drops              uint64
}

// ClientHello is the start of a client socket's first send, which was a TLS
// ClientHello.
type ClientHello struct {
	// ID is the client socket's Socket.ID.
	ID   uint64
	Data []byte
}

// Event is what the kernel reports about a socket between checkpoints, in the
// order it happened. Exactly one field is set.
type Event struct {
	Closed      *Socket
	ClientHello *ClientHello
	Listener    *Listener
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
