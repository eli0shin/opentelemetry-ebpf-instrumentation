// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package connevents // import "go.opentelemetry.io/obi/pkg/internal/connevents"

import (
	"time"

	"go.opentelemetry.io/obi/pkg/internal/pipe"
)

// ListenerState tells whether a socket is listening or stopped listening.
type ListenerState uint8

const (
	ListenerListening ListenerState = iota + 1
	ListenerStopped
)

func (s ListenerState) String() string {
	switch s {
	case ListenerListening:
		return "listening"
	case ListenerStopped:
		return "stopped"
	default:
		return "unknown"
	}
}

// Listener is a listening TCP socket, as the startup walk finds it or as the
// kernel reports it starting or stopping listening. A stopped listener has only
// its ID, State and Time.
type Listener struct {
	// ID is unique per host: the kernel's socket cookie.
	ID    uint64
	State ListenerState
	// Time is when the socket started or stopped listening; zero from the
	// startup walk.
	Time time.Time

	// Addr is the bound address, all zeros (IPv4-mapped for IPv4) for a
	// wildcard bind.
	Addr  pipe.IPAddr
	Port  uint16
	NetNS uint32

	Owner Owner
	// OwnerNames names the owner's cgroup. The source sets it before the
	// ListenerInventory sees the listener.
	OwnerNames OwnerNames
}

// ListenerInventory keeps the listening sockets the agent has reported, so it
// reports each start and stop once: the startup walk can see a socket that
// also started listening after the tracepoint attached, and it sees a socket
// that several processes hold once per process.
//
// ListenerInventory is not safe for concurrent use.
type ListenerInventory struct {
	startedAt time.Time
	listening map[uint64]*Listener
}

// NewListenerInventory creates a ListenerInventory for an agent that started
// at startedAt.
func NewListenerInventory(startedAt time.Time) *ListenerInventory {
	return &ListenerInventory{startedAt: startedAt, listening: map[uint64]*Listener{}}
}

// Startup takes the listening sockets the startup walk found and returns a
// record for each. A socket found several times is owned by the first process
// that holds it, which for a forking server is usually its parent.
func (inv *ListenerInventory) Startup(found []Listener) []*Record {
	for i := range found {
		l := &found[i]
		if known, ok := inv.listening[l.ID]; ok && known.Owner.PID != 0 {
			continue
		}
		inv.listening[l.ID] = l
	}

	records := make([]*Record, 0, len(inv.listening))
	for _, l := range inv.listening {
		r := listenerRecord(inv.startedAt, l)
		r.Preexisting = true
		records = append(records, r)
	}
	return records
}

// Change takes a socket that started or stopped listening, and returns its
// record. It returns nil for a start already reported, and for the stop of a
// listener the agent never reported.
func (inv *ListenerInventory) Change(l *Listener) *Record {
	known, ok := inv.listening[l.ID]

	if l.State == ListenerListening {
		if ok {
			return nil
		}
		inv.listening[l.ID] = l
		return listenerRecord(l.Time, l)
	}

	if !ok {
		return nil
	}
	delete(inv.listening, l.ID)

	stopped := *known
	stopped.State = ListenerStopped
	return listenerRecord(l.Time, &stopped)
}

func listenerRecord(at time.Time, l *Listener) *Record {
	return &Record{
		Event:         EventListener,
		Time:          at,
		Attrs:         pipe.CommonAttrs{DstAddr: l.Addr, DstPort: l.Port},
		Owner:         l.Owner,
		OwnerNames:    l.OwnerNames,
		ID:            l.ID,
		NetNS:         l.NetNS,
		ListenerState: l.State,
	}
}
