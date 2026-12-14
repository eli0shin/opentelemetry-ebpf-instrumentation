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
// that several processes hold once per process. Every heartbeat it reports
// each listener again, so any window that long holds the whole inventory.
//
// ListenerInventory is not safe for concurrent use.
type ListenerInventory struct {
	startedAt      time.Time
	heartbeatTicks uint64
	tick           uint64
	listening      map[uint64]*inventoried
}

type inventoried struct {
	listener Listener
	// whether the startup walk found it
	preexisting bool
}

// NewListenerInventory creates a ListenerInventory for an agent that started
// at startedAt, ticked every interval, that reports every listener again each
// heartbeat.
func NewListenerInventory(startedAt time.Time, interval, heartbeat time.Duration) *ListenerInventory {
	return &ListenerInventory{
		startedAt:      startedAt,
		heartbeatTicks: uint64(max(1, heartbeat/interval)),
		listening:      map[uint64]*inventoried{},
	}
}

// Startup takes the listening sockets the startup walk found and returns a
// record for each. A socket found several times is owned by the first process
// that holds it, which for a forking server is usually its parent.
func (inv *ListenerInventory) Startup(found []Listener) []*Record {
	for i := range found {
		l := &found[i]
		if known, ok := inv.listening[l.ID]; ok && known.listener.Owner.PID != 0 {
			continue
		}
		inv.listening[l.ID] = &inventoried{listener: *l, preexisting: true}
	}

	records := make([]*Record, 0, len(inv.listening))
	for _, entry := range inv.listening {
		records = append(records, entry.record(inv.startedAt))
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
		entry := &inventoried{listener: *l}
		inv.listening[l.ID] = entry
		return entry.record(l.Time)
	}

	if !ok {
		return nil
	}
	delete(inv.listening, l.ID)

	known.listener.State = ListenerStopped
	return known.record(l.Time)
}

// Tick takes a checkpoint. Every heartbeat it returns a heartbeat record for
// each listener, with its owner named again by name: a pod's listener often
// starts before the Kubernetes informer knows the pod.
func (inv *ListenerInventory) Tick(now time.Time, name func(Owner) OwnerNames) []*Record {
	inv.tick++
	if inv.tick%inv.heartbeatTicks != 0 {
		return nil
	}

	records := make([]*Record, 0, len(inv.listening))
	for _, entry := range inv.listening {
		entry.listener.OwnerNames = name(entry.listener.Owner)
		r := entry.record(now)
		r.Heartbeat = true
		records = append(records, r)
	}
	return records
}

func (e *inventoried) record(at time.Time) *Record {
	l := &e.listener
	return &Record{
		Event:         EventListener,
		Time:          at,
		Attrs:         pipe.CommonAttrs{DstAddr: l.Addr, DstPort: l.Port},
		Owner:         l.Owner,
		OwnerNames:    l.OwnerNames,
		ID:            l.ID,
		NetNS:         l.NetNS,
		Preexisting:   e.preexisting,
		ListenerState: l.State,
	}
}
