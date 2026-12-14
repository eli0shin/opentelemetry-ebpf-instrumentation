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

var inventoryStart = time.Date(2026, 12, 14, 10, 0, 0, 0, time.UTC)

const (
	inventoryInterval  = time.Minute
	inventoryHeartbeat = 5 * time.Minute
)

func newTestInventory() *ListenerInventory {
	return NewListenerInventory(inventoryStart, inventoryInterval, inventoryHeartbeat)
}

func noOwnerNames(Owner) OwnerNames { return OwnerNames{} }

func testListener(id uint64, owner Owner) Listener {
	return Listener{
		ID:         id,
		State:      ListenerListening,
		Addr:       pipe.IPAddr(net.ParseIP("10.0.0.1").To16()),
		Port:       8080,
		NetNS:      4026531840,
		Owner:      owner,
		OwnerNames: OwnerNames{Unit: "web.service"},
	}
}

func TestListenerInventoryReportsEachListenerAtStartup(t *testing.T) {
	inv := newTestInventory()
	web := Owner{PID: 100, Comm: "web", CgroupID: 7}

	records := inv.Startup([]Listener{testListener(1, web)})

	require.Len(t, records, 1)
	r := records[0]
	assert.Equal(t, EventListener, r.Event)
	assert.Equal(t, inventoryStart, r.Time)
	assert.Equal(t, ListenerListening, r.ListenerState)
	assert.True(t, r.Preexisting)
	assert.Equal(t, uint64(1), r.ID)
	assert.Equal(t, uint32(4026531840), r.NetNS)
	assert.Equal(t, "10.0.0.1", r.Attrs.DstAddr.IP().String())
	assert.Equal(t, uint16(8080), r.Attrs.DstPort)
	assert.Equal(t, web, r.Owner)
	assert.Equal(t, "web.service", r.OwnerNames.Unit)
	assert.False(t, r.Heartbeat)
}

func TestListenerInventoryReportsASocketTheWalkFoundTwiceOnce(t *testing.T) {
	inv := newTestInventory()
	parent := Owner{PID: 100, Comm: "nginx"}
	worker := Owner{PID: 101, Comm: "nginx"}

	records := inv.Startup([]Listener{
		testListener(1, parent),
		testListener(1, worker),
		testListener(1, Owner{}), // the agent's own network namespace
		testListener(2, Owner{}),
		testListener(2, worker),
	})

	require.Len(t, records, 2)
	owners := map[uint64]Owner{}
	for _, r := range records {
		owners[r.ID] = r.Owner
	}
	assert.Equal(t, parent, owners[1], "the first process holding it owns it")
	assert.Equal(t, worker, owners[2], "a process holding it owns it over no one")
}

func TestListenerInventoryReportsAStartAndAStop(t *testing.T) {
	inv := newTestInventory()
	web := Owner{PID: 100, Comm: "web"}
	startedAt := inventoryStart.Add(time.Minute)
	stoppedAt := inventoryStart.Add(2 * time.Minute)

	l := testListener(1, web)
	l.Time = startedAt
	started := inv.Change(&l)
	require.NotNil(t, started)
	assert.Equal(t, ListenerListening, started.ListenerState)
	assert.Equal(t, startedAt, started.Time)
	assert.False(t, started.Preexisting)
	assert.Equal(t, web, started.Owner)

	stopped := inv.Change(&Listener{ID: 1, State: ListenerStopped, Time: stoppedAt})
	require.NotNil(t, stopped)
	assert.Equal(t, ListenerStopped, stopped.ListenerState)
	assert.Equal(t, stoppedAt, stopped.Time)
	assert.Equal(t, web, stopped.Owner, "a stop carries what its start reported")
	assert.Equal(t, "web.service", stopped.OwnerNames.Unit)
	assert.Equal(t, uint16(8080), stopped.Attrs.DstPort)
	assert.Equal(t, uint32(4026531840), stopped.NetNS)

	assert.Nil(t, inv.Change(&Listener{ID: 1, State: ListenerStopped, Time: stoppedAt}), "a stop is reported once")
}

func TestListenerInventorySkipsAStartTheWalkAlreadyReported(t *testing.T) {
	inv := newTestInventory()
	l := testListener(1, Owner{PID: 100})
	require.Len(t, inv.Startup([]Listener{l}), 1)

	l.Time = inventoryStart
	assert.Nil(t, inv.Change(&l))
}

func TestListenerInventorySkipsTheStopOfAnUnknownListener(t *testing.T) {
	inv := newTestInventory()
	assert.Nil(t, inv.Change(&Listener{ID: 1, State: ListenerStopped, Time: inventoryStart}))
}

// tickUntilHeartbeat ticks inv until it reports the heartbeat, and returns the
// heartbeat and the ticks it took.
func tickUntilHeartbeat(t *testing.T, inv *ListenerInventory, name func(Owner) OwnerNames) (records []*Record, ticks int) {
	t.Helper()
	now := inventoryStart
	for ticks = 1; ticks <= 10; ticks++ {
		now = now.Add(inventoryInterval)
		if records = inv.Tick(now, name); records != nil {
			return records, ticks
		}
	}
	require.FailNow(t, "no heartbeat in 10 ticks")
	return nil, 0
}

func TestListenerInventoryReportsEveryListenerAgainEachHeartbeat(t *testing.T) {
	inv := newTestInventory()
	inv.Startup([]Listener{testListener(1, Owner{PID: 100})})
	started := testListener(2, Owner{PID: 200})
	started.Time = inventoryStart.Add(time.Second)
	inv.Change(&started)
	stopped := testListener(3, Owner{PID: 300})
	inv.Change(&stopped)
	inv.Change(&Listener{ID: 3, State: ListenerStopped})

	for range 2 {
		records, ticks := tickUntilHeartbeat(t, inv, noOwnerNames)
		assert.Equal(t, 5, ticks, "one heartbeat every 5 one-minute ticks")

		require.Len(t, records, 2, "a stopped listener isn't reported again")
		preexisting := map[uint64]bool{}
		for _, r := range records {
			assert.Equal(t, EventListener, r.Event)
			assert.True(t, r.Heartbeat)
			assert.Equal(t, ListenerListening, r.ListenerState)
			assert.Equal(t, uint16(8080), r.Attrs.DstPort)
			preexisting[r.ID] = r.Preexisting
		}
		assert.Equal(t, map[uint64]bool{1: true, 2: false}, preexisting, "a heartbeat keeps whether the walk found it")
	}
}

// A pod's listener often starts before the Kubernetes informer knows the pod.
func TestListenerInventoryNamesTheOwnerAgainEachHeartbeat(t *testing.T) {
	inv := newTestInventory()
	l := testListener(1, Owner{PID: 100, CgroupID: 7})
	l.OwnerNames = OwnerNames{ContainerID: "abc"}
	inv.Change(&l)

	inPod := func(o Owner) OwnerNames {
		assert.Equal(t, uint64(7), o.CgroupID)
		return OwnerNames{ContainerID: "abc", PodName: "web-1", PodNamespace: "default"}
	}
	records, _ := tickUntilHeartbeat(t, inv, inPod)
	require.Len(t, records, 1)
	assert.Equal(t, "web-1", records[0].OwnerNames.PodName)

	stopped := inv.Change(&Listener{ID: 1, State: ListenerStopped})
	require.NotNil(t, stopped)
	assert.Equal(t, "web-1", stopped.OwnerNames.PodName, "the stop carries the newer names")
}
