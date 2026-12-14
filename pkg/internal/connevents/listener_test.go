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
	inv := NewListenerInventory(inventoryStart)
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
}

func TestListenerInventoryReportsASocketTheWalkFoundTwiceOnce(t *testing.T) {
	inv := NewListenerInventory(inventoryStart)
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
	inv := NewListenerInventory(inventoryStart)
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
	inv := NewListenerInventory(inventoryStart)
	l := testListener(1, Owner{PID: 100})
	require.Len(t, inv.Startup([]Listener{l}), 1)

	l.Time = inventoryStart
	assert.Nil(t, inv.Change(&l))
}

func TestListenerInventorySkipsTheStopOfAnUnknownListener(t *testing.T) {
	inv := NewListenerInventory(inventoryStart)
	assert.Nil(t, inv.Change(&Listener{ID: 1, State: ListenerStopped, Time: inventoryStart}))
}
