// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package agent

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/obi/pkg/internal/connevents"
	"go.opentelemetry.io/obi/pkg/internal/pipe"
	"go.opentelemetry.io/obi/pkg/internal/testutil"
	"go.opentelemetry.io/obi/pkg/pipe/msg"
)

const (
	testInterval = 50 * time.Millisecond
	testTimeout  = 5 * time.Second
)

func testSocket(id uint64) connevents.Socket {
	return connevents.Socket{
		ID:         id,
		Role:       connevents.RoleClient,
		RoleSource: connevents.RoleSourceHandshake,
		LocalAddr:  pipe.IPAddr(net.ParseIP("10.0.0.1").To16()),
		RemoteAddr: pipe.IPAddr(net.ParseIP("10.0.0.2").To16()),
		LocalPort:  40000,
		RemotePort: 443,
		OpenedAt:   time.Now(),
		BytesAcked: 10,
	}
}

func closed(s connevents.Socket) connevents.Event {
	s.ClosedAt = time.Now()
	s.CloseReason = connevents.CloseReasonNormal
	return connevents.Event{Closed: &s}
}

func noNames(connevents.Owner) connevents.OwnerNames { return connevents.OwnerNames{} }

func startSource(t *testing.T, checkpoint func() ([]connevents.Socket, error), nameOwner func(connevents.Owner) connevents.OwnerNames) (chan<- connevents.Event, <-chan []*connevents.Record) {
	t.Helper()
	return startSourceWithListeners(t, nil, checkpoint, nameOwner)
}

func startSourceWithListeners(t *testing.T, listeners []connevents.Listener, checkpoint func() ([]connevents.Socket, error), nameOwner func(connevents.Owner) connevents.OwnerNames) (chan<- connevents.Event, <-chan []*connevents.Record) {
	t.Helper()
	events := make(chan connevents.Event)
	out := msg.NewQueue[[]*connevents.Record](msg.ChannelBufferLen(10))
	records := out.Subscribe()

	ctx, cancel := context.WithCancel(t.Context())
	src := &source{
		interval:   testInterval,
		tracker:    connevents.NewTracker(time.Now(), testInterval, 5*testInterval),
		inventory:  connevents.NewListenerInventory(time.Now(), testInterval, 5*testInterval),
		nameOwner:  nameOwner,
		listeners:  listeners,
		checkpoint: checkpoint,
		events:     events,
		out:        out,
	}
	done := make(chan struct{})
	go func() {
		src.run(ctx)
		close(done)
	}()
	t.Cleanup(func() {
		cancel()
		testutil.ReadChannel(t, done, testTimeout)
	})
	return events, records
}

func TestSourceOpensConnectionsAtStartupAndClosesThem(t *testing.T) {
	alive := []connevents.Socket{testSocket(1)}
	events, records := startSource(t, func() ([]connevents.Socket, error) { return alive, nil }, noNames)

	opened := testutil.ReadChannel(t, records, testTimeout)
	require.Len(t, opened, 1)
	assert.Equal(t, connevents.EventOpened, opened[0].Event)

	events <- closed(testSocket(1))

	for {
		batch := testutil.ReadChannel(t, records, testTimeout)
		require.Len(t, batch, 1)
		if batch[0].Event == connevents.EventClosed {
			assert.Equal(t, uint64(1), batch[0].ID)
			return
		}
		assert.Equal(t, connevents.EventCheckpoint, batch[0].Event, "only heartbeats come before the close")
	}
}

func TestSourceSendsFoldedConnectionsAtTheNextCheckpoint(t *testing.T) {
	events, records := startSource(t, func() ([]connevents.Socket, error) { return nil, nil }, noNames)

	events <- closed(testSocket(1))
	events <- closed(testSocket(2))

	summary := testutil.ReadChannel(t, records, testTimeout)
	require.Len(t, summary, 1)
	assert.Equal(t, connevents.EventSummary, summary[0].Event)
	assert.Equal(t, uint64(2), summary[0].Count)
}

func TestSourceKeepsCheckpointingAfterAFailedCheckpoint(t *testing.T) {
	var calls atomic.Int32
	_, records := startSource(t, func() ([]connevents.Socket, error) {
		if calls.Add(1) == 1 {
			return nil, errors.New("iterator failed")
		}
		return []connevents.Socket{testSocket(1)}, nil
	}, noNames)

	opened := testutil.ReadChannel(t, records, testTimeout)
	require.Len(t, opened, 1)
	assert.Equal(t, connevents.EventOpened, opened[0].Event)
}

func TestSourceNamesOwnersBeforeFoldingThem(t *testing.T) {
	inUnit := func(connevents.Owner) connevents.OwnerNames { return connevents.OwnerNames{Unit: "app.service"} }
	closes, records := startSource(t, func() ([]connevents.Socket, error) { return nil, nil }, inUnit)

	for id, pid := range []uint32{100, 101} {
		s := testSocket(uint64(id))
		s.Owner = connevents.Owner{PID: pid, Comm: "app"}
		closes <- closed(s)
	}

	summary := testutil.ReadChannel(t, records, testTimeout)
	require.Len(t, summary, 1, "the unit's two processes fold into one summary")
	assert.Equal(t, uint64(2), summary[0].Count)
	assert.Equal(t, "app.service", summary[0].OwnerNames.Unit)
}

func testListener(id uint64) connevents.Listener {
	return connevents.Listener{
		ID:    id,
		State: connevents.ListenerListening,
		Addr:  pipe.IPAddr(net.ParseIP("10.0.0.1").To16()),
		Port:  8080,
		Owner: connevents.Owner{PID: 100, Comm: "web"},
	}
}

func TestSourceReportsListenersAtStartupAndAsTheyChange(t *testing.T) {
	inUnit := func(connevents.Owner) connevents.OwnerNames { return connevents.OwnerNames{Unit: "web.service"} }
	events, records := startSourceWithListeners(t, []connevents.Listener{testListener(1)},
		func() ([]connevents.Socket, error) { return nil, nil }, inUnit)

	startup := testutil.ReadChannel(t, records, testTimeout)
	require.Len(t, startup, 1)
	assert.Equal(t, connevents.EventListener, startup[0].Event)
	assert.True(t, startup[0].Preexisting)
	assert.Equal(t, "web.service", startup[0].OwnerNames.Unit, "the source names the owner")

	started := testListener(2)
	started.Time = time.Now()
	events <- connevents.Event{Listener: &started}
	events <- connevents.Event{Listener: &connevents.Listener{ID: 1, State: connevents.ListenerStopped, Time: time.Now()}}

	started2 := testutil.ReadChannel(t, records, testTimeout)
	require.Len(t, started2, 1)
	assert.Equal(t, connevents.ListenerListening, started2[0].ListenerState)
	assert.False(t, started2[0].Preexisting)
	assert.False(t, started2[0].Heartbeat)
	assert.Equal(t, "web.service", started2[0].OwnerNames.Unit)

	stopped := testutil.ReadChannel(t, records, testTimeout)
	require.Len(t, stopped, 1)
	assert.Equal(t, connevents.ListenerStopped, stopped[0].ListenerState)
	assert.Equal(t, uint64(1), stopped[0].ID)
	assert.True(t, stopped[0].Preexisting)

	heartbeat := testutil.ReadChannel(t, records, testTimeout)
	require.Len(t, heartbeat, 1, "the stopped listener isn't reported again")
	assert.True(t, heartbeat[0].Heartbeat)
	assert.Equal(t, uint64(2), heartbeat[0].ID)
}

func TestUntilNextTickAlignsToTheInterval(t *testing.T) {
	now := time.Date(2026, 12, 14, 10, 0, 42, 0, time.UTC)
	assert.Equal(t, 18*time.Second, untilNextTick(now, time.Minute))
	assert.Equal(t, time.Minute, untilNextTick(now.Truncate(time.Minute), time.Minute))
}
