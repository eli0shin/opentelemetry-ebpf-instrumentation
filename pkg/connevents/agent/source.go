// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package agent // import "go.opentelemetry.io/obi/pkg/connevents/agent"

import (
	"context"
	"time"

	"go.opentelemetry.io/obi/pkg/internal/connevents"
	"go.opentelemetry.io/obi/pkg/pipe/msg"
)

// source is the pipeline's first node. It runs a checkpoint at startup and at
// every multiple of the interval in wall-clock time, and takes each closed
// socket and each ClientHello as it arrives. All go through the one Tracker in
// this goroutine, each socket with its owner named first, so the Tracker can
// fold connections by pod or unit.
type source struct {
	interval   time.Duration
	tracker    *connevents.Tracker
	nameOwner  func(*connevents.Socket)
	checkpoint func() ([]connevents.Socket, error)
	events     <-chan connevents.Event
	out        *msg.Queue[[]*connevents.Record]
}

func (s *source) run(ctx context.Context) {
	defer s.out.Close()

	s.tick(ctx, time.Now())
	timer := time.NewTimer(untilNextTick(time.Now(), s.interval))
	defer timer.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case now := <-timer.C:
			s.tick(ctx, now)
			timer.Reset(untilNextTick(time.Now(), s.interval))
		case ev, ok := <-s.events:
			if !ok {
				return
			}
			s.handle(ctx, &ev)
		}
	}
}

func (s *source) handle(ctx context.Context, ev *connevents.Event) {
	switch {
	case ev.ClientHello != nil:
		s.tracker.ClientHello(ev.ClientHello)
	case ev.Closed != nil:
		s.nameOwner(ev.Closed)
		if r := s.tracker.Close(ev.Closed); r != nil {
			s.out.SendCtx(ctx, []*connevents.Record{r})
		}
	}
}

func (s *source) tick(ctx context.Context, now time.Time) {
	sockets, err := s.checkpoint()
	if err != nil {
		alog().Warn("can't read the open connections; skipping this checkpoint", "error", err)
		return
	}
	for i := range sockets {
		s.nameOwner(&sockets[i])
	}
	if records := s.tracker.Tick(now, sockets); len(records) > 0 {
		s.out.SendCtx(ctx, records)
	}
}

// untilNextTick aligns checkpoints to wall-clock multiples of the interval, so
// each summary covers one interval, such as one minute.
func untilNextTick(now time.Time, interval time.Duration) time.Duration {
	return now.Truncate(interval).Add(interval).Sub(now)
}
