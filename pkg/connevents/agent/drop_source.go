// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package agent // import "go.opentelemetry.io/obi/pkg/connevents/agent"

import (
	"context"
	"time"

	"go.opentelemetry.io/obi/pkg/internal/connevents"
	"go.opentelemetry.io/obi/pkg/pipe/msg"
)

// dropSource drains the packets the kernel dropped at every multiple of the
// interval in wall-clock time, the source's checkpoints, so each drain covers
// one interval.
type dropSource struct {
	interval time.Duration
	drain    func() ([]*connevents.Drop, error)
	out      *msg.Queue[[]*connevents.Drop]
}

func (s *dropSource) run(ctx context.Context) {
	defer s.out.Close()

	timer := time.NewTimer(untilNextTick(time.Now(), s.interval))
	defer timer.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			s.tick(ctx)
			timer.Reset(untilNextTick(time.Now(), s.interval))
		}
	}
}

func (s *dropSource) tick(ctx context.Context) {
	drops, err := s.drain()
	if err != nil {
		alog().Warn("can't read all the dropped packets", "error", err)
	}
	if len(drops) > 0 {
		s.out.SendCtx(ctx, drops)
	}
}
