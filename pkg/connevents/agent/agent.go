// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

// Package agent runs the connection events: it loads their BPF object, turns
// what it reports into records, decorates them and exports them as logs.
package agent // import "go.opentelemetry.io/obi/pkg/connevents/agent"

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"go.opentelemetry.io/obi/pkg/ebpf/ringbuf"
	"go.opentelemetry.io/obi/pkg/internal/connevents"
	"go.opentelemetry.io/obi/pkg/internal/connevents/ebpf"
	"go.opentelemetry.io/obi/pkg/internal/ebpf/tracefs"
	"go.opentelemetry.io/obi/pkg/obi"
	"go.opentelemetry.io/obi/pkg/pipe/global"
	"go.opentelemetry.io/obi/pkg/pipe/swarm"
)

func alog() *slog.Logger {
	return slog.With("component", "agent.ConnectionEvents")
}

// ConnectionEvents is the connection events agent.
type ConnectionEvents struct {
	cfg     *obi.Config
	ctxInfo *global.ContextInfo
}

func ConnectionEventsAgent(ctxInfo *global.ContextInfo, cfg *obi.Config) *ConnectionEvents {
	return &ConnectionEvents{cfg: cfg, ctxInfo: ctxInfo}
}

// Run loads and attaches the BPF object, then runs the pipeline until ctx is
// canceled.
func (a *ConnectionEvents) Run(ctx context.Context) error {
	log := alog()
	log.Info("starting connection events")

	startedAt := time.Now()
	tracer, err := ebpf.NewTracer(&a.cfg.EBPF)
	if err != nil {
		return fmt.Errorf("starting the connection events eBPF tracer: %w", err)
	}
	defer tracer.Close()

	closesReader, err := ringbuf.NewReader(tracer.ClosesMap())
	if err != nil {
		return fmt.Errorf("reading closed connections: %w", err)
	}
	closes := make(chan connevents.Socket)
	go readCloses(ctx, closesReader, closes)

	cfg := &a.cfg.ConnectionEvents
	graph, err := a.buildPipeline(ctx, &source{
		interval:   cfg.CheckpointInterval,
		tracker:    connevents.NewTracker(startedAt, cfg.CheckpointInterval, cfg.IdleHeartbeat),
		checkpoint: tracer.Checkpoint,
		closes:     closes,
	})
	if err != nil {
		return fmt.Errorf("creating the connection events pipeline: %w", err)
	}

	graph.Start(ctx, swarm.WithCancelTimeout(tracefs.EffectiveShutdownTimeout(a.cfg.ShutdownTimeout)))
	log.Info("connection events started")

	<-ctx.Done()
	if err := <-graph.Done(); err != nil {
		return fmt.Errorf("stopping the connection events pipeline: %w", err)
	}
	log.Info("connection events stopped")
	return nil
}

// readCloses sends each closed connection from the ring buffer to out, until
// ctx is canceled.
func readCloses(ctx context.Context, rd *ringbuf.Reader, out chan<- connevents.Socket) {
	defer close(out)
	go func() {
		<-ctx.Done()
		rd.Close()
	}()

	for {
		rec, err := rd.Read()
		if errors.Is(err, ringbuf.ErrClosed) {
			return
		}
		if err != nil {
			alog().Warn("can't read a closed connection", "error", err)
			continue
		}

		sock, err := ebpf.ParseRecord(rec.RawSample)
		if err != nil {
			alog().Warn("can't parse a closed connection", "error", err)
			continue
		}

		select {
		case out <- sock:
		case <-ctx.Done():
			return
		}
	}
}
