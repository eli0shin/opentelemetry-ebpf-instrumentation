// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

// Copyright Red Hat / IBM
// Copyright Grafana Labs
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// This implementation is a derivation of the code in
// https://github.com/netobserv/netobserv-ebpf-agent/tree/release-1.4

package flow // import "go.opentelemetry.io/obi/pkg/internal/netolly/flow"

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"go.opentelemetry.io/obi/pkg/export/imetrics"
	"go.opentelemetry.io/obi/pkg/internal/netolly/ebpf"
	"go.opentelemetry.io/obi/pkg/pipe/global"
	"go.opentelemetry.io/obi/pkg/pipe/msg"
	"go.opentelemetry.io/obi/pkg/pipe/swarm"
)

func mtlog() *slog.Logger {
	return slog.With("component", "flow.MapTracer")
}

// MapTracer accesses a mapped source of flows (the eBPF PerCPU HashMap), deserializes it into
// a flow Record structure, and performs the accumulation of each perCPU-record into a single flow
type MapTracer struct {
	mapFetcher      mapFetcher
	evictionTimeout time.Duration
	// holds at most one pending eviction request, so the requests that arrive
	// during an eviction trigger a single one after it
	evictionRequests chan struct{}
	imetrics         imetrics.Reporter
	log              *slog.Logger
}

type mapFetcher interface {
	LookupAndDeleteMap() map[ebpf.NetFlowId]*ebpf.NetFlowMetrics
	LookupPacketStats() (ebpf.NetPacketCount, error)
}

func NewMapTracer(ctxInfo *global.ContextInfo, fetcher mapFetcher, evictionTimeout time.Duration) *MapTracer {
	return &MapTracer{
		imetrics:         ctxInfo.Metrics,
		mapFetcher:       fetcher,
		evictionTimeout:  evictionTimeout,
		evictionRequests: make(chan struct{}, 1),
		log:              mtlog(),
	}
}

// Flush requests reading (and removing) all the flows from the source eBPF map
// and sending the entries to the next stage in the pipeline
func (m *MapTracer) Flush() {
	select {
	case m.evictionRequests <- struct{}{}:
	default:
	}
}

// TraceLoop evicts the flows itself, so that no eviction sends to out after
// it marks out closeable.
func (m *MapTracer) TraceLoop(out *msg.Queue[[]*ebpf.Record]) swarm.RunFunc {
	return func(ctx context.Context) {
		defer out.MarkCloseable()
		evictionTicker := time.NewTicker(m.evictionTimeout)
		defer evictionTicker.Stop()
		for {
			select {
			case <-ctx.Done():
				m.log.Debug("exiting trace loop due to context cancellation")
				return
			case <-m.evictionRequests:
				m.log.Debug("flow eviction requested")
				m.evictFlows(ctx, out)
			case <-evictionTicker.C:
				m.log.Debug("triggering flow eviction on timer")
				m.evictFlows(ctx, out)

				count, err := m.mapFetcher.LookupPacketStats()
				switch {
				case errors.Is(err, ebpf.ErrTracerTerminated):
					// fetcher is shutting down; nothing more to report
				case err != nil:
					m.log.Debug("Can't retrieve internal network packet stats", "err", err)
				default:
					m.imetrics.BPFPacketStats(count.Total, count.Ignored)
				}
			}
		}
	}
}

func (m *MapTracer) evictFlows(ctx context.Context, forwardFlows *msg.Queue[[]*ebpf.Record]) {
	flowsMap := m.mapFetcher.LookupAndDeleteMap()
	forwardingFlows := make([]*ebpf.Record, 0, len(flowsMap))
	for flowKey, aggregatedMetrics := range flowsMap {
		forwardingFlows = append(forwardingFlows, ebpf.NewRecord(flowKey, *aggregatedMetrics))
	}
	select {
	case <-ctx.Done():
		m.log.Debug("skipping flow eviction as agent is being stopped")
	default:
		forwardFlows.SendCtx(ctx, forwardingFlows)
	}
	m.log.Debug("flows evicted", "len", len(forwardingFlows))
}
