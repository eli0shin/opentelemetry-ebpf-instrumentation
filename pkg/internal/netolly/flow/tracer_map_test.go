// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package flow

import (
	"context"
	"testing"
	"time"

	"go.opentelemetry.io/obi/pkg/export/imetrics"
	"go.opentelemetry.io/obi/pkg/internal/netolly/ebpf"
	"go.opentelemetry.io/obi/pkg/internal/testutil"
	"go.opentelemetry.io/obi/pkg/pipe/global"
	"go.opentelemetry.io/obi/pkg/pipe/msg"
)

const evictionWait = 5 * time.Second

// Evictions requested while TraceLoop stops must not send to its queue after
// TraceLoop marks it closeable. Run under -race.
func TestMapTracerStopsEvictingBeforeItReturns(t *testing.T) {
	const runs = 50
	for range runs {
		runMapTracerUntilStopped(t)
	}
}

func runMapTracerUntilStopped(t *testing.T) {
	tracer := NewMapTracer(&global.ContextInfo{Metrics: imetrics.NoopReporter{}}, fakeMapFetcher{}, time.Millisecond)
	out := msg.NewQueue[[]*ebpf.Record](msg.ChannelBufferLen(1))
	evicted := out.Subscribe()

	ctx, cancel := context.WithCancel(t.Context())
	stopped := make(chan struct{})
	go func() {
		tracer.TraceLoop(out)(ctx)
		close(stopped)
	}()

	go func() {
		for {
			select {
			case <-stopped:
				return
			default:
				tracer.Flush()
			}
		}
	}()

	testutil.ReadChannel(t, evicted, evictionWait)
	cancel()
	testutil.DrainUntilClosed(evicted)
	<-stopped
}

type fakeMapFetcher struct{}

func (fakeMapFetcher) LookupAndDeleteMap() map[ebpf.NetFlowId]*ebpf.NetFlowMetrics {
	return map[ebpf.NetFlowId]*ebpf.NetFlowMetrics{{IfIndex: 1}: {Packets: 1}}
}

func (fakeMapFetcher) LookupPacketStats() (ebpf.NetPacketCount, error) {
	return ebpf.NetPacketCount{}, nil
}
