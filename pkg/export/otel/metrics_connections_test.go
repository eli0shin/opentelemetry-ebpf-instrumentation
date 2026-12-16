// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package otel

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.opentelemetry.io/collector/pdata/pmetric"

	attr "go.opentelemetry.io/obi/pkg/export/attributes/names"
	"go.opentelemetry.io/obi/pkg/export/otel/otelcfg"
	"go.opentelemetry.io/obi/pkg/internal/connevents"
	"go.opentelemetry.io/obi/pkg/internal/pipe"
	"go.opentelemetry.io/obi/pkg/pipe/global"
	"go.opentelemetry.io/obi/pkg/pipe/msg"
)

// connectionMetrics keeps the latest export of each connection metric, and
// the values of every sum point exported, in order.
type connectionMetrics struct {
	mu      sync.Mutex
	metrics map[string]pmetric.Metric
	sums    map[string][]int64
}

func (c *connectionMetrics) export(_ context.Context, md pmetric.Metrics) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	rms := md.ResourceMetrics()
	for i := 0; i < rms.Len(); i++ {
		sms := rms.At(i).ScopeMetrics()
		for j := 0; j < sms.Len(); j++ {
			ms := sms.At(j).Metrics()
			for k := 0; k < ms.Len(); k++ {
				m := pmetric.NewMetric()
				ms.At(k).CopyTo(m)
				c.metrics[m.Name()] = m
				c.recordSum(m)
			}
		}
	}
	return nil
}

func (c *connectionMetrics) recordSum(m pmetric.Metric) {
	if m.Type() != pmetric.MetricTypeSum {
		return
	}
	if c.sums == nil {
		c.sums = map[string][]int64{}
	}
	points := m.Sum().DataPoints()
	for i := 0; i < points.Len(); i++ {
		c.sums[m.Name()] = append(c.sums[m.Name()], points.At(i).IntValue())
	}
}

// sumValues are the values of every point exported for the sum, in order.
func (c *connectionMetrics) sumValues(name string) []int64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]int64(nil), c.sums[name]...)
}

func (c *connectionMetrics) get(name string) (pmetric.Metric, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	m, ok := c.metrics[name]
	return m, ok
}

func startConnectionMetrics(t *testing.T) (*msg.Queue[[]*connevents.Record], *connectionMetrics) {
	t.Helper()
	exported := &connectionMetrics{metrics: map[string]pmetric.Metric{}}
	cfg := &otelcfg.MetricsConfig{
		Interval:      20 * time.Millisecond,
		TTL:           time.Minute,
		MetricsExport: exported.export,
	}
	input := msg.NewQueue[[]*connevents.Record](msg.ChannelBufferLen(10))

	run, err := ConnectionMetricsExporterProvider(
		&global.ContextInfo{OTELMetricsExporter: &otelcfg.MetricsExporterInstancer{Cfg: cfg}}, cfg, input,
	)(t.Context())
	require.NoError(t, err)

	done := make(chan struct{})
	go func() {
		run(t.Context())
		close(done)
	}()
	t.Cleanup(func() {
		input.Close()
		<-done
	})
	return input, exported
}

// edge names a connection's ends as the decorators do.
func edge() pipe.CommonAttrs {
	return pipe.CommonAttrs{Metadata: map[attr.Name]string{
		attr.SrcCIDR:         "lan",
		attr.DstCIDR:         "pods",
		attr.K8sDstNamespace: "default",
		attr.K8sDstOwnerName: "web",
		attr.K8sDstOwnerType: "Deployment",
		attr.K8sDstNodeName:  "worker-1",
	}}
}

func TestConnectionMetricsComeFromTheRecords(t *testing.T) {
	input, exported := startConnectionMetrics(t)

	input.Send([]*connevents.Record{
		{
			Event:      connevents.EventCheckpoint,
			Attrs:      edge(),
			FromClient: connevents.Counter{Delta: 10, Total: 10},
			TCP: connevents.TCPHealth{
				RTT:         2 * time.Millisecond,
				Retransmits: connevents.Counter{Delta: 3, Total: 3},
			},
		},
		{
			Event:      connevents.EventCheckpoint,
			Attrs:      edge(),
			FromClient: connevents.Counter{Total: 10},
			TCP:        connevents.TCPHealth{RTT: 9 * time.Millisecond},
		},
		{
			Event: connevents.EventSummary,
			Attrs: edge(),
			Count: 3,
			TCP:   connevents.TCPHealth{Retransmits: connevents.Counter{Delta: 2}},
			RTTs:  []time.Duration{time.Millisecond, 4 * time.Millisecond, 0},
		},
		{
			Event:          connevents.EventFailed,
			Attrs:          edge(),
			Count:          1,
			SYNRetransmits: 6,
		},
	})

	wantLabels := map[string]any{
		"client.cidr":           "lan",
		"server.cidr":           "pods",
		"k8s.server.namespace":  "default",
		"k8s.server.owner.name": "web",
		"k8s.server.owner.type": "Deployment",
	}

	require.Eventually(t, func() bool {
		rtt, ok := exported.get("obi.connection.rtt")
		return ok && rtt.Histogram().DataPoints().Len() == 1 && rtt.Histogram().DataPoints().At(0).Count() == 3
	}, 5*time.Second, 10*time.Millisecond,
		"one RTT for the checkpoint that moved bytes and one per folded connection with an RTT")
	rtt, _ := exported.get("obi.connection.rtt")
	assert.Equal(t, "s", rtt.Unit())
	point := rtt.Histogram().DataPoints().At(0)
	assert.InDelta(t, 0.007, point.Sum(), 1e-9)
	assert.Equal(t, wantLabels, point.Attributes().AsRaw(), "the ends without their nodes")

	require.Eventually(t, func() bool {
		retransmits, ok := exported.get("obi.connection.retransmits")
		return ok && retransmits.Sum().DataPoints().Len() == 1 && retransmits.Sum().DataPoints().At(0).IntValue() == 5
	}, 5*time.Second, 10*time.Millisecond, "the retransmit deltas, without the failed attempts' SYN retries")
	retransmits, _ := exported.get("obi.connection.retransmits")
	assert.True(t, retransmits.Sum().IsMonotonic())
	assert.Equal(t, wantLabels, retransmits.Sum().DataPoints().At(0).Attributes().AsRaw())
}

func TestConnectionRetransmitsOfAnExpiredSeriesAreCountedWhenItReturns(t *testing.T) {
	clock := fakeTimeNow(t)
	input, exported := startConnectionMetrics(t)

	assertCountedAcrossExpiry(t, clock, time.Minute, exported, func(n int64) {
		input.Send([]*connevents.Record{{
			Event: connevents.EventCheckpoint,
			Attrs: edge(),
			TCP:   connevents.TCPHealth{Retransmits: connevents.Counter{Delta: uint64(n), Total: uint64(n)}},
		}})
	}, "obi.connection.retransmits")
}
