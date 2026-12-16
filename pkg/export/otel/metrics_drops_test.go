// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package otel

import (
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

func startNetworkDrops(t *testing.T) (*msg.Queue[[]*connevents.Drop], *connectionMetrics) {
	t.Helper()
	exported := &connectionMetrics{metrics: map[string]pmetric.Metric{}}
	cfg := &otelcfg.MetricsConfig{
		Interval:      20 * time.Millisecond,
		TTL:           time.Minute,
		MetricsExport: exported.export,
	}
	input := msg.NewQueue[[]*connevents.Drop](msg.ChannelBufferLen(10))

	run, err := NetworkDropsExporterProvider(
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

func TestNetworkDropsAreCountedByReasonTransportAndEnds(t *testing.T) {
	input, exported := startNetworkDrops(t)

	ends := func() pipe.CommonAttrs {
		return pipe.CommonAttrs{Metadata: map[attr.Name]string{
			attr.SrcCIDR:         "lan",
			attr.DstCIDR:         "pods",
			attr.K8sDstNamespace: "default",
			attr.K8sDstOwnerName: "web",
			attr.K8sDstOwnerType: "Deployment",
			attr.K8sDstNodeName:  "worker-1",
		}}
	}
	input.Send([]*connevents.Drop{
		{Attrs: ends(), Reason: "no_socket", Transport: "udp", Packets: 3},
		{Attrs: ends(), Reason: "no_socket", Transport: "udp", Packets: 4},
		{Attrs: ends(), Reason: "tcp_old_sequence", Transport: "tcp", Packets: 2},
	})

	require.Eventually(t, func() bool {
		drops, ok := exported.get("obi.network.drops")
		return ok && drops.Sum().DataPoints().Len() == 2
	}, 5*time.Second, 10*time.Millisecond, "one series per reason and transport")
	drops, _ := exported.get("obi.network.drops")
	assert.Equal(t, "{packet}", drops.Unit())
	assert.True(t, drops.Sum().IsMonotonic())

	got := map[string]int64{}
	points := drops.Sum().DataPoints()
	for i := 0; i < points.Len(); i++ {
		labels := points.At(i).Attributes().AsRaw()
		got[labels["drop.reason"].(string)+"/"+labels["network.transport"].(string)] = points.At(i).IntValue()

		delete(labels, "drop.reason")
		delete(labels, "network.transport")
		assert.Equal(t, map[string]any{
			"src.cidr":           "lan",
			"dst.cidr":           "pods",
			"k8s.dst.namespace":  "default",
			"k8s.dst.owner.name": "web",
			"k8s.dst.owner.type": "Deployment",
		}, labels, "the ends without their nodes")
	}
	assert.Equal(t, map[string]int64{"no_socket/udp": 7, "tcp_old_sequence/tcp": 2}, got)
}

func TestNetworkDropsOfAnExpiredSeriesAreCountedWhenItReturns(t *testing.T) {
	clock := fakeTimeNow(t)
	input, exported := startNetworkDrops(t)

	assertCountedAcrossExpiry(t, clock, time.Minute, exported, func(n int64) {
		input.Send([]*connevents.Drop{{Reason: "full_ring", Transport: "udp", Packets: uint64(n)}})
	}, "obi.network.drops")
}
