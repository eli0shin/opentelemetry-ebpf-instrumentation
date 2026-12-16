// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package otel // import "go.opentelemetry.io/obi/pkg/export/otel"

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"go.opentelemetry.io/otel/attribute"

	"go.opentelemetry.io/obi/pkg/export/attributes"
	attr "go.opentelemetry.io/obi/pkg/export/attributes/names"
	"go.opentelemetry.io/obi/pkg/export/otel/metric"
	metric2 "go.opentelemetry.io/obi/pkg/export/otel/metric/api/metric"
	"go.opentelemetry.io/obi/pkg/export/otel/otelcfg"
	"go.opentelemetry.io/obi/pkg/internal/connevents"
	"go.opentelemetry.io/obi/pkg/pipe/global"
	"go.opentelemetry.io/obi/pkg/pipe/msg"
	"go.opentelemetry.io/obi/pkg/pipe/swarm"
)

const connectionScopeName = "connection_events"

// connectionLabels are the ends of a connection, named as its records name
// them. There are no addresses or ports, so there is one series per edge per
// reporter.
var connectionLabels = []struct {
	from attr.Name
	to   attribute.Key
}{
	{from: attr.SrcCIDR, to: "client.cidr"},
	{from: attr.DstCIDR, to: "server.cidr"},
	{from: attr.K8sSrcNamespace, to: "k8s.client.namespace"},
	{from: attr.K8sSrcOwnerName, to: "k8s.client.owner.name"},
	{from: attr.K8sSrcOwnerType, to: "k8s.client.owner.type"},
	{from: attr.K8sDstNamespace, to: "k8s.server.namespace"},
	{from: attr.K8sDstOwnerName, to: "k8s.server.owner.name"},
	{from: attr.K8sDstOwnerType, to: "k8s.server.owner.type"},
}

func cmlog() *slog.Logger {
	return slog.With("component", "otel.ConnectionMetricsExporter")
}

// connectionMetricsExporter builds obi.connection.rtt and
// obi.connection.retransmits from the connection records.
type connectionMetricsExporter struct {
	rtt         *Expirer[*connevents.Record, metric2.Float64Histogram, float64]
	retransmits *Expirer[*connevents.Record, metric2.Int64Counter, int64]
	in          <-chan []*connevents.Record
}

// ConnectionMetricsExporterProvider exports the connection records' RTTs and
// retransmits as metrics, when an OpenTelemetry metrics export is set.
func ConnectionMetricsExporterProvider(
	ctxInfo *global.ContextInfo,
	cfg *otelcfg.MetricsConfig,
	input *msg.Queue[[]*connevents.Record],
) swarm.InstanceFunc {
	return func(ctx context.Context) (swarm.RunFunc, error) {
		if !cfg.EndpointEnabled() {
			return swarm.EmptyRunFunc()
		}
		exporter, err := newConnectionMetricsExporter(ctx, ctxInfo, cfg, input)
		if err != nil {
			return nil, err
		}
		return exporter.Do, nil
	}
}

func newConnectionMetricsExporter(
	ctx context.Context,
	ctxInfo *global.ContextInfo,
	cfg *otelcfg.MetricsConfig,
	input *msg.Queue[[]*connevents.Record],
) (*connectionMetricsExporter, error) {
	exporter, err := ctxInfo.OTELMetricsExporter.Instantiate(ctx)
	if err != nil {
		return nil, fmt.Errorf("instantiating the connection metrics exporter: %w", err)
	}
	exporter = instrumentMetricsExporter(ctxInfo.Metrics, exporter)

	isExponential := cfg.HistogramAggregation == otelcfg.HistogramAggregationExponential
	provider := metric.NewMeterProvider(
		metric.WithResource(createFilteredNetworkResource(ctxInfo.NodeMeta.HostID, nil)),
		metric.WithReader(metric.NewPeriodicReader(exporter, metric.WithInterval(cfg.GetInterval()))),
		metric.WithView(newHistogramView(attributes.ConnectionRTT.OTEL, connectionScopeName,
			cfg.Buckets.StatTCPRttHistogram, isExponential, cfg.ExponentialHistogram)),
		metric.WithView(startAtZeroView(attributes.ConnectionRetransmits.OTEL, connectionScopeName)),
	)
	meter := provider.Meter(connectionScopeName)

	rtt, err := meter.Float64Histogram(attributes.ConnectionRTT.OTEL,
		metric2.WithDescription("the smoothed RTT of each connection, once per record whose bytes moved"),
		metric2.WithUnit(attributes.ConnectionRTT.Unit))
	if err != nil {
		return nil, fmt.Errorf("creating the connection RTT histogram: %w", err)
	}

	retransmits, err := meter.Int64Counter(attributes.ConnectionRetransmits.OTEL,
		metric2.WithDescription("TCP segments the reporting sockets sent again"),
		metric2.WithUnit(attributes.ConnectionRetransmits.Unit))
	if err != nil {
		return nil, fmt.Errorf("creating the connection retransmits counter: %w", err)
	}

	labels := connectionLabelGetters()
	cmlog().Debug("exporting connection metrics")
	return &connectionMetricsExporter{
		rtt:         NewExpirer[*connevents.Record, metric2.Float64Histogram, float64](ctx, rtt, labels, timeNow, cfg.TTL),
		retransmits: NewExpirer[*connevents.Record, metric2.Int64Counter, int64](ctx, retransmits, labels, timeNow, cfg.TTL),
		in:          input.Subscribe(msg.SubscriberName("otel.ConnectionMetricsExporter")),
	}, nil
}

// connectionLabelGetters reads each label from the metadata the Kubernetes and
// CIDR decorators set on the record's ends. A label the decorators didn't set
// is left off.
func connectionLabelGetters() []attributes.Field[*connevents.Record, attribute.KeyValue] {
	fields := make([]attributes.Field[*connevents.Record, attribute.KeyValue], 0, len(connectionLabels))
	for _, l := range connectionLabels {
		fields = append(fields, attributes.Field[*connevents.Record, attribute.KeyValue]{
			ExposedName: string(l.to),
			Get: func(r *connevents.Record) attribute.KeyValue {
				v := r.Attrs.Metadata[l.from]
				if v == "" {
					return attribute.KeyValue{}
				}
				return l.to.String(v)
			},
		})
	}
	return fields
}

func (me *connectionMetricsExporter) Do(ctx context.Context) {
	for records := range me.in {
		for _, r := range records {
			me.export(ctx, r)
		}
	}
}

// export records an RTT sample for each record whose bytes moved, and one for
// each connection a summary folded, at its close. A record of an idle
// connection would repeat a stale RTT.
func (me *connectionMetricsExporter) export(ctx context.Context, r *connevents.Record) {
	switch r.Event {
	case connevents.EventOpened, connevents.EventCheckpoint, connevents.EventClosed:
		if r.FromClient.Delta > 0 || r.FromServer.Delta > 0 {
			me.recordRTT(ctx, r, r.TCP.RTT)
		}
	case connevents.EventSummary:
		for _, rtt := range r.RTTs {
			me.recordRTT(ctx, r, rtt)
		}
	default:
		return
	}

	if n := r.TCP.Retransmits.Delta; n > 0 {
		retransmits, attrs := me.retransmits.ForRecord(r)
		retransmits.Add(ctx, int64(n), metric2.WithAttributeSet(attrs))
	}
}

// recordRTT skips an RTT of 0: the socket had no RTT sample yet.
func (me *connectionMetricsExporter) recordRTT(ctx context.Context, r *connevents.Record, rtt time.Duration) {
	if rtt <= 0 {
		return
	}
	histogram, attrs := me.rtt.ForRecord(r)
	histogram.Record(ctx, rtt.Seconds(), metric2.WithAttributeSet(attrs))
}
