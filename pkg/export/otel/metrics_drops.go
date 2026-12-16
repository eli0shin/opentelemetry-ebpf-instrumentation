// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package otel // import "go.opentelemetry.io/obi/pkg/export/otel"

import (
	"context"
	"fmt"
	"log/slog"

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

// dropEndLabels are a dropped packet's ends, as the decorators name them: the
// source and destination as the packet traveled. There are no addresses, so
// there is one series per end pair, reason and transport per reporter.
var dropEndLabels = []attr.Name{
	attr.SrcCIDR,
	attr.DstCIDR,
	attr.K8sSrcNamespace,
	attr.K8sSrcOwnerName,
	attr.K8sSrcOwnerType,
	attr.K8sDstNamespace,
	attr.K8sDstOwnerName,
	attr.K8sDstOwnerType,
}

func dmlog() *slog.Logger {
	return slog.With("component", "otel.NetworkDropsExporter")
}

// networkDropsExporter builds obi.network.drops from the dropped packets.
type networkDropsExporter struct {
	drops *Expirer[*connevents.Drop, metric2.Int64Counter, int64]
	in    <-chan []*connevents.Drop
}

// NetworkDropsExporterProvider exports the dropped packets as a metric, when
// an OpenTelemetry metrics export is set.
func NetworkDropsExporterProvider(
	ctxInfo *global.ContextInfo,
	cfg *otelcfg.MetricsConfig,
	input *msg.Queue[[]*connevents.Drop],
) swarm.InstanceFunc {
	return func(ctx context.Context) (swarm.RunFunc, error) {
		if !cfg.EndpointEnabled() {
			return swarm.EmptyRunFunc()
		}
		exporter, err := newNetworkDropsExporter(ctx, ctxInfo, cfg, input)
		if err != nil {
			return nil, err
		}
		return exporter.Do, nil
	}
}

func newNetworkDropsExporter(
	ctx context.Context,
	ctxInfo *global.ContextInfo,
	cfg *otelcfg.MetricsConfig,
	input *msg.Queue[[]*connevents.Drop],
) (*networkDropsExporter, error) {
	exporter, err := ctxInfo.OTELMetricsExporter.Instantiate(ctx)
	if err != nil {
		return nil, fmt.Errorf("instantiating the network drops exporter: %w", err)
	}
	exporter = instrumentMetricsExporter(ctxInfo.Metrics, exporter)

	provider := metric.NewMeterProvider(
		metric.WithResource(createFilteredNetworkResource(ctxInfo.NodeMeta.HostID, nil)),
		metric.WithReader(metric.NewPeriodicReader(exporter, metric.WithInterval(cfg.GetInterval()))),
		metric.WithView(startAtZeroView(attributes.NetworkDrops.OTEL, connectionScopeName)),
	)
	meter := provider.Meter(connectionScopeName)

	drops, err := meter.Int64Counter(attributes.NetworkDrops.OTEL,
		metric2.WithDescription("packets the kernel dropped, by drop reason, transport and ends"),
		metric2.WithUnit(attributes.NetworkDrops.Unit))
	if err != nil {
		return nil, fmt.Errorf("creating the network drops counter: %w", err)
	}

	dmlog().Debug("exporting network drops")
	return &networkDropsExporter{
		drops: NewExpirer[*connevents.Drop, metric2.Int64Counter, int64](ctx, drops, dropLabelGetters(), timeNow, cfg.TTL),
		in:    input.Subscribe(msg.SubscriberName("otel.NetworkDropsExporter")),
	}, nil
}

// dropLabelGetters reads the reason and transport from the drop, and its ends
// from the metadata the Kubernetes and CIDR decorators set. An end label the
// decorators didn't set is left off.
func dropLabelGetters() []attributes.Field[*connevents.Drop, attribute.KeyValue] {
	fields := []attributes.Field[*connevents.Drop, attribute.KeyValue]{
		{
			ExposedName: "drop.reason",
			Get: func(d *connevents.Drop) attribute.KeyValue {
				return attribute.String("drop.reason", d.Reason)
			},
		},
		{
			ExposedName: "network.transport",
			Get: func(d *connevents.Drop) attribute.KeyValue {
				return attribute.String("network.transport", d.Transport)
			},
		},
	}
	for _, name := range dropEndLabels {
		key := name.OTEL()
		fields = append(fields, attributes.Field[*connevents.Drop, attribute.KeyValue]{
			ExposedName: string(key),
			Get: func(d *connevents.Drop) attribute.KeyValue {
				v := d.Attrs.Metadata[name]
				if v == "" {
					return attribute.KeyValue{}
				}
				return key.String(v)
			},
		})
	}
	return fields
}

func (de *networkDropsExporter) Do(ctx context.Context) {
	for drops := range de.in {
		for _, d := range drops {
			counter, attrs := de.drops.ForRecord(d)
			counter.Add(ctx, int64(d.Packets), metric2.WithAttributeSet(attrs))
		}
	}
}
