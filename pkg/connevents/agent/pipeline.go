// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package agent // import "go.opentelemetry.io/obi/pkg/connevents/agent"

import (
	"context"

	"go.opentelemetry.io/obi/pkg/export/otel"
	"go.opentelemetry.io/obi/pkg/internal/connevents"
	"go.opentelemetry.io/obi/pkg/internal/connevents/export"
	msgh "go.opentelemetry.io/obi/pkg/internal/helpers/msg"
	"go.opentelemetry.io/obi/pkg/internal/pipe/cidr"
	"go.opentelemetry.io/obi/pkg/internal/pipe/transform/k8s"
	"go.opentelemetry.io/obi/pkg/pipe/swarm"
)

// buildPipeline connects the source to the Kubernetes and CIDR decorators,
// which name each end as they name a flow's ends, and to the exporters: the
// records as logs, and their RTTs and retransmits as metrics.
func (a *ConnectionEvents) buildPipeline(ctx context.Context, src *source) (*swarm.Runner, error) {
	swi := &swarm.Instancer{}

	records := msgh.QueueFromConfig[[]*connevents.Record](a.cfg, a.ctxInfo.Metrics, "connEvents")
	src.out = records
	swi.Add(swarm.DirectInstance(src.run), swarm.WithID("ConnectionEventsSource"))

	kubeDecorated := msgh.QueueFromConfig[[]*connevents.Record](a.cfg, a.ctxInfo.Metrics, "kubeDecoratedConnEvents")
	swi.Add(k8s.MetadataDecoratorProvider(ctx, &a.cfg.Attributes.Kubernetes, a.ctxInfo.K8sInformer,
		connevents.RecordAttrs, records, kubeDecorated), swarm.WithID("K8sMetadataDecorator"))

	decorated := msgh.QueueFromConfig[[]*connevents.Record](a.cfg, a.ctxInfo.Metrics, "decoratedConnEvents")
	swi.Add(cidr.DecoratorProvider(a.cfg.NetworkFlows.CIDRs, connevents.RecordAttrs, kubeDecorated, decorated),
		swarm.WithID("CIDRDecorator"))

	swi.Add(swarm.DirectInstance(export.LogsExporterProvider(a.cfg.ConnectionEvents.LogsExport, decorated)),
		swarm.WithID("LogsExporter"))
	swi.Add(swarm.DirectInstance(export.PrinterProvider(a.cfg.ConnectionEvents.Print, decorated)),
		swarm.WithID("Printer"))
	swi.Add(otel.ConnectionMetricsExporterProvider(a.ctxInfo, &a.cfg.OTELMetrics, decorated),
		swarm.WithID("MetricsExporter"))

	return swi.Instance(ctx)
}
