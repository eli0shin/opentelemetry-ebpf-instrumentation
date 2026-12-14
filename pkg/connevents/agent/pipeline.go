// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package agent // import "go.opentelemetry.io/obi/pkg/connevents/agent"

import (
	"context"

	"go.opentelemetry.io/obi/pkg/internal/connevents"
	"go.opentelemetry.io/obi/pkg/internal/connevents/export"
	msgh "go.opentelemetry.io/obi/pkg/internal/helpers/msg"
	"go.opentelemetry.io/obi/pkg/internal/pipe/cidr"
	"go.opentelemetry.io/obi/pkg/internal/pipe/transform/k8s"
	"go.opentelemetry.io/obi/pkg/pipe/swarm"
)

// buildPipeline connects the source to the owner decorator, which names the
// pod, unit or LXC container owning each reporting socket, then to the
// Kubernetes and CIDR decorators, which name each end as they name a flow's
// ends, and to the exporters.
func (a *ConnectionEvents) buildPipeline(ctx context.Context, src *source) (*swarm.Runner, error) {
	swi := &swarm.Instancer{}

	records := msgh.QueueFromConfig[[]*connevents.Record](a.cfg, a.ctxInfo.Metrics, "connEvents")
	src.out = records
	swi.Add(swarm.DirectInstance(src.run), swarm.WithID("ConnectionEventsSource"))

	ownerDecorated := msgh.QueueFromConfig[[]*connevents.Record](a.cfg, a.ctxInfo.Metrics, "ownerDecoratedConnEvents")
	swi.Add(connevents.OwnerDecoratorProvider(ctx, a.ctxInfo.K8sInformer, records, ownerDecorated),
		swarm.WithID("OwnerDecorator"))

	kubeDecorated := msgh.QueueFromConfig[[]*connevents.Record](a.cfg, a.ctxInfo.Metrics, "kubeDecoratedConnEvents")
	swi.Add(k8s.MetadataDecoratorProvider(ctx, &a.cfg.Attributes.Kubernetes, a.ctxInfo.K8sInformer,
		connevents.RecordAttrs, ownerDecorated, kubeDecorated), swarm.WithID("K8sMetadataDecorator"))

	decorated := msgh.QueueFromConfig[[]*connevents.Record](a.cfg, a.ctxInfo.Metrics, "decoratedConnEvents")
	swi.Add(cidr.DecoratorProvider(a.cfg.NetworkFlows.CIDRs, connevents.RecordAttrs, kubeDecorated, decorated),
		swarm.WithID("CIDRDecorator"))

	swi.Add(swarm.DirectInstance(export.LogsExporterProvider(a.cfg.ConnectionEvents.LogsExport, decorated)),
		swarm.WithID("LogsExporter"))
	swi.Add(swarm.DirectInstance(export.PrinterProvider(a.cfg.ConnectionEvents.Print, decorated)),
		swarm.WithID("Printer"))

	return swi.Instance(ctx)
}
