// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package agent // import "go.opentelemetry.io/obi/pkg/netolly/agent"

import (
	"context"
	"net/netip"

	"go.opentelemetry.io/obi/pkg/appolly/app"
	"go.opentelemetry.io/obi/pkg/internal/helpers/container"
	"go.opentelemetry.io/obi/pkg/internal/netolly/ebpf"
	"go.opentelemetry.io/obi/pkg/kube"
)

// podIPsFromInformer finds a process's pod by its container, through the
// Kubernetes informer. It returns nil when Kubernetes is disabled.
func podIPsFromInformer(informer *kube.MetadataProvider) ebpf.PodIPsFunc {
	if !informer.IsKubeEnabled() {
		return nil
	}

	return func(ctx context.Context, pid uint32) []netip.Addr {
		store, err := informer.Get(ctx)
		if err != nil {
			alog().Debug("can't get the Kubernetes store", "error", err)
			return nil
		}

		info, err := container.InfoForPID(app.PID(pid))
		if err != nil {
			return nil
		}

		pod := store.PodByContainerID(info.ContainerID)
		if pod == nil {
			return nil
		}

		addrs := make([]netip.Addr, 0, len(pod.Meta.Ips))
		for _, ip := range pod.Meta.Ips {
			if addr, err := netip.ParseAddr(ip); err == nil {
				addrs = append(addrs, addr)
			}
		}

		return addrs
	}
}
