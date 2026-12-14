// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package connevents // import "go.opentelemetry.io/obi/pkg/internal/connevents"

import (
	"bufio"
	"context"
	"fmt"
	"log/slog"
	"os"
	"strconv"
	"strings"

	"github.com/hashicorp/golang-lru/v2/simplelru"

	"go.opentelemetry.io/obi/pkg/internal/helpers/container"
	"go.opentelemetry.io/obi/pkg/kube"
	"go.opentelemetry.io/obi/pkg/pipe/msg"
	"go.opentelemetry.io/obi/pkg/pipe/swarm"
	"go.opentelemetry.io/obi/pkg/pipe/swarm/swarms"
)

// ownerCgroupsCacheLen bounds the cgroups whose names are kept. Each running
// pod container, systemd unit and LXC container is one cgroup.
const ownerCgroupsCacheLen = 4096

// The cgroup v2 line of /proc/<pid>/cgroup.
const cgroupV2Prefix = "0::"

func olog() *slog.Logger {
	return slog.With("component", "connevents.OwnerDecorator")
}

// OwnerNames names the cgroup of a connection's owner.
type OwnerNames struct {
	ContainerID  string
	PodName      string
	PodNamespace string
	// Unit is the systemd unit, such as sshd.service, or lxc/<vmid> for a
	// process in an LXC container.
	Unit string
}

// OwnerDecoratorProvider names each record's owner from its cgroup: a pod,
// through the Kubernetes informer when it is enabled, a systemd unit or an LXC
// container.
func OwnerDecoratorProvider(
	ctx context.Context,
	k8sInformer *kube.MetadataProvider,
	input, output *msg.Queue[[]*Record],
) swarm.InstanceFunc {
	return func(_ context.Context) (swarm.RunFunc, error) {
		namer, err := newOwnerNamer("/proc")
		if err != nil {
			return nil, err
		}
		if k8sInformer.IsKubeEnabled() {
			store, err := k8sInformer.Get(ctx)
			if err != nil {
				return nil, fmt.Errorf("instantiating the owner decorator: %w", err)
			}
			namer.pod = func(containerID string) (string, string) {
				pod := store.PodByContainerID(containerID)
				if pod == nil {
					return "", ""
				}
				return pod.Meta.Name, pod.Meta.Namespace
			}
		}

		in := input.Subscribe(msg.SubscriberName("connevents.OwnerDecorator"))
		return func(ctx context.Context) {
			defer output.Close()
			swarms.ForEachInput(ctx, in, olog().Debug, func(records []*Record) {
				for _, r := range records {
					r.OwnerNames = namer.name(r.Owner)
				}
				output.Send(records)
			})
		}, nil
	}
}

// ownerNamer names an owner by the path of its cgroup, read from its process.
// It keeps each cgroup's names, so a process that has since exited is named
// when another record already named its cgroup.
type ownerNamer struct {
	procRoot string
	cgroups  *simplelru.LRU[uint64, OwnerNames]
	// pod returns the name and namespace of the pod a container belongs to,
	// or empty strings. nil without the Kubernetes informer.
	pod func(containerID string) (name, namespace string)
}

func newOwnerNamer(procRoot string) (*ownerNamer, error) {
	cgroups, err := simplelru.NewLRU[uint64, OwnerNames](ownerCgroupsCacheLen, nil)
	if err != nil {
		return nil, fmt.Errorf("instantiating the owner cgroups cache: %w", err)
	}
	return &ownerNamer{procRoot: procRoot, cgroups: cgroups}, nil
}

func (n *ownerNamer) name(o Owner) OwnerNames {
	if o.PID == 0 || o.CgroupID == 0 {
		return OwnerNames{}
	}

	names, ok := n.cgroups.Get(o.CgroupID)
	if !ok {
		path, err := n.cgroupPath(o.PID)
		if err != nil {
			olog().Debug("can't name a connection's owner", "pid", o.PID, "error", err)
			return OwnerNames{}
		}
		names = namesFromCgroupPath(path)
		n.cgroups.Add(o.CgroupID, names)
	}

	// The informer may learn of a pod after its cgroup was first named.
	if names.ContainerID != "" && n.pod != nil {
		names.PodName, names.PodNamespace = n.pod(names.ContainerID)
	}
	return names
}

// cgroupPath reads the cgroup v2 path of a process. The path is relative to
// the reader's cgroup namespace, so in a container it can start with "/..".
func (n *ownerNamer) cgroupPath(pid uint32) (string, error) {
	f, err := os.Open(n.procRoot + "/" + strconv.FormatUint(uint64(pid), 10) + "/cgroup")
	if err != nil {
		return "", err
	}
	defer f.Close()

	lines := bufio.NewScanner(f)
	for lines.Scan() {
		if path, ok := strings.CutPrefix(lines.Text(), cgroupV2Prefix); ok {
			return path, nil
		}
	}
	if err := lines.Err(); err != nil {
		return "", err
	}
	return "", fmt.Errorf("process %d has no cgroup v2 entry", pid)
}

// namesFromCgroupPath names a cgroup v2 path:
//   - a container ID, in the formats OBI knows, such as
//     /kubepods/burstable/pod<uid>/<container ID>;
//   - /system.slice/[<sub>.slice/...]<unit> is a systemd unit;
//   - /lxc/<vmid>/... is an LXC container on Proxmox.
func namesFromCgroupPath(path string) OwnerNames {
	var names OwnerNames
	names.ContainerID, _ = container.IDFromCgroupEntry(cgroupV2Prefix + path)

	parts := strings.Split(strings.Trim(path, "/"), "/")
	for len(parts) > 0 && parts[0] == ".." {
		parts = parts[1:]
	}
	if len(parts) < 2 {
		return names
	}

	switch parts[0] {
	case "lxc":
		names.Unit = "lxc/" + parts[1]
	case "system.slice":
		for _, p := range parts[1:] {
			if !strings.HasSuffix(p, ".slice") {
				names.Unit = p
				break
			}
		}
	}
	return names
}
