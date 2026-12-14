// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package connevents // import "go.opentelemetry.io/obi/pkg/internal/connevents"

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/hashicorp/golang-lru/v2/simplelru"

	"go.opentelemetry.io/obi/pkg/internal/helpers/container"
	"go.opentelemetry.io/obi/pkg/kube"
)

// ownerCgroupsCacheLen bounds the cgroups whose names are kept. Each running
// pod container, systemd unit and LXC container is one cgroup, and so is each
// slice and scope above or inside them.
const ownerCgroupsCacheLen = 16384

// hostCgroupRoot is where the host mounts the cgroup v2 hierarchy. In a
// container, it must be the host's hierarchy, mounted read-only, and not the
// container's own cgroup namespace.
const hostCgroupRoot = "/sys/fs/cgroup"

// rootCgroupID is the ID of the hierarchy's root: kernfs numbers its nodes
// from 1.
const rootCgroupID = 1

// The cgroup v2 line of /proc/<pid>/cgroup, which the container ID formats
// expect.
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

// OwnerNamer names a socket's owner from its cgroup ID: a pod, through the
// Kubernetes informer when it is enabled, a systemd unit or an LXC container.
// A cgroup's ID is the inode number of its directory in the cgroup v2
// hierarchy, so the name depends neither on the owner process still running
// nor on the agent's cgroup namespace.
//
// OwnerNamer is not safe for concurrent use.
type OwnerNamer struct {
	cgroupRoot string
	// cgroups names each cgroup the hierarchy had when it was last read. It
	// keeps a removed cgroup's names until they are evicted, and empty names
	// for an ID that was gone by then: the kernel never reuses a cgroup ID.
	cgroups *simplelru.LRU[uint64, OwnerNames]
	// pod returns the name and namespace of the pod a container belongs to,
	// or empty strings. nil without the Kubernetes informer.
	pod func(containerID string) (name, namespace string)
}

// NewOwnerNamer creates an OwnerNamer that reads the host's cgroup v2
// hierarchy, and names pods through k8sInformer when it is enabled.
func NewOwnerNamer(ctx context.Context, k8sInformer *kube.MetadataProvider) (*OwnerNamer, error) {
	n, err := newOwnerNamer(hostCgroupRoot)
	if err != nil {
		return nil, err
	}
	warnUnlessHostHierarchy(hostCgroupRoot)
	if !k8sInformer.IsKubeEnabled() {
		return n, nil
	}

	store, err := k8sInformer.Get(ctx)
	if err != nil {
		return nil, fmt.Errorf("instantiating the owner namer: %w", err)
	}
	n.pod = func(containerID string) (string, string) {
		pod := store.PodByContainerID(containerID)
		if pod == nil {
			return "", ""
		}
		return pod.Meta.Name, pod.Meta.Namespace
	}
	return n, nil
}

// Name sets s.OwnerNames from the cgroup of s.Owner.
func (n *OwnerNamer) Name(s *Socket) {
	s.OwnerNames = n.name(s.Owner)
}

func newOwnerNamer(cgroupRoot string) (*OwnerNamer, error) {
	cgroups, err := simplelru.NewLRU[uint64, OwnerNames](ownerCgroupsCacheLen, nil)
	if err != nil {
		return nil, fmt.Errorf("instantiating the owner cgroups cache: %w", err)
	}
	return &OwnerNamer{cgroupRoot: cgroupRoot, cgroups: cgroups}, nil
}

// warnUnlessHostHierarchy warns when root isn't the root of the host's cgroup
// v2 hierarchy, such as a container's own cgroup namespace, where only the
// container's own cgroups can be named.
func warnUnlessHostHierarchy(root string) {
	id, err := inode(root)
	if err != nil {
		olog().Warn("can't read the cgroup hierarchy, so connection owners won't be named",
			"path", root, "error", err)
		return
	}
	if id != rootCgroupID {
		olog().Warn("the cgroup hierarchy isn't the host's, so connection owners outside the agent's"+
			" own cgroup won't be named. Mount the host's cgroup v2 hierarchy read-only there",
			"path", root)
	}
}

func (n *OwnerNamer) name(o Owner) OwnerNames {
	if o.CgroupID == 0 {
		return OwnerNames{}
	}

	names, ok := n.cgroups.Get(o.CgroupID)
	if !ok {
		names = n.nameNewCgroup(o.CgroupID)
	}

	// The informer may learn of a pod after its cgroup was first named.
	if names.ContainerID != "" && n.pod != nil {
		names.PodName, names.PodNamespace = n.pod(names.ContainerID)
	}
	return names
}

// nameNewCgroup reads the hierarchy again to name a cgroup created since it
// was last read.
func (n *OwnerNamer) nameNewCgroup(id uint64) OwnerNames {
	if err := n.readCgroups(); err != nil {
		olog().Debug("can't name a connection's owner", "cgroupID", id, "error", err)
		return OwnerNames{}
	}

	names, ok := n.cgroups.Get(id)
	if !ok {
		// The cgroup was removed before the hierarchy was read.
		n.cgroups.Add(id, OwnerNames{})
	}
	return names
}

// readCgroups names every cgroup in the hierarchy. A cgroup removed while it
// is read is skipped.
func (n *OwnerNamer) readCgroups() error {
	return filepath.WalkDir(n.cgroupRoot, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			if path == n.cgroupRoot {
				return err
			}
			return nil
		}
		if !d.IsDir() {
			return nil
		}

		id, err := inode(path)
		if err != nil {
			return nil
		}
		rel, err := filepath.Rel(n.cgroupRoot, path)
		if err != nil {
			return err
		}
		n.cgroups.Add(id, namesFromCgroupPath(filepath.Join("/", rel)))
		return nil
	})
}

func inode(path string) (uint64, error) {
	info, err := os.Lstat(path)
	if err != nil {
		return 0, err
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, errors.New("no inode number for " + path)
	}
	return stat.Ino, nil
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
