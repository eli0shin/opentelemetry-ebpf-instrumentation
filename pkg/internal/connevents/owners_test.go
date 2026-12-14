// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package connevents

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const testContainerID = "40c03570b6f4c30bc8d69923d37ee698f5cfcced92c7b7df1c47f6f7887378a9"

func TestNamesFromCgroupPath(t *testing.T) {
	for _, tc := range []struct {
		name string
		path string
		want OwnerNames
	}{{
		name: "pod container",
		path: "/kubepods/burstable/pod4a163a05-439d-484b-8e53-2968bc15824f/" + testContainerID,
		want: OwnerNames{ContainerID: testContainerID},
	}, {
		name: "systemd unit",
		path: "/system.slice/otelcol-contrib.service",
		want: OwnerNames{Unit: "otelcol-contrib.service"},
	}, {
		name: "systemd unit in a sub-slice",
		path: "/system.slice/system-getty.slice/getty@tty1.service",
		want: OwnerNames{Unit: "getty@tty1.service"},
	}, {
		name: "LXC container",
		path: "/lxc/101/ns/system.slice/nginx.service",
		want: OwnerNames{Unit: "lxc/101"},
	}, {
		name: "Docker container inside an LXC container",
		path: "/lxc/147/ns/system.slice/docker-" + testContainerID + ".scope",
		want: OwnerNames{ContainerID: testContainerID, Unit: "lxc/147"},
	}, {
		name: "Docker container on a systemd host",
		path: "/system.slice/docker-" + testContainerID + ".scope",
		want: OwnerNames{ContainerID: testContainerID, Unit: "docker-" + testContainerID + ".scope"},
	}, {
		name: "Talos system service",
		path: "/system/runtime",
		want: OwnerNames{},
	}, {
		name: "user session",
		path: "/user.slice/user-1000.slice/session-3.scope",
		want: OwnerNames{},
	}, {
		name: "root cgroup",
		path: "/",
		want: OwnerNames{},
	}} {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(t, tc.want, namesFromCgroupPath(tc.path))
		})
	}
}

const testPodCgroup = "kubepods/besteffort/pod4a163a05-439d-484b-8e53-2968bc15824f/" + testContainerID

// fakeCgroups creates a directory for each cgroup path under a new hierarchy
// root, and returns the root.
func fakeCgroups(t *testing.T, paths ...string) string {
	t.Helper()
	root := t.TempDir()
	for _, p := range paths {
		require.NoError(t, os.MkdirAll(filepath.Join(root, p), 0o755))
	}
	return root
}

// cgroupID returns the ID of a fake cgroup: its directory's inode number.
func cgroupID(t *testing.T, root, path string) uint64 {
	t.Helper()
	id, err := inode(filepath.Join(root, path))
	require.NoError(t, err)
	return id
}

// exitedPID runs a process to completion and returns its pid.
func exitedPID(t *testing.T) uint32 {
	t.Helper()
	cmd := exec.Command("true")
	require.NoError(t, cmd.Run())
	return uint32(cmd.Process.Pid)
}

func TestOwnerNamerNamesACgroupByItsID(t *testing.T) {
	root := fakeCgroups(t, "system.slice/ssh.service", "system.slice/cron.service")
	n, err := newOwnerNamer(root)
	require.NoError(t, err)

	assert.Equal(t, OwnerNames{Unit: "ssh.service"},
		n.Name(Owner{PID: 10, Comm: "sshd", CgroupID: cgroupID(t, root, "system.slice/ssh.service")}))
	assert.Equal(t, OwnerNames{Unit: "cron.service"},
		n.Name(Owner{PID: 11, Comm: "cron", CgroupID: cgroupID(t, root, "system.slice/cron.service")}))
}

func TestOwnerNamerNamesAProcessThatExitedBeforeItWasNamed(t *testing.T) {
	root := fakeCgroups(t, testPodCgroup)
	n, err := newOwnerNamer(root)
	require.NoError(t, err)

	assert.Equal(t, OwnerNames{ContainerID: testContainerID},
		n.Name(Owner{PID: exitedPID(t), Comm: "curl", CgroupID: cgroupID(t, root, testPodCgroup)}))
}

func TestOwnerNamerNamesTheAgentsOwnPod(t *testing.T) {
	// In its own cgroup namespace, the agent's /proc/self/cgroup reads 0::/,
	// but the host's hierarchy names its cgroup.
	root := fakeCgroups(t, testPodCgroup)
	n, err := newOwnerNamer(root)
	require.NoError(t, err)
	n.pod = func(containerID string) (string, string) {
		if containerID == testContainerID {
			return "o2-flows-abc", "openobserve"
		}
		return "", ""
	}

	assert.Equal(t, OwnerNames{ContainerID: testContainerID, PodName: "o2-flows-abc", PodNamespace: "openobserve"},
		n.Name(Owner{PID: uint32(os.Getpid()), Comm: "otelcol-obi", CgroupID: cgroupID(t, root, testPodCgroup)}))
}

func TestOwnerNamerNamesACgroupCreatedSinceTheHierarchyWasRead(t *testing.T) {
	root := fakeCgroups(t, "system.slice/ssh.service")
	n, err := newOwnerNamer(root)
	require.NoError(t, err)
	require.Equal(t, OwnerNames{Unit: "ssh.service"},
		n.Name(Owner{PID: 10, CgroupID: cgroupID(t, root, "system.slice/ssh.service")}))

	require.NoError(t, os.MkdirAll(filepath.Join(root, "lxc/101/ns/system.slice/nginx.service"), 0o755))
	assert.Equal(t, OwnerNames{Unit: "lxc/101"},
		n.Name(Owner{PID: 11, CgroupID: cgroupID(t, root, "lxc/101/ns/system.slice/nginx.service")}))
}

func TestOwnerNamerKeepsTheNamesOfARemovedCgroup(t *testing.T) {
	root := fakeCgroups(t, testPodCgroup)
	n, err := newOwnerNamer(root)
	require.NoError(t, err)
	id := cgroupID(t, root, testPodCgroup)
	require.Equal(t, OwnerNames{ContainerID: testContainerID}, n.Name(Owner{PID: 10, CgroupID: id}))

	require.NoError(t, os.RemoveAll(filepath.Join(root, "kubepods")))
	assert.Equal(t, OwnerNames{ContainerID: testContainerID}, n.Name(Owner{PID: 10, CgroupID: id}))
}

func TestOwnerNamerSkipsACgroupNotInTheHierarchy(t *testing.T) {
	root := fakeCgroups(t, "system.slice/ssh.service")
	n, err := newOwnerNamer(root)
	require.NoError(t, err)

	assert.Equal(t, OwnerNames{}, n.Name(Owner{PID: 10, CgroupID: cgroupID(t, t.TempDir(), ".")}))
}

func TestOwnerNamerNamesThePodOfAContainer(t *testing.T) {
	root := fakeCgroups(t, testPodCgroup)
	n, err := newOwnerNamer(root)
	require.NoError(t, err)
	podKnown := false
	n.pod = func(containerID string) (string, string) {
		if podKnown && containerID == testContainerID {
			return "web-abc", "default"
		}
		return "", ""
	}
	id := cgroupID(t, root, testPodCgroup)
	require.Equal(t, OwnerNames{ContainerID: testContainerID}, n.Name(Owner{PID: 10, CgroupID: id}))

	podKnown = true
	assert.Equal(t, OwnerNames{ContainerID: testContainerID, PodName: "web-abc", PodNamespace: "default"},
		n.Name(Owner{PID: 10, CgroupID: id}), "the informer learned of the pod after its cgroup was named")
}

func TestOwnerNamerSkipsAnUnknownOwner(t *testing.T) {
	n, err := newOwnerNamer(t.TempDir())
	require.NoError(t, err)

	assert.Equal(t, OwnerNames{}, n.Name(Owner{}))
}
