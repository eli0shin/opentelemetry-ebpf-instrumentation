// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package connevents

import (
	"os"
	"path/filepath"
	"strconv"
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
		name: "pod container seen from another container's cgroup namespace",
		path: "/../../../burstable/pod4a163a05-439d-484b-8e53-2968bc15824f/" + testContainerID,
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

// fakeProc writes a /proc/<pid>/cgroup file for each pid.
func fakeProc(t *testing.T, cgroups map[uint32]string) string {
	t.Helper()
	root := t.TempDir()
	for pid, content := range cgroups {
		dir := filepath.Join(root, strconv.FormatUint(uint64(pid), 10))
		require.NoError(t, os.Mkdir(dir, 0o755))
		require.NoError(t, os.WriteFile(filepath.Join(dir, "cgroup"), []byte(content), 0o644))
	}
	return root
}

func TestOwnerNamerReadsTheCgroupV2Line(t *testing.T) {
	root := fakeProc(t, map[uint32]string{
		10: "12:memory:/whatever\n0::/system.slice/ssh.service\n",
	})
	n, err := newOwnerNamer(root)
	require.NoError(t, err)

	assert.Equal(t, OwnerNames{Unit: "ssh.service"}, n.name(Owner{PID: 10, Comm: "sshd", CgroupID: 3}))
}

func TestOwnerNamerNamesAnExitedProcessByItsCgroup(t *testing.T) {
	root := fakeProc(t, map[uint32]string{10: "0::/system.slice/cron.service\n"})
	n, err := newOwnerNamer(root)
	require.NoError(t, err)
	require.Equal(t, OwnerNames{Unit: "cron.service"}, n.name(Owner{PID: 10, CgroupID: 3}))

	assert.Equal(t, OwnerNames{Unit: "cron.service"}, n.name(Owner{PID: 11, CgroupID: 3}),
		"process 11 has exited, and shared process 10's cgroup")
	assert.Equal(t, OwnerNames{}, n.name(Owner{PID: 12, CgroupID: 4}),
		"process 12 has exited, in a cgroup no record named")
}

func TestOwnerNamerNamesThePodOfAContainer(t *testing.T) {
	root := fakeProc(t, map[uint32]string{
		10: "0::/kubepods/besteffort/pod4a163a05-439d-484b-8e53-2968bc15824f/" + testContainerID + "\n",
	})
	n, err := newOwnerNamer(root)
	require.NoError(t, err)
	n.pod = func(containerID string) (string, string) {
		if containerID == testContainerID {
			return "web-abc", "default"
		}
		return "", ""
	}

	assert.Equal(t, OwnerNames{ContainerID: testContainerID, PodName: "web-abc", PodNamespace: "default"},
		n.name(Owner{PID: 10, CgroupID: 3}))
}

func TestOwnerNamerSkipsAnUnknownOwner(t *testing.T) {
	n, err := newOwnerNamer(t.TempDir())
	require.NoError(t, err)

	assert.Equal(t, OwnerNames{}, n.name(Owner{}))
}
