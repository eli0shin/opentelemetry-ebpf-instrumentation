// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package ebpf // import "go.opentelemetry.io/obi/pkg/internal/netolly/ebpf"

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"sync"
	"syscall"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"

	"go.opentelemetry.io/obi/pkg/ebpf/timing"
	convenience "go.opentelemetry.io/obi/pkg/internal/ebpf/convenience"
)

// seedInterval is how often the seeder walks the sockets again, to pick up
// new listeners, pods and UDP binds.
const seedInterval = time.Minute

// seedPrograms are the socket iterators in flows_sock.c that seed seeded_initiators.
type seedPrograms struct {
	TaskFileListeners *ebpf.Program `ebpf:"obi_iter_task_file_listeners"`
	TCPListeners      *ebpf.Program `ebpf:"obi_iter_tcp_listeners"`
	TaskFileConns     *ebpf.Program `ebpf:"obi_iter_task_file_conns"`
	TCPConns          *ebpf.Program `ebpf:"obi_iter_tcp_conns"`
}

func (p *seedPrograms) Close() error {
	return errors.Join(
		p.TaskFileListeners.Close(),
		p.TCPListeners.Close(),
		p.TaskFileConns.Close(),
		p.TCPConns.Close(),
	)
}

// initiatorSeeder records which end initiated the connections that were open
// before the agent started, which the socket filter never sees a SYN for.
// The end whose local port has a listening socket is the server's.
type initiatorSeeder struct {
	log      *slog.Logger
	programs seedPrograms
	// listener passes first, then connection passes
	passes []*link.Iter

	listeners        *ebpf.Map
	seededInitiators *ebpf.Map
	udpBinds         *ebpf.Map
	udpServers       *ebpf.Map
	localAddrs       *ebpf.Map

	ownNetNS uint32
}

// loadInitiatorSeeder loads the seeding iterators of spec. They share the
// socket filter's maps through sharedMaps, as every map they use is
// OBI_PIN_INTERNAL.
func loadInitiatorSeeder(
	spec *ebpf.CollectionSpec,
	sharedMaps map[string]*ebpf.Map,
	mu *sync.Mutex,
	maps *NetSkMaps,
) (*initiatorSeeder, error) {
	netNS, err := ownNetNS()
	if err != nil {
		return nil, err
	}

	s := &initiatorSeeder{
		log:              tlog().With("component", "netolly.InitiatorSeeder"),
		listeners:        maps.Listeners,
		seededInitiators: maps.SeededInitiators,
		udpBinds:         maps.UdpBinds,
		udpServers:       maps.UdpServers,
		localAddrs:       maps.LocalAddrs,
		ownNetNS:         netNS,
	}

	if err := convenience.LoadSpec(spec, &s.programs, nil, sharedMaps, mu, "", nil); err != nil {
		return nil, fmt.Errorf("loading socket iterators: %w", err)
	}

	for _, prog := range []*ebpf.Program{
		s.programs.TaskFileListeners,
		s.programs.TCPListeners,
		s.programs.TaskFileConns,
		s.programs.TCPConns,
	} {
		pass, err := link.AttachIter(link.IterOptions{Program: prog})
		if err != nil {
			s.Close()
			return nil, fmt.Errorf("attaching socket iterator %s: %w", prog, err)
		}
		s.passes = append(s.passes, pass)
	}

	return s, nil
}

func ownNetNS() (uint32, error) {
	info, err := os.Stat("/proc/self/ns/net")
	if err != nil {
		return 0, fmt.Errorf("reading the agent's network namespace: %w", err)
	}

	return uint32(info.Sys().(*syscall.Stat_t).Ino), nil
}

func (s *initiatorSeeder) Close() error {
	var errs []error
	for _, pass := range s.passes {
		errs = append(errs, pass.Close())
	}
	errs = append(errs, s.programs.Close())

	return errors.Join(errs...)
}

// seed walks every socket once: it records listeners and UDP binds, seeds
// seeded_initiators for every established TCP connection and drops the
// connections it no longer finds, then rewrites udp_servers and local_addrs.
func (s *initiatorSeeder) seed() error {
	if err := errors.Join(clearMap(s.listeners), clearMap(s.udpBinds)); err != nil {
		return fmt.Errorf("clearing the previous walk: %w", err)
	}

	walkStart := uint64(timing.MonoTimeNow())
	for _, pass := range s.passes {
		if err := runIter(pass); err != nil {
			return err
		}
	}

	if err := deleteSeededBefore(s.seededInitiators, walkStart); err != nil {
		return fmt.Errorf("dropping the initiators of closed connections: %w", err)
	}

	return s.syncUDPServers()
}

// deleteSeededBefore deletes the seeded_initiators entries the iterators last
// saw before seenNs, in bpf_ktime_get_ns time: those of connections a walk
// since then didn't find open. The packets of some, such as a container's
// behind NAT, never cross the agent's interfaces, so their close is never
// seen.
func deleteSeededBefore(m *ebpf.Map, seenNs uint64) error {
	var stale []NetSkConnInitiatorKeyT
	var key NetSkConnInitiatorKeyT
	var seeded NetSkSeededInitiatorT
	entries := m.Iterate()
	for entries.Next(&key, &seeded) {
		if seeded.SeenNs < seenNs {
			stale = append(stale, key)
		}
	}
	if err := entries.Err(); err != nil {
		return err
	}

	var errs []error
	for _, key := range stale {
		if err := m.Delete(key); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
			errs = append(errs, err)
		}
	}

	return errors.Join(errs...)
}

func runIter(it *link.Iter) error {
	rd, err := it.Open()
	if err != nil {
		return fmt.Errorf("opening socket iterator: %w", err)
	}
	defer rd.Close()

	if _, err := io.Copy(io.Discard, rd); err != nil {
		return fmt.Errorf("reading socket iterator: %w", err)
	}

	return nil
}

func (s *initiatorSeeder) syncUDPServers() error {
	binds := map[NetSkListenerKey]uint32{}
	var bind NetSkListenerKey
	var pid uint32
	entries := s.udpBinds.Iterate()
	for entries.Next(&bind, &pid) {
		binds[bind] = pid
	}
	if err := entries.Err(); err != nil {
		return fmt.Errorf("reading UDP binds: %w", err)
	}

	// The iterators record the kernel's tgid, which names the process in
	// /proc as long as the agent runs in the host's PID namespace, as it must
	// to walk other processes' sockets.
	resolver := newUDPBindAddrs(s.log, procNetNSAddrs)
	// the agent's own namespace holds the addresses its socket filter sees
	resolver.netNS(s.ownNetNS, uint32(os.Getpid()))

	servers := resolver.udpServerKeys(binds)
	if err := replaceMapKeys(s.udpServers, servers); err != nil {
		return fmt.Errorf("writing UDP servers: %w", err)
	}
	if err := replaceMapKeys(s.localAddrs, resolver.localAddrs()); err != nil {
		return fmt.Errorf("writing local addresses: %w", err)
	}

	return nil
}

// replaceMapKeys makes want the keys of m, a map whose values are unused.
func replaceMapKeys[K comparable](m *ebpf.Map, want map[K]struct{}) error {
	var stale []K
	var key K
	var unused uint8
	entries := m.Iterate()
	for entries.Next(&key, &unused) {
		if _, ok := want[key]; ok {
			delete(want, key)
			continue
		}
		stale = append(stale, key)
	}
	if err := entries.Err(); err != nil {
		return err
	}

	var errs []error
	for _, key := range stale {
		if err := m.Delete(key); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
			errs = append(errs, err)
		}
	}
	for key := range want {
		errs = append(errs, m.Put(key, uint8(1)))
	}

	return errors.Join(errs...)
}

func clearMap(m *ebpf.Map) error {
	var keys [][]byte
	var key []byte
	var unused []byte
	entries := m.Iterate()
	for entries.Next(&key, &unused) {
		keys = append(keys, key)
		key = nil
	}
	if err := entries.Err(); err != nil {
		return err
	}

	var errs []error
	for _, key := range keys {
		if err := m.Delete(key); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
			errs = append(errs, err)
		}
	}

	return errors.Join(errs...)
}
