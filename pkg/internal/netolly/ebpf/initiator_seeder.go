// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package ebpf // import "go.opentelemetry.io/obi/pkg/internal/netolly/ebpf"

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"sync"
	"syscall"
	"time"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"

	convenience "go.opentelemetry.io/obi/pkg/internal/ebpf/convenience"
)

// seedInterval is how often the seeder walks the sockets again, to pick up
// new listeners, pods and UDP binds.
const seedInterval = time.Minute

// seedPrograms are the socket iterators in flows_sock.c that seed conn_initiators.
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

	listeners  *ebpf.Map
	udpBinds   *ebpf.Map
	udpServers *ebpf.Map

	hostNetNS uint32
	podIPs    PodIPsFunc
}

// loadInitiatorSeeder loads the seeding iterators of spec. They share the
// socket filter's maps through sharedMaps, as every map they use is
// OBI_PIN_INTERNAL.
func loadInitiatorSeeder(
	spec *ebpf.CollectionSpec,
	sharedMaps map[string]*ebpf.Map,
	mu *sync.Mutex,
	maps *NetSkMaps,
	podIPs PodIPsFunc,
) (*initiatorSeeder, error) {
	hostNetNS, err := ownNetNS()
	if err != nil {
		return nil, err
	}

	s := &initiatorSeeder{
		log:        tlog().With("component", "netolly.InitiatorSeeder"),
		listeners:  maps.Listeners,
		udpBinds:   maps.UdpBinds,
		udpServers: maps.UdpServers,
		hostNetNS:  hostNetNS,
		podIPs:     podIPs,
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
// conn_initiators for every established TCP connection, then rewrites
// udp_servers.
func (s *initiatorSeeder) seed(ctx context.Context) error {
	if err := errors.Join(clearMap(s.listeners), clearMap(s.udpBinds)); err != nil {
		return fmt.Errorf("clearing the previous walk: %w", err)
	}

	for _, pass := range s.passes {
		if err := runIter(pass); err != nil {
			return err
		}
	}

	return s.syncUDPServers(ctx)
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

func (s *initiatorSeeder) syncUDPServers(ctx context.Context) error {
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

	resolver := udpBindAddrs{
		hostNetNS: s.hostNetNS,
		hostAddrs: s.hostAddrs(),
	}
	if s.podIPs != nil {
		resolver.podIPs = func(pid uint32) []netip.Addr { return s.podIPs(ctx, pid) }
	}

	return s.replaceUDPServers(resolver.udpServerKeys(binds))
}

func (s *initiatorSeeder) hostAddrs() []netip.Addr {
	ifaceAddrs, err := net.InterfaceAddrs()
	if err != nil {
		s.log.Warn("can't read the host's addresses; wildcard UDP binds in the host namespace are skipped",
			"error", err)
		return nil
	}

	addrs := make([]netip.Addr, 0, len(ifaceAddrs))
	for _, ifaceAddr := range ifaceAddrs {
		prefix, err := netip.ParsePrefix(ifaceAddr.String())
		if err != nil {
			continue
		}
		addrs = append(addrs, prefix.Addr())
	}

	return addrs
}

func (s *initiatorSeeder) replaceUDPServers(want map[NetSkUdpServerKeyT]struct{}) error {
	var stale []NetSkUdpServerKeyT
	var key NetSkUdpServerKeyT
	var unused uint8
	entries := s.udpServers.Iterate()
	for entries.Next(&key, &unused) {
		if _, ok := want[key]; ok {
			delete(want, key)
			continue
		}
		stale = append(stale, key)
	}
	if err := entries.Err(); err != nil {
		return fmt.Errorf("reading UDP servers: %w", err)
	}

	var errs []error
	for _, key := range stale {
		if err := s.udpServers.Delete(key); err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
			errs = append(errs, err)
		}
	}
	for key := range want {
		errs = append(errs, s.udpServers.Put(key, uint8(1)))
	}
	if err := errors.Join(errs...); err != nil {
		return fmt.Errorf("writing UDP servers: %w", err)
	}

	return nil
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
