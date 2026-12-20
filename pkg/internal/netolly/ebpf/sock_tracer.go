// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux

// Copyright Grafana Labs
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package ebpf // import "go.opentelemetry.io/obi/pkg/internal/netolly/ebpf"

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/rlimit"
	"golang.org/x/sys/unix"

	"go.opentelemetry.io/obi/pkg/config"
	"go.opentelemetry.io/obi/pkg/ebpf/ringbuf"
	"go.opentelemetry.io/obi/pkg/ebpf/timing"
	convenience "go.opentelemetry.io/obi/pkg/internal/ebpf/convenience"
	"go.opentelemetry.io/obi/pkg/netolly/flowdef"
)

// $BPF_CLANG and $BPF_CFLAGS are set by the Makefile.
//go:generate $BPF2GO -cc $BPF_CLANG -cflags $BPF_CFLAGS -type flow_metrics_t -type flow_id_t -type flow_record_t -type packet_count_t -type udp_server_key_t -type listener_key -type conn_initiator_key_t -type conn_initiator_t -type seeded_initiator_t -target $BPF_TARGETS NetSk ../../../../bpf/netolly/flows_sock.c -- -I../../../../bpf

// udpFlowIdle is how long a UDP flow must go without packets to have ended,
// so that its conn_initiators entry leaves and the next packet between its
// ends opens a new flow. It is conntrack's timeout for a UDP stream. Running
// flows send far more often: video, cluster heartbeats and VPN keepalives go
// at most seconds without a packet. Tests shorten it.
var udpFlowIdle = 2 * time.Minute

// udpFirstPacketDelay is how long after the agent starts a UDP flow must
// first be seen for its first packet to name the initiator. Flows seen
// earlier were already running, as a running flow goes no longer than
// udpFlowIdle without packets. Tests shorten it.
var udpFirstPacketDelay = udpFlowIdle

// constants defined in flows_common.h as "volatile const"
const (
	constUDPFirstPacketAfterNs = "udp_first_packet_after_ns"
	constUDPFlowIdleNs         = "udp_flow_idle_ns"
)

// sockFilterObjects are the socket filter and every map of flows_sock.c,
// without the seeding iterators, which load separately.
type sockFilterObjects struct {
	NetSkMaps
	ObiSocketFilter *ebpf.Program `ebpf:"obi_socket__filter"`
}

func (o *sockFilterObjects) Close() error {
	return errors.Join(o.NetSkMaps.Close(), o.ObiSocketFilter.Close())
}

// SockFlowFetcher reads and forwards the Flows from the eBPF kernel space with a socket filter implementation.
// It provides access both to flows that are aggregated in the kernel space (via PerfCPU hashmap)
// and to flows that are forwarded by the kernel via ringbuffer because could not be aggregated
// in the map
type SockFlowFetcher struct {
	log *slog.Logger
	// seederMu is held through a whole seeding, which can wait for the
	// Kubernetes informer, so it is separate from objectsMu
	seederMu sync.Mutex
	seeder   *initiatorSeeder
	// initiators is nil when no state directory is set. saveMu orders its
	// saves, so that a periodic one can't replace the one Close makes.
	initiators *initiatorStore
	saveMu     sync.Mutex
	objectsMu  sync.Mutex
	objects    *sockFilterObjects
	// packetSock is the AF_PACKET socket the filter is attached to, or -1
	// once the fetcher closes
	packetSock    int
	ringbufReader *ringbuf.Reader
	flowMapReader flowMapReader
}

func NewSockFlowFetcher(
	sampling, cacheMaxSize int,
	portGuessPolicy flowdef.PortGuessPolicy,
	stateDir string,
	cfg *config.EBPFTracer,
) (*SockFlowFetcher, error) {
	startTime := uint64(timing.MonoTimeNow())
	tlog := tlog()
	if err := rlimit.RemoveMemlock(); err != nil {
		tlog.Warn("can't remove mem lock. The agent could not be able to start eBPF programs",
			"error", err)
	}

	objects := sockFilterObjects{}
	spec, err := LoadNetSk()
	if err != nil {
		return nil, fmt.Errorf("loading BPF data: %w", err)
	}

	// Resize aggregated flows and flow directions maps according to user-provided configuration
	spec.Maps[aggregatedFlowsMap].MaxEntries = uint32(cacheMaxSize)
	spec.Maps[flowDirectionsMap].MaxEntries = uint32(cacheMaxSize)

	convenience.SetupMapSizes(spec, cfg.MapsConfig.GlobalScaleFactor)

	traceMsgs := 0
	if tlog.Enabled(context.TODO(), slog.LevelDebug) {
		traceMsgs = 1
	}
	// numeric values defined in flows_common.h
	portGuessing := uint8(0)
	if portGuessPolicy == flowdef.PortGuessOrdinal {
		portGuessing = 1
	}
	if err := convenience.RewriteConstants(spec, map[string]any{
		constSampling:              uint32(sampling),
		constTraceMessages:         uint8(traceMsgs),
		constPortGuessing:          portGuessing,
		constUDPFirstPacketAfterNs: startTime + uint64(udpFirstPacketDelay),
		constUDPFlowIdleNs:         uint64(udpFlowIdle),
		gBpfDebug:                  cfg.BpfDebug,
	}); err != nil {
		return nil, fmt.Errorf("rewriting BPF constants: %w", err)
	}

	// Loading takes a copy of the spec, as it rewrites the maps it shares.
	// The seeding iterators load from another copy, so that a kernel that
	// rejects them still collects flows.
	sharedMaps := map[string]*ebpf.Map{}
	var mu sync.Mutex
	if err := convenience.LoadSpec(spec.Copy(), &objects, nil, sharedMaps, &mu, "", nil); err != nil {
		printVerifierErrorInfo(err)
		return nil, err
	}

	seeder, err := loadInitiatorSeeder(spec.Copy(), sharedMaps, &mu, &objects.NetSkMaps)
	if err != nil {
		printVerifierErrorInfo(err)
		tlog.Warn("can't load the socket iterators; connections open before the agent started keep an unknown initiator",
			"error", err)
	}

	// The previous agent's initiators go in before the filter sees a packet,
	// which would record a running UDP flow as one of unknown initiator.
	initiators := restoreInitiators(stateDir, objects.ConnInitiators, udpFlowIdle)

	fd, err := unix.Socket(unix.AF_PACKET, unix.SOCK_RAW, int(htons(unix.ETH_P_ALL)))
	if err == nil {
		ssoErr := syscall.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_ATTACH_BPF, objects.ObiSocketFilter.FD())
		if ssoErr != nil {
			return nil, fmt.Errorf("loading and assigning BPF objects: %w", ssoErr)
		}
	} else {
		return nil, fmt.Errorf("loading and assigning BPF objects: %w", err)
	}

	// read events from socket filter ringbuffer
	flows, err := ringbuf.NewReader(objects.DirectFlows)
	if err != nil {
		return nil, fmt.Errorf("accessing to ringbuffer: %w", err)
	}
	return &SockFlowFetcher{
		log:           tlog,
		objects:       &objects,
		packetSock:    fd,
		seeder:        seeder,
		initiators:    initiators,
		ringbufReader: flows,
		flowMapReader: chooseMapReader(cfg.ForceBPFMapReader, objects.AggregatedFlows, cacheMaxSize, startTime),
	}, nil
}

// SeedInitiators records who initiated each open TCP connection now and every
// seedInterval, until ctx is done.
func (m *SockFlowFetcher) SeedInitiators(ctx context.Context) {
	ticker := time.NewTicker(seedInterval)
	defer ticker.Stop()

	for m.seedInitiators() {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

// seedInitiators returns false once there is no seeder: it didn't load, or
// the fetcher closed.
func (m *SockFlowFetcher) seedInitiators() bool {
	m.seederMu.Lock()
	defer m.seederMu.Unlock()
	if m.seeder == nil {
		return false
	}

	start := time.Now()
	if err := m.seeder.seed(); err != nil {
		m.log.Warn("can't seed connection initiators", "error", err)
		return true
	}
	m.log.Debug("seeded connection initiators", "duration", time.Since(start))

	return true
}

// restoreInitiators puts the initiators a previous agent saved in stateDir
// into m, and returns the store to save them to, or nil if there is none.
func restoreInitiators(stateDir string, m *ebpf.Map, udpFlowIdle time.Duration) *initiatorStore {
	store, err := newInitiatorStore(stateDir, udpFlowIdle)
	if err != nil {
		tlog().Warn("can't keep connection initiators across restarts", "error", err)
		return nil
	}
	if store == nil {
		return nil
	}

	if err := store.restore(m); err != nil {
		tlog().Warn("can't restore the connection initiators of the previous agent", "error", err)
	}

	return store
}

// SaveInitiators saves the recorded connection initiators to the state
// directory every initiatorsSaveInterval, until ctx is done. Close saves them
// too; saving as it goes keeps them when the agent stops without closing.
func (m *SockFlowFetcher) SaveInitiators(ctx context.Context) {
	if m.initiators == nil {
		return
	}

	ticker := time.NewTicker(initiatorsSaveInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}

		if !m.saveInitiators() {
			return
		}
	}
}

// saveInitiators returns false once the fetcher closes. It holds objectsMu
// only to read the map, so that writing the file doesn't hold up flow eviction.
func (m *SockFlowFetcher) saveInitiators() bool {
	m.saveMu.Lock()
	defer m.saveMu.Unlock()

	records, open, err := m.readInitiators()
	if !open {
		return false
	}
	if err == nil {
		err = m.initiators.save(records)
	}
	if err != nil {
		m.log.Warn("can't save connection initiators", "error", err)
	}

	return true
}

// readInitiators returns open false once the fetcher closes.
func (m *SockFlowFetcher) readInitiators() (records []initiatorRecord, open bool, err error) {
	m.objectsMu.Lock()
	defer m.objectsMu.Unlock()
	if m.objects == nil {
		return nil, false, nil
	}

	records, err = m.initiators.readRecords(m.objects.ConnInitiators)
	return records, true, err
}

// saveFinalInitiators saves the initiators of a closing fetcher's map, after
// any periodic save.
func (m *SockFlowFetcher) saveFinalInitiators(connInitiators *ebpf.Map) error {
	m.saveMu.Lock()
	defer m.saveMu.Unlock()

	records, err := m.initiators.readRecords(connInitiators)
	if err != nil {
		return err
	}

	return m.initiators.save(records)
}

func printVerifierErrorInfo(err error) {
	if ve, ok := errors.AsType[*ebpf.VerifierError](err); ok {
		_, _ = fmt.Fprintf(os.Stderr, "Error Log:\n %v\n", strings.Join(ve.Log, "\n"))
	}
}

// LookupPacketStats returns the internal BPF accounting of how many
// flow packets are accounted in the namespace and how many are ignored in the
// BPF space due to internal map collisions.
// Callers use it to report map-collision drops.
func (m *SockFlowFetcher) LookupPacketStats() (NetPacketCount, error) {
	m.objectsMu.Lock()
	defer m.objectsMu.Unlock()
	if m.objects == nil {
		return NetPacketCount{}, ErrTracerTerminated
	}
	return lookupPacketStats(m.objects.FlowPacketStats)
}

func (m *SockFlowFetcher) DebugEventsMap() *ebpf.Map {
	return m.objects.DebugEvents
}

// Close any resources that are taken up by the socket filter, the filter itself and some maps.
func (m *SockFlowFetcher) Close() error {
	m.log.Debug("unregistering eBPF objects")

	var errs []error
	// m.ringbufReader.Read is a blocking operation, so we need to close the ring buffer
	// from another goroutine to avoid the system not being able to exit if there
	// isn't traffic in a given interface
	if m.ringbufReader != nil {
		if err := m.ringbufReader.Close(); err != nil {
			errs = append(errs, err)
		}
	}

	// the seeder uses the objects' maps, so it closes first
	m.seederMu.Lock()
	if m.seeder != nil {
		if err := m.seeder.Close(); err != nil {
			errs = append(errs, err)
		}
		m.seeder = nil
	}
	m.seederMu.Unlock()

	m.objectsMu.Lock()
	obj := m.objects
	m.objects = nil
	packetSock := m.packetSock
	m.packetSock = -1
	m.objectsMu.Unlock()

	if packetSock >= 0 {
		if err := unix.Close(packetSock); err != nil {
			errs = append(errs, err)
		}
	}
	// with the filter detached, the initiators are saved as they finally are
	if obj != nil && m.initiators != nil {
		if err := m.saveFinalInitiators(obj.ConnInitiators); err != nil {
			errs = append(errs, err)
		}
	}
	if obj != nil {
		if err := obj.Close(); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func (m *SockFlowFetcher) ReadRingBuf() (ringbuf.Record, error) {
	return m.ringbufReader.Read()
}

// LookupAndDeleteMap returns no flows once the fetcher closes. It holds
// objectsMu through the read so that Close can't close the map under it.
func (m *SockFlowFetcher) LookupAndDeleteMap() map[NetFlowId]*NetFlowMetrics {
	m.objectsMu.Lock()
	defer m.objectsMu.Unlock()
	if m.objects == nil {
		return nil
	}

	flows, err := m.flowMapReader.lookupAndDeleteMap()
	if err != nil {
		m.log.Error("failed to read flows from eBPF map", "error", err)
	}
	return flows
}

func isLittleEndian() bool {
	var a uint16 = 1

	return *(*byte)(unsafe.Pointer(&a)) == 1
}

func htons(a uint16) uint16 {
	if isLittleEndian() {
		var arr [2]byte
		binary.LittleEndian.PutUint16(arr[:], a)
		return binary.BigEndian.Uint16(arr[:])
	}
	return a
}
