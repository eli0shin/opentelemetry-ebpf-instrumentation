// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package ebpf // import "go.opentelemetry.io/obi/pkg/internal/netolly/ebpf"

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/cilium/ebpf"
	"github.com/google/uuid"

	"go.opentelemetry.io/obi/pkg/ebpf/timing"
)

const (
	initiatorsFileName = "conn_initiators"

	// initiatorsFileVersion is the version of the initiators file's layout,
	// which is its own rather than the BPF map's, so that a build whose map
	// layout changes still reads the file an older build wrote. A change to
	// the file's layout needs a new version. Version 2 also discards the
	// files of builds that kept closed connections, which would otherwise
	// fill the map again on every restart. Version 3 adds whether each entry
	// expires when idle. Version 4 keeps version 3's layout, but no longer
	// holds the connections seeded from sockets whose packets the agent never
	// sees, such as a container's behind NAT, which never close.
	initiatorsFileVersion uint32 = 4

	// initiatorsFileVersionUnseenTCP is the previous version, whose TCP
	// entries may be a connection the agent never sees, which this one
	// restores as expiring when idle
	initiatorsFileVersionUnseenTCP uint32 = 3

	// initiatorsFileVersionWithoutExpiry is version 2, which this one still
	// restores
	initiatorsFileVersionWithoutExpiry uint32 = 2

	// initiatorsSaveInterval is how often a running agent saves the
	// initiators, for when it stops without closing
	initiatorsSaveInterval = time.Minute

	bootIDPath = "/proc/sys/kernel/random/boot_id"
)

const (
	// initiatorUnknown is INITIATOR_UNKNOWN in flows_common.h
	initiatorUnknown uint8 = 0

	// initiatorHigh is the largest value of a conn_initiators entry,
	// INITIATOR_HIGH in flows_common.h
	initiatorHigh uint8 = 2
)

var initiatorsFileMagic = [8]byte{'O', 'B', 'I', 'C', 'O', 'N', 'N', 'I'}

type initiatorsFileHeader struct {
	Magic   [8]byte
	Version uint32
	// BootID is the kernel's boot when the file was written. A reboot ends
	// every connection, so a file from another boot is discarded.
	BootID uuid.UUID
	Count  uint32
}

// initiatorRecord is a conn_initiators entry in the file
type initiatorRecord struct {
	LowIP     [16]byte
	HighIP    [16]byte
	LowPort   uint16
	HighPort  uint16
	Initiator uint8
	// ExpiresWhenIdle is conn_initiator's expires_when_idle. The file has no
	// last-seen time: every entry it holds was live when it was saved, as
	// the save leaves idle ones out, so each counts as seen at restore. Time
	// the agent was down isn't time the flow was idle.
	ExpiresWhenIdle uint8
}

// initiatorRecordWithoutExpiry is an entry in a file of
// initiatorsFileVersionWithoutExpiry
type initiatorRecordWithoutExpiry struct {
	LowIP     [16]byte
	HighIP    [16]byte
	LowPort   uint16
	HighPort  uint16
	Initiator uint8
}

// expiring returns r as an entry that expires when idle. Its file doesn't
// say whether it is a UDP flow's, nor whether its flow was still live, so it
// counts as a UDP flow's: the flow keeps its entry with its next packet, and
// an ended one leaves after the idle window. A TCP connection's next packet
// within the window stops its entry expiring (lookup_conn_initiator); one
// with no packet by then loses its entry.
func (r *initiatorRecordWithoutExpiry) expiring() initiatorRecord {
	return initiatorRecord{
		LowIP:           r.LowIP,
		HighIP:          r.HighIP,
		LowPort:         r.LowPort,
		HighPort:        r.HighPort,
		Initiator:       r.Initiator,
		ExpiresWhenIdle: 1,
	}
}

func recordOf(key *NetSkConnInitiatorKeyT, initiator *NetSkConnInitiatorT) initiatorRecord {
	return initiatorRecord{
		LowIP:           key.LowIp.In6U.U6Addr8,
		HighIP:          key.HighIp.In6U.U6Addr8,
		LowPort:         key.LowIpPort,
		HighPort:        key.HighIpPort,
		Initiator:       initiator.Index,
		ExpiresWhenIdle: initiator.ExpiresWhenIdle,
	}
}

// value returns r as a conn_initiators entry seen at nowNs
func (r *initiatorRecord) value(nowNs uint64) NetSkConnInitiatorT {
	return NetSkConnInitiatorT{
		LastSeenNs:      nowNs,
		Index:           r.Initiator,
		ExpiresWhenIdle: r.ExpiresWhenIdle,
	}
}

func (r *initiatorRecord) key() NetSkConnInitiatorKeyT {
	var key NetSkConnInitiatorKeyT
	key.LowIp.In6U.U6Addr8 = r.LowIP
	key.HighIp.In6U.U6Addr8 = r.HighIP
	key.LowIpPort = r.LowPort
	key.HighIpPort = r.HighPort

	return key
}

// initiatorStore keeps the entries of conn_initiators in a file, so that
// the next agent, of this build or another, still directs the connections
// this one saw open: their handshake or first packet has passed by then.
// Entries go back into the map as they were, so they still expire with
// their connection's FIN or RST, their UDP flow going udpFlowIdle without
// packets, or by LRU eviction.
type initiatorStore struct {
	log         *slog.Logger
	path        string
	bootID      uuid.UUID
	udpFlowIdle time.Duration
}

// newInitiatorStore returns a store in stateDir, or nil when stateDir is
// empty. udpFlowIdle is the filter's udp_flow_idle_ns.
func newInitiatorStore(stateDir string, udpFlowIdle time.Duration) (*initiatorStore, error) {
	if stateDir == "" {
		return nil, nil
	}

	bootID, err := readBootID()
	if err != nil {
		return nil, err
	}

	return &initiatorStore{
		log:         tlog().With("component", "netolly.InitiatorStore"),
		path:        filepath.Join(stateDir, initiatorsFileName),
		bootID:      bootID,
		udpFlowIdle: udpFlowIdle,
	}, nil
}

func readBootID() (uuid.UUID, error) {
	raw, err := os.ReadFile(bootIDPath)
	if err != nil {
		return uuid.UUID{}, fmt.Errorf("reading the kernel's boot ID: %w", err)
	}

	bootID, err := uuid.Parse(strings.TrimSpace(string(raw)))
	if err != nil {
		return uuid.UUID{}, fmt.Errorf("parsing the kernel's boot ID: %w", err)
	}

	return bootID, nil
}

// restore puts the entries of the file into m, without replacing any m
// already has. It restores nothing from a file of another boot, or none.
func (s *initiatorStore) restore(m *ebpf.Map) error {
	file, err := os.Open(s.path)
	if errors.Is(err, os.ErrNotExist) {
		s.log.Info("no connection initiators to restore", "path", s.path)
		return nil
	}
	if err != nil {
		return fmt.Errorf("opening the connection initiators file: %w", err)
	}
	defer file.Close()

	rd := bufio.NewReader(file)
	var header initiatorsFileHeader
	if err := binary.Read(rd, binary.LittleEndian, &header); err != nil {
		return fmt.Errorf("reading the connection initiators file %s: %w", s.path, err)
	}
	if header.Magic != initiatorsFileMagic || !restorableVersion(header.Version) {
		return fmt.Errorf("the connection initiators file %s has an unknown format, version %d",
			s.path, header.Version)
	}
	if header.BootID != s.bootID {
		s.log.Info("not restoring connection initiators saved before the last reboot", "path", s.path)
		return nil
	}

	restored, err := s.restoreRecords(rd, &header, m)
	if err != nil {
		return fmt.Errorf("restoring from the connection initiators file %s: %w", s.path, err)
	}

	s.log.Info("restored connection initiators", "path", s.path, "entries", restored)

	return nil
}

func (s *initiatorStore) restoreRecords(rd io.Reader, header *initiatorsFileHeader, m *ebpf.Map) (int, error) {
	nowNs := uint64(timing.MonoTimeNow())
	restored := 0
	for range header.Count {
		record, err := readRecord(rd, header.Version)
		if err != nil {
			return restored, err
		}
		if record.Initiator > initiatorHigh {
			return restored, fmt.Errorf("unknown initiator %d", record.Initiator)
		}
		// Agents of version 2 before udp_startup_flows saved UDP flows first
		// seen in their startup window as unknown, which would leave a later
		// flow between the same ends unknown. Those still running are first
		// seen again in this agent's.
		if record.Initiator == initiatorUnknown {
			continue
		}

		err = m.Update(record.key(), record.value(nowNs), ebpf.UpdateNoExist)
		if errors.Is(err, ebpf.ErrKeyExist) {
			continue
		}
		if err != nil {
			return restored, err
		}
		restored++
	}

	return restored, nil
}

func restorableVersion(version uint32) bool {
	switch version {
	case initiatorsFileVersion, initiatorsFileVersionUnseenTCP, initiatorsFileVersionWithoutExpiry:
		return true
	default:
		return false
	}
}

// readRecord reads an entry from a file of version, as an entry of this
// version.
func readRecord(rd io.Reader, version uint32) (initiatorRecord, error) {
	if version == initiatorsFileVersionWithoutExpiry {
		var record initiatorRecordWithoutExpiry
		err := binary.Read(rd, binary.LittleEndian, &record)
		return record.expiring(), err
	}

	var record initiatorRecord
	err := binary.Read(rd, binary.LittleEndian, &record)
	// A TCP entry of version 3 may be a connection whose packets the agent
	// never sees, which would never leave: it expires unless a packet sees
	// it, as a version 2 entry does
	if version == initiatorsFileVersionUnseenTCP {
		record.ExpiresWhenIdle = 1
	}
	return record, err
}

// idle returns whether initiator is a UDP flow's that went s.udpFlowIdle
// without packets by nowNs, and so has ended, as lookup_conn_initiator
// decides. An entry seen after nowNs isn't idle.
func (s *initiatorStore) idle(initiator *NetSkConnInitiatorT, nowNs uint64) bool {
	return initiator.ExpiresWhenIdle != 0 && nowNs >= initiator.LastSeenNs+uint64(s.udpFlowIdle)
}

// save replaces the file with records, which readRecords read.
func (s *initiatorStore) save(records []initiatorRecord) error {
	if err := s.write(records); err != nil {
		return fmt.Errorf("writing the connection initiators file %s: %w", s.path, err)
	}

	return nil
}

// readRecords returns the entries of m, and removes from m the idle ones,
// whose flows have ended. A UDP flow no packet looks up again would
// otherwise keep its entry until LRU eviction, which takes live ones too.
func (s *initiatorStore) readRecords(m *ebpf.Map) ([]initiatorRecord, error) {
	nowNs := uint64(timing.MonoTimeNow())

	var records []initiatorRecord
	var idleKeys []NetSkConnInitiatorKeyT
	var key NetSkConnInitiatorKeyT
	var initiator NetSkConnInitiatorT
	entries := m.Iterate()
	for entries.Next(&key, &initiator) {
		if s.idle(&initiator, nowNs) {
			idleKeys = append(idleKeys, key)
			continue
		}
		records = append(records, recordOf(&key, &initiator))
	}
	if err := entries.Err(); err != nil {
		return nil, fmt.Errorf("reading connection initiators: %w", err)
	}

	// deleting while iterating would restart the iteration
	if err := s.removeIdle(m, idleKeys, nowNs); err != nil {
		return nil, fmt.Errorf("removing idle connection initiators: %w", err)
	}

	return records, nil
}

// removeIdle removes from m the entries of keys that are still idle at nowNs.
// A packet may have replaced one since it was read, after its flow had
// ended: the new flow's entry must stay, or its reply would be taken for its
// first packet.
func (s *initiatorStore) removeIdle(m *ebpf.Map, keys []NetSkConnInitiatorKeyT, nowNs uint64) error {
	for i := range keys {
		var initiator NetSkConnInitiatorT
		err := m.Lookup(&keys[i], &initiator)
		if errors.Is(err, ebpf.ErrKeyNotExist) {
			continue
		}
		if err != nil {
			return err
		}

		if !s.idle(&initiator, nowNs) {
			continue
		}

		err = m.Delete(&keys[i])
		if err != nil && !errors.Is(err, ebpf.ErrKeyNotExist) {
			return err
		}
	}

	return nil
}

// write replaces the file in one rename, so that an agent stopped while
// writing leaves the previous file whole.
func (s *initiatorStore) write(records []initiatorRecord) error {
	dir := filepath.Dir(s.path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}

	tmp, err := os.CreateTemp(dir, initiatorsFileName+".tmp-*")
	if err != nil {
		return err
	}

	err = s.writeRecords(tmp, records)
	if closeErr := tmp.Close(); err == nil {
		err = closeErr
	}
	if err == nil {
		err = os.Rename(tmp.Name(), s.path)
	}
	if err != nil {
		_ = os.Remove(tmp.Name())
	}

	return err
}

func (s *initiatorStore) writeRecords(file *os.File, records []initiatorRecord) error {
	header := initiatorsFileHeader{
		Magic:   initiatorsFileMagic,
		Version: initiatorsFileVersion,
		BootID:  s.bootID,
		Count:   uint32(len(records)),
	}

	wr := bufio.NewWriter(file)
	if err := binary.Write(wr, binary.LittleEndian, header); err != nil {
		return err
	}
	if err := binary.Write(wr, binary.LittleEndian, records); err != nil {
		return err
	}
	if err := wr.Flush(); err != nil {
		return err
	}

	return file.Sync()
}
