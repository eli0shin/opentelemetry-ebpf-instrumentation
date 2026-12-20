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
)

const (
	initiatorsFileName = "conn_initiators"

	// initiatorsFileVersion is the version of the initiators file's layout,
	// which is its own rather than the BPF map's, so that a build whose map
	// layout changes still reads the file an older build wrote. A change to
	// the file's layout needs a new version. Version 2 also discards the
	// files of builds that kept closed connections, which would otherwise
	// fill the map again on every restart.
	initiatorsFileVersion uint32 = 2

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
}

func recordOf(key *NetSkConnInitiatorKeyT, initiator uint8) initiatorRecord {
	return initiatorRecord{
		LowIP:     key.LowIp.In6U.U6Addr8,
		HighIP:    key.HighIp.In6U.U6Addr8,
		LowPort:   key.LowIpPort,
		HighPort:  key.HighIpPort,
		Initiator: initiator,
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
// their connection's FIN or RST, or by LRU eviction.
type initiatorStore struct {
	log    *slog.Logger
	path   string
	bootID uuid.UUID
}

// newInitiatorStore returns a store in stateDir, or nil when stateDir is
// empty.
func newInitiatorStore(stateDir string) (*initiatorStore, error) {
	if stateDir == "" {
		return nil, nil
	}

	bootID, err := readBootID()
	if err != nil {
		return nil, err
	}

	return &initiatorStore{
		log:    tlog().With("component", "netolly.InitiatorStore"),
		path:   filepath.Join(stateDir, initiatorsFileName),
		bootID: bootID,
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
	if header.Magic != initiatorsFileMagic || header.Version != initiatorsFileVersion {
		return fmt.Errorf("the connection initiators file %s has an unknown format, version %d",
			s.path, header.Version)
	}
	if header.BootID != s.bootID {
		s.log.Info("not restoring connection initiators saved before the last reboot", "path", s.path)
		return nil
	}

	restored, err := restoreRecords(rd, header.Count, m)
	if err != nil {
		return fmt.Errorf("restoring from the connection initiators file %s: %w", s.path, err)
	}

	s.log.Info("restored connection initiators", "path", s.path, "entries", restored)

	return nil
}

func restoreRecords(rd io.Reader, count uint32, m *ebpf.Map) (int, error) {
	restored := 0
	for range count {
		var record initiatorRecord
		if err := binary.Read(rd, binary.LittleEndian, &record); err != nil {
			return restored, err
		}
		if record.Initiator > initiatorHigh {
			return restored, fmt.Errorf("unknown initiator %d", record.Initiator)
		}
		// Agents of this file version before udp_startup_flows saved UDP flows
		// first seen in their startup window as unknown, which would leave a
		// later flow between the same ends unknown. Those still running are
		// first seen again in this agent's.
		if record.Initiator == initiatorUnknown {
			continue
		}

		err := m.Update(record.key(), record.Initiator, ebpf.UpdateNoExist)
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

// save replaces the file with records, which readRecords read.
func (s *initiatorStore) save(records []initiatorRecord) error {
	if err := s.write(records); err != nil {
		return fmt.Errorf("writing the connection initiators file %s: %w", s.path, err)
	}

	return nil
}

func readRecords(m *ebpf.Map) ([]initiatorRecord, error) {
	var records []initiatorRecord
	var key NetSkConnInitiatorKeyT
	var initiator uint8
	entries := m.Iterate()
	for entries.Next(&key, &initiator) {
		records = append(records, recordOf(&key, initiator))
	}

	if err := entries.Err(); err != nil {
		return nil, fmt.Errorf("reading connection initiators: %w", err)
	}

	return records, nil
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
