// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

//go:build linux

package ebpf // import "go.opentelemetry.io/obi/pkg/internal/netolly/ebpf"

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var testBootID = uuid.MustParse("6f1c3b8e-2a4d-4e5f-9a0b-1c2d3e4f5a6b")

func testInitiatorStore(t *testing.T, bootID uuid.UUID) *initiatorStore {
	t.Helper()

	return &initiatorStore{
		log:         tlog(),
		path:        filepath.Join(t.TempDir(), initiatorsFileName),
		bootID:      bootID,
		udpFlowIdle: time.Minute,
	}
}

// Another build reads the file only if its layout is unchanged, so a change
// to it must come with a new initiatorsFileVersion.
func TestInitiatorsFileLayout(t *testing.T) {
	store := testInitiatorStore(t, testBootID)

	record := initiatorRecord{
		LowPort:         443,
		HighPort:        40000,
		Initiator:       initiatorHigh,
		LastSeenNs:      0x0102030405060708,
		ExpiresWhenIdle: 1,
	}
	record.LowIP[15] = 1
	record.HighIP[15] = 2
	require.NoError(t, store.write([]initiatorRecord{record}))

	written, err := os.ReadFile(store.path)
	require.NoError(t, err)
	assert.Equal(t,
		"4f4249434f4e4e49"+"03000000"+"6f1c3b8e2a4d4e5f9a0b1c2d3e4f5a6b"+"01000000"+
			"00000000000000000000000000000001"+"00000000000000000000000000000002"+"bb01"+"409c"+"02"+
			"0807060504030201"+"01",
		hex.EncodeToString(written))
}

func TestRestoreWithoutAFile(t *testing.T) {
	store := testInitiatorStore(t, testBootID)

	// nothing to restore leaves the map alone
	assert.NoError(t, store.restore(nil))
}

func TestRestoreSkipsAFileOfAnotherBoot(t *testing.T) {
	previous := testInitiatorStore(t, uuid.MustParse("0b6b5f2e-7c1d-4a3e-8f9a-0b1c2d3e4f50"))
	require.NoError(t, previous.write([]initiatorRecord{{Initiator: initiatorHigh}}))

	store := testInitiatorStore(t, testBootID)
	store.path = previous.path

	// a reboot ended every connection, so the map is left alone
	assert.NoError(t, store.restore(nil))
}

func TestRestoreSkipsUnknownInitiators(t *testing.T) {
	store := testInitiatorStore(t, testBootID)
	require.NoError(t, store.write([]initiatorRecord{{Initiator: initiatorUnknown}}))

	// an older agent's unknown initiator is left out, so the map is left alone
	assert.NoError(t, store.restore(nil))
}

func TestRestoreRejectsAnUnknownVersion(t *testing.T) {
	store := testInitiatorStore(t, testBootID)
	require.NoError(t, store.write(nil))

	written, err := os.ReadFile(store.path)
	require.NoError(t, err)
	written[len(initiatorsFileMagic)] = byte(initiatorsFileVersion + 1)
	require.NoError(t, os.WriteFile(store.path, written, 0o600))

	assert.ErrorContains(t, store.restore(nil), "unknown format")
}

// An entry of a version 2 file, which has no last-seen time or protocol,
// counts as a UDP flow's seen at restore: it leaves after the idle window
// unless a packet sees it.
func TestReadRecordWithoutLastSeen(t *testing.T) {
	old := initiatorRecordWithoutLastSeen{LowPort: 443, HighPort: 40000, Initiator: initiatorHigh}
	var file bytes.Buffer
	require.NoError(t, binary.Write(&file, binary.LittleEndian, old))

	const nowNs = 5_000_000_000
	record, err := readRecord(&file, initiatorsFileVersionWithoutLastSeen, nowNs)
	require.NoError(t, err)
	assert.Equal(t, initiatorRecord{
		LowPort:         443,
		HighPort:        40000,
		Initiator:       initiatorHigh,
		LastSeenNs:      nowNs,
		ExpiresWhenIdle: 1,
	}, record)
}

func TestIdleRecords(t *testing.T) {
	store := testInitiatorStore(t, testBootID)
	idleNs := uint64(store.udpFlowIdle)
	const lastSeenNs = 10_000_000_000

	udp := initiatorRecord{LastSeenNs: lastSeenNs, ExpiresWhenIdle: 1}
	assert.False(t, store.idle(&udp, lastSeenNs+idleNs-1), "a UDP flow within the window")
	assert.True(t, store.idle(&udp, lastSeenNs+idleNs), "a UDP flow idle for the window")
	assert.False(t, store.idle(&udp, lastSeenNs-1), "a UDP flow seen after the read began")

	tcp := initiatorRecord{LastSeenNs: lastSeenNs}
	assert.False(t, store.idle(&tcp, lastSeenNs+10*idleNs), "a TCP connection leaves with its close")
}

func TestNewInitiatorStoreWithoutAStateDir(t *testing.T) {
	store, err := newInitiatorStore("", time.Minute)
	require.NoError(t, err)
	assert.Nil(t, store)
}
