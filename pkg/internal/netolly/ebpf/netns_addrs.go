// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package ebpf // import "go.opentelemetry.io/obi/pkg/internal/netolly/ebpf"

import (
	"bufio"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// procNetNSAddrs returns every address of the network namespace that process
// pid runs in, from its procfs net directory. Reading another namespace's
// files there needs no capability.
func procNetNSAddrs(pid uint32) ([]netip.Addr, error) {
	dir := filepath.Join("/proc", strconv.FormatUint(uint64(pid), 10), "net")

	ipv4, err := readProcFile(filepath.Join(dir, "fib_trie"), fibTrieLocalAddrs)
	if err != nil {
		return nil, err
	}

	ipv6, err := readProcFile(filepath.Join(dir, "if_inet6"), ifInet6Addrs)
	// a namespace without IPv6 has no if_inet6
	if errors.Is(err, os.ErrNotExist) {
		return ipv4, nil
	}
	if err != nil {
		return nil, err
	}

	return append(ipv4, ipv6...), nil
}

func readProcFile(path string, parse func(io.Reader) ([]netip.Addr, error)) ([]netip.Addr, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	addrs, err := parse(f)
	if err != nil {
		return nil, fmt.Errorf("reading %s: %w", path, err)
	}

	return addrs, nil
}

// fibTrieLocalAddrs returns the IPv4 addresses that /proc/net/fib_trie lists
// as host-local: each "|-- <address>" leaf followed by a "/32 host LOCAL"
// route. The trie lists the Local table after Main, so addresses repeat.
func fibTrieLocalAddrs(r io.Reader) ([]netip.Addr, error) {
	seen := map[netip.Addr]struct{}{}
	var addrs []netip.Addr
	var leaf netip.Addr

	scanner := bufio.NewScanner(r)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())

		if len(fields) == 2 && fields[0] == "|--" {
			leaf, _ = netip.ParseAddr(fields[1])
			continue
		}

		isLocalAddr := len(fields) == 3 && fields[0] == "/32" && fields[1] == "host" && fields[2] == "LOCAL"
		if !isLocalAddr || !leaf.IsValid() {
			continue
		}
		if _, ok := seen[leaf]; !ok {
			seen[leaf] = struct{}{}
			addrs = append(addrs, leaf)
		}
	}

	return addrs, scanner.Err()
}

// ifInet6Addrs returns the IPv6 addresses /proc/net/if_inet6 lists, one per
// line, each as 32 hex digits followed by its interface's details.
func ifInet6Addrs(r io.Reader) ([]netip.Addr, error) {
	var addrs []netip.Addr

	scanner := bufio.NewScanner(r)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) == 0 {
			continue
		}

		var raw [16]byte
		if hex.DecodedLen(len(fields[0])) != len(raw) {
			return nil, fmt.Errorf("malformed address %q", fields[0])
		}
		if _, err := hex.Decode(raw[:], []byte(fields[0])); err != nil {
			return nil, fmt.Errorf("malformed address %q: %w", fields[0], err)
		}
		addrs = append(addrs, netip.AddrFrom16(raw))
	}

	return addrs, scanner.Err()
}
