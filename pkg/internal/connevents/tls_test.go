// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package connevents

import (
	"bytes"
	"crypto/tls"
	"net"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// clientHello returns the first send of a Go TLS client connecting to
// serverName.
func clientHello(t *testing.T, serverName string) []byte {
	t.Helper()
	client, server := net.Pipe()
	t.Cleanup(func() { server.Close() })

	go func() {
		conn := tls.Client(client, &tls.Config{ServerName: serverName, MinVersion: tls.VersionTLS12})
		_ = conn.Handshake()
	}()

	buf := make([]byte, 64*1024)
	n, err := server.Read(buf)
	require.NoError(t, err)
	client.Close()
	return buf[:n]
}

func TestServerNameFromAWholeClientHello(t *testing.T) {
	name, ok := ServerNameFromClientHello(clientHello(t, "grafana.home.arpa"))
	require.True(t, ok)
	assert.Equal(t, "grafana.home.arpa", name)
}

func TestServerNameFromAClientHelloCutAtTheCaptureLength(t *testing.T) {
	hello := clientHello(t, "grafana.home.arpa")
	require.Greater(t, len(hello), 512, "the ClientHello must be longer than what the agent captures")

	name, ok := ServerNameFromClientHello(hello[:512])
	require.True(t, ok)
	assert.Equal(t, "grafana.home.arpa", name)
}

func TestNoServerNameWhenTheClientHelloEndsBeforeIt(t *testing.T) {
	hello := clientHello(t, "grafana.home.arpa")

	_, ok := ServerNameFromClientHello(hello[:60])
	assert.False(t, ok)
}

func TestNoServerNameWhenTheClientConnectsToAnAddress(t *testing.T) {
	// Go sends no server_name for an IP address.
	_, ok := ServerNameFromClientHello(clientHello(t, "10.0.0.2"))
	assert.False(t, ok)
}

func TestNoServerNameFromOtherProtocols(t *testing.T) {
	for _, data := range [][]byte{
		nil,
		[]byte("GET / HTTP/1.1\r\nHost: grafana.home.arpa\r\n\r\n"),
		{0x16, 0x03, 0x01, 0x00, 0x10, 0x02}, // a ServerHello
	} {
		_, ok := ServerNameFromClientHello(data)
		assert.False(t, ok, "%q", data)
	}
}

func TestNoServerNameThatIsNotPrintable(t *testing.T) {
	hello := clientHello(t, "aaaa.example")
	at := bytes.Index(hello, []byte("aaaa.example"))
	require.Positive(t, at)
	hello[at] = '\n'

	_, ok := ServerNameFromClientHello(hello)
	assert.False(t, ok)
}
