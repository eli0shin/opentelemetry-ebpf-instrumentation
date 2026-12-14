// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0

package connevents // import "go.opentelemetry.io/obi/pkg/internal/connevents"

import (
	"golang.org/x/crypto/cryptobyte"
)

// TLS wire values: RFC 8446 sections 4 and 5.1, and RFC 6066 section 3.
const (
	tlsContentTypeHandshake   = 0x16
	tlsHandshakeClientHello   = 0x01
	tlsExtensionServerName    = 0
	tlsServerNameTypeHostName = 0

	tlsRecordVersionAndLengthLen = 4
	tlsHandshakeLengthLen        = 3
	tlsLegacyVersionAndRandomLen = 2 + 32

	maxServerNameLen = 255
)

// ServerNameFromClientHello returns the host name a TLS ClientHello asks for in
// its server_name extension. data is the start of a client's first send, which
// can end before the ClientHello does, so the extensions are read only as far
// as data goes.
func ServerNameFromClientHello(data []byte) (string, bool) {
	s := cryptobyte.String(data)

	var contentType, handshakeType uint8
	if !s.ReadUint8(&contentType) || contentType != tlsContentTypeHandshake ||
		!s.Skip(tlsRecordVersionAndLengthLen) ||
		!s.ReadUint8(&handshakeType) || handshakeType != tlsHandshakeClientHello ||
		!s.Skip(tlsHandshakeLengthLen) {
		return "", false
	}

	var sessionID, cipherSuites, compressionMethods cryptobyte.String
	var extensionsLen uint16
	if !s.Skip(tlsLegacyVersionAndRandomLen) ||
		!s.ReadUint8LengthPrefixed(&sessionID) ||
		!s.ReadUint16LengthPrefixed(&cipherSuites) ||
		!s.ReadUint8LengthPrefixed(&compressionMethods) ||
		!s.ReadUint16(&extensionsLen) {
		return "", false
	}
	if len(s) > int(extensionsLen) {
		s = s[:extensionsLen]
	}

	for !s.Empty() {
		var extType uint16
		var ext cryptobyte.String
		if !s.ReadUint16(&extType) || !s.ReadUint16LengthPrefixed(&ext) {
			return "", false
		}
		if extType == tlsExtensionServerName {
			return hostName(ext)
		}
	}
	return "", false
}

// hostName reads the host_name entry of a server_name extension.
func hostName(ext cryptobyte.String) (string, bool) {
	var list cryptobyte.String
	if !ext.ReadUint16LengthPrefixed(&list) {
		return "", false
	}

	for !list.Empty() {
		var nameType uint8
		var name cryptobyte.String
		if !list.ReadUint8(&nameType) || !list.ReadUint16LengthPrefixed(&name) {
			return "", false
		}
		if nameType == tlsServerNameTypeHostName && validHostName(name) {
			return string(name), true
		}
	}
	return "", false
}

// validHostName rejects names that are empty, too long, or not printable ASCII.
// The bytes come from any process on the host.
func validHostName(name []byte) bool {
	if len(name) == 0 || len(name) > maxServerNameLen {
		return false
	}
	for _, c := range name {
		if c <= ' ' || c > '~' {
			return false
		}
	}
	return true
}
