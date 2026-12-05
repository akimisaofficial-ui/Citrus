package ca

import (
	"errors"
	"fmt"
	"strings"

	"github.com/metacubex/tls"
)

// ErrServerNameNotAllowed is what a TLS inbound with server-names answers a client hello
// without a listed name with: the handshake ends in an alert before the certificate is sent.
var ErrServerNameNotAllowed = errors.New("tls: server name not allowed")

// RestrictServerNames wraps getCertificate so that it serves only the client hellos whose
// SNI is one of names: an exact name, or "*.example.com" for any one label under
// example.com, as in a certificate. Names compare case-insensitively and without a
// trailing dot. A hello without SNI (a bare IP) or with another name gets
// ErrServerNameNotAllowed. With no names getCertificate is returned unchanged.
func RestrictServerNames(names []string, getCertificate func(*tls.ClientHelloInfo) (*tls.Certificate, error)) (func(*tls.ClientHelloInfo) (*tls.Certificate, error), error) {
	if len(names) == 0 {
		return getCertificate, nil
	}
	exact := make(map[string]struct{}, len(names))
	var suffixes []string // ".example.com" for "*.example.com"
	for _, name := range names {
		n := normalizeServerName(name)
		switch {
		case n == "":
			return nil, fmt.Errorf("server-names: empty name %q", name)
		case strings.HasPrefix(n, "*."):
			if len(n) == 2 || strings.Contains(n[2:], "*") {
				return nil, fmt.Errorf("server-names: invalid wildcard %q", name)
			}
			suffixes = append(suffixes, n[1:])
		case strings.Contains(n, "*"):
			return nil, fmt.Errorf("server-names: a wildcard is only allowed as the first label: %q", name)
		default:
			exact[n] = struct{}{}
		}
	}
	allowed := func(serverName string) bool {
		n := normalizeServerName(serverName)
		if n == "" {
			return false
		}
		if _, ok := exact[n]; ok {
			return true
		}
		for _, suffix := range suffixes {
			if label, ok := strings.CutSuffix(n, suffix); ok && label != "" && !strings.Contains(label, ".") {
				return true
			}
		}
		return false
	}
	return func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
		if !allowed(hello.ServerName) {
			return nil, ErrServerNameNotAllowed
		}
		return getCertificate(hello)
	}, nil
}

func normalizeServerName(name string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(name), "."))
}
