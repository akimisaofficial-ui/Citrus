package ca

import (
	"testing"

	"github.com/metacubex/tls"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRestrictServerNames(t *testing.T) {
	cert := &tls.Certificate{}
	get := func(*tls.ClientHelloInfo) (*tls.Certificate, error) { return cert, nil }

	t.Run("empty list keeps every hello", func(t *testing.T) {
		restricted, err := RestrictServerNames(nil, get)
		require.NoError(t, err)
		for _, sni := range []string{"", "node.example.com", "other.org"} {
			got, err := restricted(&tls.ClientHelloInfo{ServerName: sni})
			assert.NoError(t, err, sni)
			assert.Same(t, cert, got, sni)
		}
	})

	restricted, err := RestrictServerNames([]string{"Node.Example.com.", "*.cdn.example.net"}, get)
	require.NoError(t, err)
	cases := []struct {
		sni     string
		allowed bool
	}{
		{"node.example.com", true},
		{"NODE.EXAMPLE.COM", true},
		{"node.example.com.", true},
		{"a.cdn.example.net", true},
		{"", false},                   // a bare IP sends no SNI
		{"203.0.113.7", false},        // or the IP itself
		{"example.com", false},        // not listed
		{"x.node.example.com", false}, // an exact name covers no subdomain
		{"cdn.example.net", false},    // a wildcard needs a label
		{"a.b.cdn.example.net", false},
		{"evilcdn.example.net", false},
	}
	for _, c := range cases {
		got, err := restricted(&tls.ClientHelloInfo{ServerName: c.sni})
		if c.allowed {
			assert.NoError(t, err, c.sni)
			assert.Same(t, cert, got, c.sni)
		} else {
			assert.ErrorIs(t, err, ErrServerNameNotAllowed, c.sni)
			assert.Nil(t, got, c.sni)
		}
	}

	for _, bad := range [][]string{{""}, {" "}, {"*."}, {"a.*.com"}, {"*.*.com"}} {
		_, err := RestrictServerNames(bad, get)
		assert.Error(t, err, bad)
	}
}
