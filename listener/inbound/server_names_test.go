package inbound_test

import (
	"net"
	"testing"
	"time"

	"github.com/metacubex/mihomo/listener/inbound"

	"github.com/metacubex/tls"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// sniHandshake completes a TLS handshake with serverName as SNI ("" sends none, as for a
// bare IP) and reports whether the server sent a certificate.
func sniHandshake(address, serverName string) (bool, error) {
	conn, err := net.DialTimeout("tcp", address, 5*time.Second)
	if err != nil {
		return false, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	tlsConn := tls.Client(conn, &tls.Config{
		ServerName:         serverName,
		InsecureSkipVerify: true,
		MinVersion:         tls.VersionTLS12,
	})
	if err = tlsConn.Handshake(); err != nil {
		return false, err
	}
	return len(tlsConn.ConnectionState().PeerCertificates) > 0, nil
}

func TestInboundTLSServerNames(t *testing.T) {
	cases := []struct {
		name string
		new  func(serverNames []string) (tlsTestInbound, error)
	}{
		{"vless", func(serverNames []string) (tlsTestInbound, error) {
			opts := inbound.VlessOption{
				BaseOption:  testBaseOption,
				Users:       []inbound.VlessUser{{Username: "test", UUID: userUUID}},
				Certificate: tlsCertificate,
				PrivateKey:  tlsPrivateKey,
				ServerNames: serverNames,
			}
			opts.NameStr = "vless_server_names"
			return inbound.NewVless(&opts)
		}},
		{"trojan", func(serverNames []string) (tlsTestInbound, error) {
			opts := inbound.TrojanOption{
				BaseOption:  testBaseOption,
				Users:       []inbound.TrojanUser{{Username: "test", Password: userUUID}},
				Certificate: tlsCertificate,
				PrivateKey:  tlsPrivateKey,
				ServerNames: serverNames,
			}
			opts.NameStr = "trojan_server_names"
			return inbound.NewTrojan(&opts)
		}},
		{"anytls", func(serverNames []string) (tlsTestInbound, error) {
			opts := inbound.AnyTLSOption{
				BaseOption:  testBaseOption,
				Users:       map[string]string{"test": userUUID},
				Certificate: tlsCertificate,
				PrivateKey:  tlsPrivateKey,
				ServerNames: serverNames,
			}
			opts.NameStr = "anytls_server_names"
			return inbound.NewAnyTLS(&opts)
		}},
	}
	listen := func(t *testing.T, in tlsTestInbound, err error) string {
		require.NoError(t, err)
		tunnel := NewHttpTestTunnel()
		t.Cleanup(func() { _ = tunnel.Close() })
		require.NoError(t, in.Listen(tunnel))
		t.Cleanup(func() { _ = in.Close() })
		return in.Address()
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Run("listed", func(t *testing.T) {
				in, err := c.new([]string{"node.example.com", "*.cdn.example.net"})
				address := listen(t, in, err)
				for _, sni := range []string{"node.example.com", "Node.Example.Com", "a.cdn.example.net"} {
					sentCert, err := sniHandshake(address, sni)
					assert.NoError(t, err, sni)
					assert.True(t, sentCert, sni)
				}
				for _, sni := range []string{"", "other.example.com", "cdn.example.net"} {
					sentCert, err := sniHandshake(address, sni)
					assert.Error(t, err, "SNI %q must end in an alert", sni)
					assert.False(t, sentCert, sni)
				}
			})
			t.Run("unset", func(t *testing.T) {
				in, err := c.new(nil)
				address := listen(t, in, err)
				for _, sni := range []string{"", "anything.example.org"} {
					sentCert, err := sniHandshake(address, sni)
					assert.NoError(t, err, sni)
					assert.True(t, sentCert, sni)
				}
			})
			t.Run("invalid", func(t *testing.T) {
				in, err := c.new([]string{"a.*.example.com"})
				require.NoError(t, err)
				tunnel := NewHttpTestTunnel()
				defer tunnel.Close()
				if err = in.Listen(tunnel); err == nil {
					_ = in.Close()
				}
				assert.Error(t, err, "the TLS config is built on listen")
			})
		})
	}
}
