package inbound_test

import (
	"net"
	"net/netip"
	"sync/atomic"
	"testing"

	"github.com/metacubex/mihomo/adapter/outbound"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/listener/inbound"

	"github.com/stretchr/testify/assert"
)

// newRealityDestAtTunnel is NewHttpTestTunnel with realityDest's site also
// reachable at destAddr, an address and no name, as a public-dest listener
// dials it. dials counts those connections.
func newRealityDestAtTunnel(destAddr netip.Addr) (tunnel *TestTunnel, dials *atomic.Int32) {
	site := NewHttpTestTunnel()
	dials = new(atomic.Int32)
	tunnel = &TestTunnel{
		HandleTCPConnFn: func(conn net.Conn, metadata *C.Metadata) {
			if metadata.Host == "" && metadata.DstIP == destAddr {
				dials.Add(1)
				metadata.Host = realityDest
			}
			site.HandleTCPConn(conn, metadata)
		},
		HandleUDPPacketFn:  site.HandleUDPPacketFn,
		CloseFn:            site.CloseFn,
		DoSequentialTestFn: site.DoSequentialTestFn,
		DoConcurrentTestFn: site.DoConcurrentTestFn,
		NewDialerFn:        site.NewDialerFn,
	}
	return tunnel, dials
}

func realityPublicDestOptions(dest string, publicDest bool) (inbound.VlessOption, outbound.VlessOption) {
	inboundOptions := inbound.VlessOption{
		BaseOption: inbound.BaseOption{
			NameStr: "vless_inbound",
			Listen:  "127.0.0.1",
			Port:    "0",
		},
		Users: []inbound.VlessUser{{Username: "test", UUID: userUUID, Flow: "xtls-rprx-vision"}},
		RealityConfig: inbound.RealityConfig{
			Dest:        dest,
			PrivateKey:  realityPrivateKey,
			ShortID:     []string{realityShortid},
			ServerNames: []string{realityDest},
			PublicDest:  publicDest,
		},
	}
	outboundOptions := outbound.VlessOption{
		Name:       "vless_outbound",
		UUID:       userUUID,
		TLS:        true,
		ServerName: realityDest,
		RealityOpts: outbound.RealityOptions{
			PublicKey: realityPublickey,
			ShortID:   realityShortid,
		},
		ClientFingerprint: "chrome",
	}
	return inboundOptions, outboundOptions
}

// testInboundVlessRealityDestAt runs VLESS REALITY clients through a listener
// whose dest is the address destAddr, and checks the address was what it dialed.
func testInboundVlessRealityDestAt(t *testing.T, destAddr netip.Addr, publicDest bool) {
	inboundOptions, outboundOptions := realityPublicDestOptions(netip.AddrPortFrom(destAddr, 443).String(), publicDest)
	in, err := inbound.NewVless(&inboundOptions)
	if !assert.NoError(t, err) {
		return
	}
	tunnel, dials := newRealityDestAtTunnel(destAddr)
	defer tunnel.Close()
	if !assert.NoError(t, in.Listen(tunnel)) {
		return
	}
	defer in.Close()
	addrPort, err := netip.ParseAddrPort(in.Address())
	if !assert.NoError(t, err) {
		return
	}

	outboundOptions.Server = addrPort.Addr().String()
	outboundOptions.Port = int(addrPort.Port())
	outboundOptions.DialerForAPI = tunnel.NewDialer()
	outboundOptions.TunnelForAPI = tunnel
	out, err := outbound.NewVless(outboundOptions)
	if !assert.NoError(t, err) {
		return
	}
	defer out.Close()

	tunnel.DoSequentialTest(t, out)
	assert.Positive(t, dials.Load(), "the dest was not dialed by its address")
}

func TestInboundVless_RealityPublicDest(t *testing.T) {
	t.Run("public address", func(t *testing.T) {
		t.Parallel()
		testInboundVlessRealityDestAt(t, netip.MustParseAddr("93.184.216.34"), true)
	})
	// without the flag a local dest serves as before
	t.Run("loopback without public-dest", func(t *testing.T) {
		t.Parallel()
		testInboundVlessRealityDestAt(t, netip.MustParseAddr("127.0.0.1"), false)
	})
	for _, dest := range []string{"127.0.0.1:443", "[::1]:443", "10.0.0.1:443", "192.168.1.1:443", "169.254.169.254:443", "100.64.0.1:443", "localhost:443"} {
		t.Run(dest, func(t *testing.T) {
			t.Parallel()
			inboundOptions, _ := realityPublicDestOptions(dest, true)
			in, err := inbound.NewVless(&inboundOptions)
			if !assert.NoError(t, err) {
				return
			}
			tunnel := NewHttpTestTunnel()
			defer tunnel.Close()
			err = in.Listen(tunnel)
			if err == nil {
				_ = in.Close()
			}
			assert.ErrorContains(t, err, "public-dest")
		})
	}
}
