package inbound_test

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/metacubex/mihomo/adapter/outbound"
	"github.com/metacubex/mihomo/listener/inbound"
	"github.com/metacubex/mihomo/transport/trojan"

	"github.com/gofrs/uuid/v5"
	utls "github.com/metacubex/utls"
)

// startWebSite starts what the fallbacks of a port shared with a site point
// to: a plain-text server that speaks HTTP/2 with prior knowledge (a stream
// that negotiated h2, once the inbound has taken its TLS off) and HTTP/1.1, as
// nginx with "http2 on" does. A response's body is the protocol of its request.
func startWebSite(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	protocols := new(http.Protocols)
	protocols.SetHTTP1(true)
	protocols.SetUnencryptedHTTP2(true)
	server := &http.Server{
		Handler:   http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, r.Proto) }),
		Protocols: protocols,
	}
	go func() { _ = server.Serve(l) }()
	t.Cleanup(func() { _ = server.Close() })
	return l.Addr().String()
}

// h2Fallbacks sends the streams that negotiated h2 to site as HTTP/2, the rest as they are.
func h2Fallbacks(site string) []inbound.Fallback {
	return []inbound.Fallback{{ALPN: "h2", Dest: site}, {Dest: site}}
}

// siteGet asks addr for a page as a browser or a scanner that offers alpn does,
// and returns the ALPN the listener agreed to and the protocol the site was asked in.
func siteGet(t *testing.T, addr string, alpn []string) (negotiated, served string) {
	t.Helper()
	transport := &http.Transport{
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true, NextProtos: alpn},
		// net/http adds h2 to the offer by itself with it
		ForceAttemptHTTP2: slices.Contains(alpn, "h2"),
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, Timeout: 10 * time.Second}
	resp, err := client.Get("https://" + addr + "/")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	if resp.Proto != string(body) {
		t.Fatalf("the client was answered in %s, the site was asked in %s", resp.Proto, body)
	}
	return resp.TLS.NegotiatedProtocol, string(body)
}

func checkSiteBehindFallbacks(t *testing.T, addr string) {
	for _, tt := range []struct {
		name       string
		alpn       []string
		negotiated string
		served     string
	}{
		{name: "h2 and http/1.1 offered", alpn: []string{"h2", "http/1.1"}, negotiated: "h2", served: "HTTP/2.0"},
		{name: "h2 offered", alpn: []string{"h2"}, negotiated: "h2", served: "HTTP/2.0"},
		{name: "http/1.1 offered", alpn: []string{"http/1.1"}, negotiated: "http/1.1", served: "HTTP/1.1"},
		{name: "no ALPN", served: "HTTP/1.1"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			negotiated, served := siteGet(t, addr, tt.alpn)
			if negotiated != tt.negotiated || served != tt.served {
				t.Fatalf("negotiated %q and served %s, want %q and %s", negotiated, served, tt.negotiated, tt.served)
			}
		})
	}
}

// dialChrome connects to addr with the ClientHello of Chrome, which offers h2
// and http/1.1, as a proxy client with client-fingerprint does.
func dialChrome(t *testing.T, addr string) *utls.UConn {
	t.Helper()
	raw, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = raw.Close() })
	_ = raw.SetDeadline(time.Now().Add(10 * time.Second))
	conn := utls.UClient(raw, &utls.Config{ServerName: "example.com", InsecureSkipVerify: true}, utls.HelloChrome_Auto)
	if err = conn.Handshake(); err != nil {
		t.Fatal(err)
	}
	return conn
}

// proxiedRequest is an HTTP request for the site of NewHttpTestTunnel, sent
// through a proxy stream; checkProxied reads its answer.
var proxiedRequest = fmt.Sprintf("POST %s?size=4 HTTP/1.1\r\nHost: %s\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", httpPath, remoteAddr)

func checkProxied(t *testing.T, conn net.Conn) {
	t.Helper()
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("the proxied request got %s", resp.Status)
	}
}

// TestInboundVlessFallbacks_H2: with a fallback for h2 the listener offers h2
// and has a site to serve it: a client that speaks real HTTP/2 gets the site
// in HTTP/2. A VLESS client that negotiated h2 too (its uTLS fingerprint
// offers it) and then speaks VLESS is still served as VLESS.
func TestInboundVlessFallbacks_H2(t *testing.T) {
	addr := listenVless(t, inbound.VlessOption{
		Certificate: tlsCertificate,
		PrivateKey:  tlsPrivateKey,
		Fallbacks:   h2Fallbacks(startWebSite(t)),
	})
	checkSiteBehindFallbacks(t, addr)

	t.Run("vless over negotiated h2", func(t *testing.T) {
		conn := dialChrome(t, addr)
		if got := conn.ConnectionState().NegotiatedProtocol; got != "h2" {
			t.Fatalf("negotiated ALPN %q, want h2", got)
		}
		// version, uuid, no addons, TCP, port 80, IPv4 1.2.3.4
		request := append([]byte{0}, uuid.Must(uuid.FromString(userUUID)).Bytes()...)
		request = append(request, 0, 1, 0, 80, 1)
		request = append(request, remoteAddr.AsSlice()...)
		if _, err := conn.Write(append(request, proxiedRequest...)); err != nil {
			t.Fatal(err)
		}
		var response [2]byte // version, no addons
		if _, err := io.ReadFull(conn, response[:]); err != nil || response != [2]byte{} {
			t.Fatalf("VLESS response %x, %v", response, err)
		}
		checkProxied(t, conn)
	})
}

// TestInboundTrojanFallbacks_H2: as TestInboundVlessFallbacks_H2, for Trojan.
func TestInboundTrojanFallbacks_H2(t *testing.T) {
	addr := listenTrojan(t, inbound.TrojanOption{
		Certificate: tlsCertificate,
		PrivateKey:  tlsPrivateKey,
		Fallbacks:   h2Fallbacks(startWebSite(t)),
	})
	checkSiteBehindFallbacks(t, addr)

	t.Run("trojan over negotiated h2", func(t *testing.T) {
		conn := dialChrome(t, addr)
		if got := conn.ConnectionState().NegotiatedProtocol; got != "h2" {
			t.Fatalf("negotiated ALPN %q, want h2", got)
		}
		// key, CRLF, TCP, IPv4 1.2.3.4, port 80, CRLF
		key := trojan.Key(userUUID)
		request := append(key[:], '\r', '\n', 1, 1)
		request = append(request, remoteAddr.AsSlice()...)
		request = append(request, 0, 80, '\r', '\n')
		if _, err := conn.Write(append(request, proxiedRequest...)); err != nil {
			t.Fatal(err)
		}
		checkProxied(t, conn)
	})
}

// h2ClientCases are the ways a proxy client ends up offering ALPN on the plain
// TCP transport: a uTLS fingerprint (h2 and http/1.1 for the browsers), the
// alpn option, both, or nothing.
var h2ClientCases = []struct {
	name        string
	fingerprint string
	alpn        []string
}{
	{name: "no ALPN"},
	{name: "alpn h2", alpn: []string{"h2"}},
	{name: "alpn http1.1", alpn: []string{"http/1.1"}},
	{name: "alpn h2 and http1.1", alpn: []string{"h2", "http/1.1"}},
	{name: "chrome", fingerprint: "chrome"},
	{name: "firefox", fingerprint: "firefox"},
	{name: "safari", fingerprint: "safari"},
	{name: "ios", fingerprint: "ios"},
	{name: "edge", fingerprint: "edge"},
	{name: "chrome with alpn h2", fingerprint: "chrome", alpn: []string{"h2"}},
}

// TestInboundVlessFallbacks_H2Client: real VLESS clients, Vision included, on
// a listener that offers h2 for its fallback, whatever ALPN they offer.
func TestInboundVlessFallbacks_H2Client(t *testing.T) {
	inboundOptions := inbound.VlessOption{
		BaseOption:  inbound.BaseOption{NameStr: "vless_inbound", Listen: "127.0.0.1", Port: "0"},
		Users:       []inbound.VlessUser{{Username: "test", UUID: userUUID, Flow: "xtls-rprx-vision"}},
		Certificate: tlsCertificate,
		PrivateKey:  tlsPrivateKey,
		Fallbacks:   h2Fallbacks(startWebSite(t)),
	}
	in, err := inbound.NewVless(&inboundOptions)
	if err != nil {
		t.Fatal(err)
	}
	tunnel := NewHttpTestTunnel()
	defer tunnel.Close()
	if err = in.Listen(tunnel); err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	addrPort := netip.MustParseAddrPort(in.Address())

	for _, tt := range h2ClientCases {
		for _, flow := range []string{"", "xtls-rprx-vision"} {
			t.Run(strings.TrimSpace(tt.name+" "+flow), func(t *testing.T) {
				outboundOptions := outbound.VlessOption{
					Name:              "vless_outbound",
					Server:            addrPort.Addr().String(),
					Port:              int(addrPort.Port()),
					UUID:              userUUID,
					Flow:              flow,
					TLS:               true,
					Fingerprint:       tlsFingerprint,
					ClientFingerprint: tt.fingerprint,
					ALPN:              tt.alpn,
				}
				outboundOptions.DialerForAPI = tunnel.NewDialer()
				outboundOptions.TunnelForAPI = tunnel
				out, err := outbound.NewVless(outboundOptions)
				if err != nil {
					t.Fatal(err)
				}
				defer out.Close()
				tunnel.DoSequentialTest(t, out)
			})
		}
	}
}

// TestInboundTrojanFallbacks_H2Client: as TestInboundVlessFallbacks_H2Client,
// for Trojan, whose client offers h2 and http/1.1 without being asked.
func TestInboundTrojanFallbacks_H2Client(t *testing.T) {
	inboundOptions := inbound.TrojanOption{
		BaseOption:  inbound.BaseOption{NameStr: "trojan_inbound", Listen: "127.0.0.1", Port: "0"},
		Users:       []inbound.TrojanUser{{Username: "test", Password: userUUID}},
		Certificate: tlsCertificate,
		PrivateKey:  tlsPrivateKey,
		Fallbacks:   h2Fallbacks(startWebSite(t)),
	}
	in, err := inbound.NewTrojan(&inboundOptions)
	if err != nil {
		t.Fatal(err)
	}
	tunnel := NewHttpTestTunnel()
	defer tunnel.Close()
	if err = in.Listen(tunnel); err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	addrPort := netip.MustParseAddrPort(in.Address())

	for _, tt := range h2ClientCases {
		t.Run(tt.name, func(t *testing.T) {
			outboundOptions := outbound.TrojanOption{
				Name:              "trojan_outbound",
				Server:            addrPort.Addr().String(),
				Port:              int(addrPort.Port()),
				Password:          userUUID,
				Fingerprint:       tlsFingerprint,
				ClientFingerprint: tt.fingerprint,
				ALPN:              tt.alpn,
			}
			outboundOptions.DialerForAPI = tunnel.NewDialer()
			outboundOptions.TunnelForAPI = tunnel
			out, err := outbound.NewTrojan(outboundOptions)
			if err != nil {
				t.Fatal(err)
			}
			defer out.Close()
			tunnel.DoSequentialTest(t, out)
		})
	}
}

// negotiatedALPN is the ALPN addr agrees to with a client that offers h2 and http/1.1.
func negotiatedALPN(t *testing.T, addr string) string {
	t.Helper()
	dialer := &tls.Dialer{
		NetDialer: &net.Dialer{Timeout: 5 * time.Second},
		Config:    &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"h2", "http/1.1"}},
	}
	conn, err := dialer.DialContext(context.Background(), "tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	return conn.(*tls.Conn).ConnectionState().NegotiatedProtocol
}

// listenAnyTLS starts an AnyTLS inbound on loopback and returns its address.
func listenAnyTLS(t *testing.T, opt inbound.AnyTLSOption) string {
	t.Helper()
	opt.BaseOption = inbound.BaseOption{NameStr: "anytls_alpn", Listen: "127.0.0.1", Port: "0"}
	opt.Users = map[string]string{"test": userUUID}
	in, err := inbound.NewAnyTLS(&opt)
	if err != nil {
		t.Fatal(err)
	}
	tunnel := NewHttpTestTunnel()
	t.Cleanup(func() { _ = tunnel.Close() })
	if err := in.Listen(tunnel); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = in.Close() })
	return in.Address()
}

// TestInboundDirectTLSOffersNoH2: a listener offers h2 only where something
// serves HTTP/2. On the plain TCP transport of VLESS, Trojan and AnyTLS
// nothing does unless a fallback takes h2, so no ALPN is negotiated: h2
// agreed to and then answered with a proxy protocol's silence would stand out
// more than no ALPN. A WebSocket listener serves HTTP/1.1 alone and agrees to
// that.
func TestInboundDirectTLSOffersNoH2(t *testing.T) {
	site := startWebSite(t)
	for _, tt := range []struct {
		name string
		addr func(t *testing.T) string
		want string
	}{
		{name: "vless", want: "", addr: func(t *testing.T) string {
			return listenVless(t, inbound.VlessOption{Certificate: tlsCertificate, PrivateKey: tlsPrivateKey})
		}},
		{name: "vless, fallbacks without alpn", want: "", addr: func(t *testing.T) string {
			return listenVless(t, inbound.VlessOption{Certificate: tlsCertificate, PrivateKey: tlsPrivateKey,
				Fallbacks: []inbound.Fallback{{Dest: site}}})
		}},
		{name: "vless, fallback for h2", want: "h2", addr: func(t *testing.T) string {
			return listenVless(t, inbound.VlessOption{Certificate: tlsCertificate, PrivateKey: tlsPrivateKey,
				Fallbacks: h2Fallbacks(site)})
		}},
		{name: "vless ws", want: "http/1.1", addr: func(t *testing.T) string {
			return listenVless(t, inbound.VlessOption{Certificate: tlsCertificate, PrivateKey: tlsPrivateKey, WsPath: "/ws"})
		}},
		{name: "trojan", want: "", addr: func(t *testing.T) string {
			return listenTrojan(t, inbound.TrojanOption{Certificate: tlsCertificate, PrivateKey: tlsPrivateKey})
		}},
		{name: "trojan, fallbacks without alpn", want: "", addr: func(t *testing.T) string {
			return listenTrojan(t, inbound.TrojanOption{Certificate: tlsCertificate, PrivateKey: tlsPrivateKey,
				Fallbacks: []inbound.Fallback{{Dest: site}}})
		}},
		{name: "trojan, fallback for h2", want: "h2", addr: func(t *testing.T) string {
			return listenTrojan(t, inbound.TrojanOption{Certificate: tlsCertificate, PrivateKey: tlsPrivateKey,
				Fallbacks: h2Fallbacks(site)})
		}},
		{name: "trojan ws", want: "http/1.1", addr: func(t *testing.T) string {
			return listenTrojan(t, inbound.TrojanOption{Certificate: tlsCertificate, PrivateKey: tlsPrivateKey, WsPath: "/ws"})
		}},
		{name: "anytls", want: "", addr: func(t *testing.T) string {
			return listenAnyTLS(t, inbound.AnyTLSOption{Certificate: tlsCertificate, PrivateKey: tlsPrivateKey})
		}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := negotiatedALPN(t, tt.addr(t)); got != tt.want {
				t.Fatalf("negotiated ALPN %q, want %q", got, tt.want)
			}
		})
	}
}
