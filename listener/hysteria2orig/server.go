// Package hysteria2orig is the Hysteria 2 server on the original implementation,
// github.com/apernet/hysteria/core/v2 (with its own quic-go fork, apernet/quic-go) and its
// obfuscation (Salamander, Gecko) from extras/obfs, copied into transport/hyobfs.
//
// AoiVPN fork of Citrus: the nodes ran sing-quic's reimplementation of the protocol. The
// options it alone has (ECH, client certificates, realm, mux, a BBR profile or window) keep
// sing-quic: Supported says which listener a config gets. Connections go through the same
// sing ListenerHandler as sing-quic's, so users, statistics and limits stay as they were.
package hysteria2orig

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"time"

	"github.com/metacubex/mihomo/adapter/inbound"
	"github.com/metacubex/mihomo/common/net/fanin"
	"github.com/metacubex/mihomo/common/sockopt"
	"github.com/metacubex/mihomo/common/utils"
	"github.com/metacubex/mihomo/component/authevent"
	"github.com/metacubex/mihomo/component/ca"
	C "github.com/metacubex/mihomo/constant"
	LC "github.com/metacubex/mihomo/listener/config"
	"github.com/metacubex/mihomo/listener/inner"
	"github.com/metacubex/mihomo/listener/sing"
	"github.com/metacubex/mihomo/log"
	obfs "github.com/metacubex/mihomo/transport/hyobfs"

	hyserver "github.com/apernet/hysteria/core/v2/server"
	"github.com/metacubex/sing/common/auth"
	M "github.com/metacubex/sing/common/metadata"
)

// Supported reports whether config can run on the original implementation, and if not, why.
func Supported(config LC.Hysteria2Server) (bool, string) {
	switch {
	case config.EchKey != "":
		return false, "ech-key"
	case config.ClientAuthType != "" || config.ClientAuthCert != "":
		return false, "client-auth"
	case config.RealmOpts.Enable:
		return false, "realm"
	case config.MuxOption.Padding || config.MuxOption.Brutal.Enabled:
		return false, "mux-option"
	case config.CWND != 0 || config.BBRProfile != "":
		return false, "cwnd/bbr-profile"
	case config.UdpMTU != 0:
		return false, "udp-mtu"
	case len(config.ALPN) > 0 && !(len(config.ALPN) == 1 && config.ALPN[0] == "h3"):
		return false, "alpn"
	case config.Obfs != "" && config.Obfs != "salamander" && config.Obfs != "gecko":
		return false, "obfs " + config.Obfs
	case strings.HasPrefix(config.Masquerade, "file:"):
		return false, "masquerade file"
	}
	return true, ""
}

type Listener struct {
	config  LC.Hysteria2Server
	conns   []net.PacketConn
	servers []hyserver.Server
}

func New(config LC.Hysteria2Server, lc C.InboundListenConfig, tunnel C.Tunnel, additions ...inbound.Addition) (*Listener, error) {
	if ok, why := Supported(config); !ok {
		return nil, fmt.Errorf("hysteria2: %s needs the sing-quic listener", why)
	}
	if len(additions) == 0 {
		additions = []inbound.Addition{
			inbound.WithInName("DEFAULT-HYSTERIA2"),
			inbound.WithSpecialRules(""),
		}
	}
	h, err := sing.NewListenerHandler(sing.ListenerConfig{
		Tunnel:    tunnel,
		Type:      C.HYSTERIA2,
		Additions: additions,
		MuxOption: config.MuxOption,
	})
	if err != nil {
		return nil, err
	}
	if config.Obfs != "" && config.ObfsPassword == "" {
		return nil, errors.New("missing obfs password")
	}

	certLoader, err := ca.NewTLSKeyPairLoader(config.Certificate, config.PrivateKey)
	if err != nil {
		return nil, err
	}
	getCertificate := func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		c, err := certLoader() // reloaded on renewal
		if err != nil {
			return nil, err
		}
		return &tls.Certificate{Certificate: c.Certificate, PrivateKey: c.PrivateKey, Leaf: c.Leaf}, nil
	}

	masq, err := newMasqueradeHandler(config.Masquerade, config.MasqueradeSkipCertVerify, func(ctx context.Context, network, address string) (net.Conn, error) {
		return inner.HandleTcp(tunnel, address, "")
	})
	if err != nil {
		return nil, err
	}

	users := make(map[string]string, len(config.Users)) // password → name
	for name, password := range config.Users {
		users[password] = name
	}

	l := &Listener{config: config}
	// One server per host, as Citrus's sing-quic listener does since beta.4: the ports of a
	// range share it through a fan-in conn, so a client that hops ports keeps its connection
	// (the original server handles the client's new address as QUIC connection migration).
	uls, err := fanin.Listen(context.Background(), lc, config.Listen, func(pc net.PacketConn) {
		if err := sockopt.UDPReuseaddr(pc); err != nil {
			log.Warnln("Failed to Reuse UDP Address: %s", err)
		}
	})
	if err != nil {
		return nil, err
	}
	for i, ul := range uls {
		local := ul.LocalAddr()
		conn := ul
		switch config.Obfs {
		case "salamander":
			conn, err = obfs.WrapPacketConnSalamander(ul, []byte(config.ObfsPassword))
		case "gecko":
			conn, err = obfs.WrapPacketConnGecko(ul, obfs.GeckoOptions{
				Password:      []byte(config.ObfsPassword),
				MinPacketSize: config.ObfsMinPacketSize,
				MaxPacketSize: config.ObfsMaxPacketSize,
			})
		}
		if err != nil {
			for _, rest := range uls[i:] {
				_ = rest.Close()
			}
			_ = l.Close()
			return nil, err
		}
		hc := &hyserver.Config{
			TLSConfig: hyserver.TLSConfig{GetCertificate: getCertificate},
			QUICConfig: hyserver.QUICConfig{
				InitialStreamReceiveWindow:     config.InitialStreamReceiveWindow,
				MaxStreamReceiveWindow:         config.MaxStreamReceiveWindow,
				InitialConnectionReceiveWindow: config.InitialConnectionReceiveWindow,
				MaxConnectionReceiveWindow:     config.MaxConnectionReceiveWindow,
				MaxIdleTimeout:                 time.Duration(config.MaxIdleTime) * time.Second,
			},
			Conn:                  conn,
			Outbound:              &outbound{h: h, local: local},
			BandwidthConfig:       hyserver.BandwidthConfig{MaxTx: utils.StringToBps(config.Up), MaxRx: utils.StringToBps(config.Down)},
			IgnoreClientBandwidth: config.IgnoreClientBandwidth,
			UDPIdleTimeout:        time.Duration(sing.UDPTimeout) / time.Duration(time.Second) * time.Second,
			Authenticator:         authenticator{users: users, local: local},
			MasqHandler:           masq,
		}
		if hc.UDPIdleTimeout < 2*time.Second || hc.UDPIdleTimeout > 600*time.Second {
			hc.UDPIdleTimeout = 0 // the server's default, 60 s
		}
		srv, err := hyserver.NewServer(hc) // closes conn on an error
		if err != nil {
			for _, rest := range uls[i+1:] {
				_ = rest.Close()
			}
			_ = l.Close()
			return nil, err
		}
		l.conns = append(l.conns, ul)
		l.servers = append(l.servers, srv)
		go func() { _ = srv.Serve() }()
	}
	return l, nil
}

func (l *Listener) Close() error {
	var errs []error
	for _, s := range l.servers {
		errs = append(errs, s.Close())
	}
	for _, c := range l.conns {
		if err := c.Close(); err != nil && !errors.Is(err, net.ErrClosed) {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func (l *Listener) Config() string { return l.config.String() }

func (l *Listener) AddrList() (addrList []net.Addr) {
	for _, c := range l.conns {
		addrList = append(addrList, c.LocalAddr())
	}
	return
}

// authenticator checks the password against the users; a rejected one is reported as an
// authevent, as sing-quic's listener did.
type authenticator struct {
	users map[string]string
	local net.Addr
}

func (a authenticator) Authenticate(addr net.Addr, password string, _ uint64) (bool, string) {
	if name, ok := a.users[password]; ok && password != "" {
		return true, name
	}
	reason := authevent.ReasonWrongCredentials
	if password == "" {
		reason = authevent.ReasonNoCredentials
	}
	authevent.EmitAddr("hysteria2", reason, a.local, addr)
	return false, ""
}

// outbound hands the client's requests to the tunnel through the sing ListenerHandler, with
// the user the authenticator named: the same path as sing-quic's listener.
type outbound struct {
	h     *sing.ListenerHandler
	local net.Addr
}

func (o *outbound) ctx(info *hyserver.RequestInfo) context.Context {
	ctx := sing.WithInAddr(context.Background(), o.local)
	if info != nil && info.AuthID != "" {
		ctx = auth.ContextWithUser(ctx, info.AuthID)
	}
	return ctx
}

func source(info *hyserver.RequestInfo) M.Socksaddr {
	if info == nil || info.ClientAddr == nil {
		return M.Socksaddr{}
	}
	return M.SocksaddrFromNet(info.ClientAddr)
}

func (o *outbound) TCP(info *hyserver.RequestInfo, reqAddr string) (net.Conn, error) {
	dst := M.ParseSocksaddr(reqAddr)
	if !dst.IsValid() {
		return nil, fmt.Errorf("invalid address %q", reqAddr)
	}
	client, server := net.Pipe()
	go func() {
		_ = o.h.NewConnection(o.ctx(info), server, M.Metadata{Source: source(info), Destination: dst})
	}()
	return pipeConn{Conn: client, local: o.local, remote: info.ClientAddr}, nil
}

func (o *outbound) CheckUDP(*hyserver.RequestInfo, string) error { return nil }

func (o *outbound) UDP(info *hyserver.RequestInfo, reqAddr string) (hyserver.UDPConn, error) {
	pc := newPacketConn(o.local, info.ClientAddr)
	go func() {
		_ = o.h.NewPacketConnection(o.ctx(info), pc, M.Metadata{Source: source(info), Destination: M.ParseSocksaddr(reqAddr)})
		_ = pc.Close()
	}()
	return pc, nil
}

// pipeConn is a net.Pipe end with the real addresses, for the tunnel's metadata and logs.
type pipeConn struct {
	net.Conn
	local, remote net.Addr
}

func (c pipeConn) LocalAddr() net.Addr {
	if c.local != nil {
		return c.local
	}
	return c.Conn.LocalAddr()
}

func (c pipeConn) RemoteAddr() net.Addr {
	if c.remote != nil {
		return c.remote
	}
	return c.Conn.RemoteAddr()
}

// newMasqueradeHandler is the reverse proxy to the masquerade site (the node's stub), as
// sing-quic's listener had it, on net/http as the original server takes it.
func newMasqueradeHandler(masquerade string, skipCertVerify bool, dial func(ctx context.Context, network, address string) (net.Conn, error)) (http.Handler, error) {
	if masquerade == "" {
		return nil, nil
	}
	u, err := url.Parse(masquerade)
	if err != nil {
		return nil, fmt.Errorf("parse masquerade URL: %w", err)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return nil, fmt.Errorf("unknown masquerade URL scheme: %s", u.Scheme)
	}
	return &httputil.ReverseProxy{
		Rewrite: func(r *httputil.ProxyRequest) {
			r.SetURL(u)
			r.Out.Host = u.Host
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			w.WriteHeader(http.StatusBadGateway)
		},
		Transport: &http.Transport{
			TLSClientConfig:       &tls.Config{RootCAs: ca.GetCertPool(), InsecureSkipVerify: skipCertVerify, MinVersion: tls.VersionTLS12},
			ForceAttemptHTTP2:     true,
			MaxIdleConns:          100,
			IdleConnTimeout:       90 * time.Second,
			TLSHandshakeTimeout:   10 * time.Second,
			ExpectContinueTimeout: 1 * time.Second,
			DialContext:           dial,
		},
	}, nil
}
