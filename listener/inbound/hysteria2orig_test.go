package inbound_test

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/metacubex/mihomo/adapter/outbound"
	"github.com/metacubex/mihomo/component/authevent"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/listener/inbound"

	"github.com/stretchr/testify/require"
)

// AoiVPN fork: the original Hysteria server (hysteria2orig) carries UDP both ways, names
// the user to the tunnel (statistics, limits) and reports a wrong password, with the
// sing-quic client of mihomo, plain and with each obfuscation.
func TestInboundHysteria2Original_UDPUserAuth(t *testing.T) {
	for _, obfs := range []string{"", "salamander", "gecko"} {
		t.Run("obfs="+obfs, func(t *testing.T) {
			testHysteria2Original(t, obfs)
		})
	}
}

func testHysteria2Original(t *testing.T, obfs string) {
	in, err := inbound.NewHysteria2(&inbound.Hysteria2Option{
		BaseOption:   inbound.BaseOption{NameStr: "hy2", Listen: "127.0.0.1", Port: "0"},
		Users:        map[string]string{"alice": userUUID},
		Obfs:         obfs,
		ObfsPassword: map[bool]string{true: "", false: "obfs-pass"}[obfs == ""],
		Certificate:  tlsCertificate,
		PrivateKey:   tlsPrivateKey,
		Up:           "200 Mbps",
		Down:         "200 Mbps",
	})
	require.NoError(t, err)

	users := make(chan string, 8)
	tunnel := &TestTunnel{
		HandleTCPConnFn: func(conn net.Conn, metadata *C.Metadata) {
			users <- metadata.InUser
			_ = conn.Close()
		},
		HandleUDPPacketFn: func(packet C.UDPPacket, metadata *C.Metadata) {
			users <- metadata.InUser
			_, _ = packet.WriteBack(append([]byte("echo:"), packet.Data()...), metadata.UDPAddr())
			packet.Drop()
		},
		CloseFn: func() error { return nil },
	}
	require.NoError(t, in.Listen(tunnel))
	defer in.Close()
	addrPort, err := netip.ParseAddrPort(in.Address())
	require.NoError(t, err)

	dial := func(password string) *outbound.Hysteria2 {
		out, err := outbound.NewHysteria2(outbound.Hysteria2Option{
			BasicOption:    outbound.BasicOption{},
			Name:           "out",
			Server:         addrPort.Addr().String(),
			Port:           int(addrPort.Port()),
			Password:       password,
			Obfs:           obfs,
			ObfsPassword:   map[bool]string{true: "", false: "obfs-pass"}[obfs == ""],
			SNI:            realityDest,
			SkipCertVerify: true,
			Fingerprint:    tlsFingerprint,
		})
		require.NoError(t, err)
		return out
	}

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	out := dial(userUUID)
	defer out.Close()

	// TCP: the tunnel sees the user
	c, err := out.DialContext(ctx, &C.Metadata{NetWork: C.TCP, Host: "example.com", DstPort: 80})
	require.NoError(t, err)
	_, _ = c.Write([]byte("GET / HTTP/1.0\r\n\r\n"))
	select {
	case u := <-users:
		require.Equal(t, "alice", u)
	case <-ctx.Done():
		t.Fatal("no TCP request reached the tunnel")
	}
	_ = c.Close()

	// UDP both ways
	pc, err := out.ListenPacketContext(ctx, &C.Metadata{NetWork: C.UDP, DstIP: netip.MustParseAddr("1.2.3.4"), DstPort: 53})
	require.NoError(t, err)
	defer pc.Close()
	dst := net.UDPAddrFromAddrPort(netip.MustParseAddrPort("1.2.3.4:53"))
	_, err = pc.WriteTo([]byte("ping"), dst)
	require.NoError(t, err)
	_ = pc.SetReadDeadline(time.Now().Add(5 * time.Second))
	buf := make([]byte, 64)
	n, from, err := pc.ReadFrom(buf)
	require.NoError(t, err)
	require.Equal(t, "echo:ping", string(buf[:n]))
	require.Equal(t, "1.2.3.4:53", from.String())
	require.Equal(t, "alice", <-users)

	// a wrong password: rejected and reported
	events := subscribeAuthEvents(t)
	bad := dial("wrong")
	defer bad.Close()
	ctx2, cancel2 := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel2()
	if c, err := bad.DialContext(ctx2, &C.Metadata{NetWork: C.TCP, Host: "example.com", DstPort: 80}); err == nil {
		_, _ = c.Write([]byte("x"))
		_ = c.SetReadDeadline(time.Now().Add(3 * time.Second))
		_, rerr := c.Read(make([]byte, 1))
		require.Error(t, rerr, "a wrong password got through")
		_ = c.Close()
	}
	e := waitAuthEvent(t, events, "hysteria2", in.Address())
	require.Equal(t, authevent.ReasonWrongCredentials, e.Reason)
}
