package outbound

import (
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"io"
	"math"
	"net"
	"sync"
	"testing"
	"time"

	"github.com/metacubex/mihomo/component/dialer"
	C "github.com/metacubex/mihomo/constant"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestFragmentOptionParse(t *testing.T) {
	off, err := FragmentOption{}.parse()
	require.NoError(t, err)
	assert.Nil(t, off, "fragment-opts: {} is off")

	for name, c := range map[string]struct {
		option FragmentOption
		want   fragmentConfig
	}{
		"defaults":         {FragmentOption{Packets: "tlshello"}, fragmentConfig{length: fragmentRange{10, 20}}},
		"panel, records":   {FragmentOption{Packets: "tlshello", Length: "100-200", Delay: "0"}, fragmentConfig{length: fragmentRange{100, 200}}},
		"panel, packets":   {FragmentOption{Packets: "tlshello", Length: "100-200", Delay: "10-20"}, fragmentConfig{length: fragmentRange{100, 200}, delay: fragmentRange{10, 20}}},
		"case and spaces":  {FragmentOption{Packets: " TLSHello ", Length: " 150 ", Delay: "5 - 7"}, fragmentConfig{length: fragmentRange{150, 150}, delay: fragmentRange{5, 7}}},
		"reversed":         {FragmentOption{Length: "200-100", MaxSplit: "9-3"}, fragmentConfig{length: fragmentRange{100, 200}, maxSplit: fragmentRange{3, 9}}},
		"no packets":       {FragmentOption{Delay: "5"}, fragmentConfig{length: fragmentRange{10, 20}, delay: fragmentRange{5, 5}}},
		"largest accepted": {FragmentOption{Length: "1-2147483647"}, fragmentConfig{length: fragmentRange{1, math.MaxInt32}}},
	} {
		got, err := c.option.parse()
		require.NoError(t, err, name)
		assert.Equal(t, c.want, *got, name)
	}

	for name, c := range map[string]struct {
		option FragmentOption
		key    string
	}{
		"writes 1-3":     {FragmentOption{Packets: "1-3"}, "packets"},
		"unknown kind":   {FragmentOption{Packets: "first"}, "packets"},
		"empty record":   {FragmentOption{Length: "0-5"}, "length"},
		"not a number":   {FragmentOption{Length: "abc"}, "length"},
		"YAML float":     {FragmentOption{Length: "1.5E+02"}, "length"},
		"negative":       {FragmentOption{Delay: "-1"}, "delay"},
		"open range":     {FragmentOption{Delay: "1-"}, "delay"},
		"beyond int32":   {FragmentOption{Delay: "0-2147483648"}, "delay"},
		"bad max-split":  {FragmentOption{MaxSplit: "x"}, "max-split"},
		"three numbers":  {FragmentOption{MaxSplit: "1-2-3"}, "max-split"},
		"no number left": {FragmentOption{Length: "-"}, "length"},
	} {
		_, err := c.option.parse()
		assert.ErrorContains(t, err, "fragment-opts."+c.key, name)
	}
}

// The cuts of a connection make records of length bytes from the start of the
// hello up to the largest hello one record holds; desync drops the cuts past
// the end of the hello the connection sends.
func TestFragmentCuts(t *testing.T) {
	c := fragmentConfig{length: fragmentRange{100, 200}}
	for range 50 {
		opts := c.options()
		require.NotEmpty(t, opts.TLSRec)
		at := fragmentRecordHeader
		for _, cut := range opts.TLSRec {
			require.False(t, cut.FromSNI)
			require.GreaterOrEqual(t, cut.Offset-at, 100)
			require.LessOrEqual(t, cut.Offset-at, 200)
			at = cut.Offset
		}
		assert.Less(t, at, fragmentHelloEnd)
		assert.GreaterOrEqual(t, at, fragmentHelloEnd-200, "the cuts reach the end of the largest hello")
		assert.Empty(t, opts.Split, "delay 0: the records go in one write")
		assert.Zero(t, opts.SplitDelay)
	}

	c.delay = fragmentRange{10, 20}
	for range 50 {
		opts := c.options()
		assert.Equal(t, opts.TLSRec, opts.Split, "each record in a write of its own")
		assert.GreaterOrEqual(t, opts.SplitDelay, 10*time.Millisecond)
		assert.LessOrEqual(t, opts.SplitDelay, 20*time.Millisecond)
	}

	c = fragmentConfig{length: fragmentRange{100, 200}, maxSplit: fragmentRange{3, 3}}
	assert.Len(t, c.options().TLSRec, 2, "max-split 3: three records at most")
	c.maxSplit = fragmentRange{1, 1}
	assert.False(t, c.options().Enabled(), "max-split 1: the hello stays one record")

	// No overflow on a 32-bit int, and nothing to cut.
	c = fragmentConfig{length: fragmentRange{math.MaxInt32 - 1, math.MaxInt32}, delay: fragmentRange{0, math.MaxInt32}}
	assert.False(t, c.options().Enabled())
	for range 50 {
		n := fragmentRange{0, math.MaxInt32}.draw()
		require.True(t, n >= 0 && n <= math.MaxInt32, n)
	}
}

// writeLog records the writes that reach the connection below it.
type writeLog struct {
	net.Conn
	mu     sync.Mutex
	writes [][]byte
	at     []time.Time
}

func (w *writeLog) Write(p []byte) (int, error) {
	w.mu.Lock()
	w.writes = append(w.writes, append([]byte(nil), p...))
	w.at = append(w.at, time.Now())
	w.mu.Unlock()
	return w.Conn.Write(p)
}

func (w *writeLog) log() ([][]byte, []time.Time) {
	w.mu.Lock()
	defer w.mu.Unlock()
	return append([][]byte(nil), w.writes...), append([]time.Time(nil), w.at...)
}

// loggingDialer hands out the log of every TCP connection it dials.
type loggingDialer struct {
	C.Dialer
	logs chan *writeLog
}

func (d loggingDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	c, err := d.Dialer.DialContext(ctx, network, address)
	if err != nil {
		return nil, err
	}
	w := &writeLog{Conn: c}
	d.logs <- w
	return w, nil
}

// startTLSEcho runs a crypto/tls server that echoes what it reads.
func startTLSEcho(t *testing.T) string {
	t.Helper()
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{selfSignedCert(t)}})
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}()
		}
	}()
	return ln.Addr().String()
}

// tlsRecords splits b into the TLS records it holds.
func tlsRecords(t *testing.T, b []byte) [][]byte {
	t.Helper()
	var out [][]byte
	for len(b) > 0 {
		require.GreaterOrEqual(t, len(b), fragmentRecordHeader, "a record header is cut")
		n := fragmentRecordHeader + int(binary.BigEndian.Uint16(b[3:]))
		require.GreaterOrEqual(t, len(b), n, "a record is cut")
		out = append(out, b[:n])
		b = b[n:]
	}
	return out
}

// fragmentHandshake dials a TLS echo server through the dialer of fragment-opts
// option and completes the handshake. above logs what TLS wrote, below what
// went to the socket.
func fragmentHandshake(t *testing.T, option FragmentOption) (client *tls.Conn, above, below *writeLog) {
	t.Helper()
	config, err := option.parse()
	require.NoError(t, err)
	logs := make(chan *writeLog, 1)
	d := fragmentDialer{Dialer: loggingDialer{Dialer: dialer.NewDialer(), logs: logs}, config: config}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	conn, err := d.DialContext(ctx, "tcp", startTLSEcho(t))
	require.NoError(t, err)
	below = <-logs
	above = &writeLog{Conn: conn}
	client = tls.Client(above, &tls.Config{ServerName: desyncTestSNI, InsecureSkipVerify: true})
	t.Cleanup(func() { _ = client.Close() })
	require.NoError(t, client.HandshakeContext(ctx))
	return client, above, below
}

// checkHelloRecords checks that the records join into the ClientHello TLS wrote
// as one record, keep its type and version, and hold 100 to 200 bytes each.
func checkHelloRecords(t *testing.T, hello []byte, records [][]byte) {
	t.Helper()
	require.Greater(t, len(records), 1, "the hello is cut")
	var joined []byte
	for i, r := range records {
		require.Equal(t, hello[:3], r[:3], "record %d keeps the type and version", i)
		n := len(r) - fragmentRecordHeader
		if i < len(records)-1 {
			require.GreaterOrEqual(t, n, 100, "record %d", i)
		}
		require.LessOrEqual(t, n, 200, "record %d", i)
		joined = append(joined, r[fragmentRecordHeader:]...)
	}
	require.Equal(t, hello[fragmentRecordHeader:], joined, "the records join into the same ClientHello")
}

// echo sends size random bytes through c and checks they come back.
func echo(t *testing.T, c net.Conn, size int) {
	t.Helper()
	sent := make([]byte, size)
	_, _ = rand.Read(sent)
	written := make(chan error, 1)
	go func() {
		_, err := c.Write(sent)
		written <- err
	}()
	got := make([]byte, size)
	_, err := io.ReadFull(c, got)
	require.NoError(t, err)
	require.NoError(t, <-written)
	require.Equal(t, sha256.Sum256(sent), sha256.Sum256(got))
}

// Delay 0, as the panel's "TLS records": the hello goes in records of 100 to
// 200 bytes, all in one write; the server completes the handshake, and every
// write after the hello reaches the socket unchanged.
func TestFragmentRecordsInOneWrite(t *testing.T) {
	client, above, below := fragmentHandshake(t, FragmentOption{Packets: "tlshello", Length: "100-200", Delay: "0"})
	echo(t, client, 256<<10)

	tlsWrites, _ := above.log()
	wire, _ := below.log()
	hello := tlsWrites[0]
	require.Len(t, tlsRecords(t, hello), 1, "TLS wrote the hello as one record")
	checkHelloRecords(t, hello, tlsRecords(t, wire[0]))
	assert.Equal(t, tlsWrites[1:], wire[1:], "the writes after the hello pass one to one")
}

// Delay above 0, as the panel's "TCP packets": each record of the hello is a
// write of its own, a pause apart.
func TestFragmentRecordsInWritesOfTheirOwn(t *testing.T) {
	client, above, below := fragmentHandshake(t, FragmentOption{Packets: "tlshello", Length: "100-200", Delay: "2-3"})
	echo(t, client, 64<<10)

	tlsWrites, _ := above.log()
	wire, at := below.log()
	hello := tlsWrites[0]
	var records [][]byte
	pieces, payload := 0, 0
	for payload < len(hello)-fragmentRecordHeader {
		parts := tlsRecords(t, wire[pieces])
		require.Len(t, parts, 1, "write %d holds one record", pieces)
		records = append(records, parts[0])
		payload += len(parts[0]) - fragmentRecordHeader
		pieces++
	}
	checkHelloRecords(t, hello, records)
	assert.GreaterOrEqual(t, at[pieces-1].Sub(at[0]), time.Duration(pieces-1)*2*time.Millisecond, "a pause between the records")
	assert.Equal(t, tlsWrites[1:], wire[pieces:], "the writes after the hello pass one to one")
}

// A connection that does not start with a ClientHello is not touched.
func TestFragmentPassesOtherTraffic(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer ln.Close()
	request := []byte("GET / HTTP/1.1\r\nHost: " + desyncTestSNI + "\r\n\r\n")
	received := make(chan []byte, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			received <- nil
			return
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		buf := make([]byte, len(request))
		_, _ = io.ReadFull(c, buf)
		received <- buf
	}()
	config, err := FragmentOption{Length: "1-2", Delay: "1"}.parse()
	require.NoError(t, err)
	logs := make(chan *writeLog, 1)
	d := fragmentDialer{Dialer: loggingDialer{Dialer: dialer.NewDialer(), logs: logs}, config: config}
	conn, err := d.DialContext(context.Background(), "tcp", ln.Addr().String())
	require.NoError(t, err)
	defer conn.Close()
	_, err = conn.Write(request)
	require.NoError(t, err)
	assert.Equal(t, request, <-received)
	wire, _ := (<-logs).log()
	assert.Equal(t, [][]byte{request}, wire, "one write, as it was")
}

// fragment-opts goes on the dialer of VLESS, Trojan and AnyTLS with plain TLS
// or REALITY. A proxy without TLS, with a hello of shadow-tls, restls or jls,
// or with a bad value fails to load; one that dials through another proxy
// keeps its hello whole.
func TestFragmentOptsOnProxies(t *testing.T) {
	on := FragmentOption{Packets: "tlshello", Length: "100-200", Delay: "10-20"}
	cut := func(d C.Dialer) bool {
		_, ok := d.(fragmentDialer)
		return ok
	}
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	require.NoError(t, err)
	reality := RealityOptions{PublicKey: base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes()), ShortID: "10f897e26c4b9478"}
	shadowTLS := ShadowTLSOptions{Password: "password", Version: 3}

	vless := func(o VlessOption) (*Vless, error) {
		o.Name, o.Server, o.Port, o.UUID = "vless", "127.0.0.1", 443, "b831381d-6324-4d53-ad4f-8cda48b30811"
		return NewVless(o)
	}
	for name, o := range map[string]VlessOption{
		"tls":          {TLS: true, ServerName: desyncTestSNI, FragmentOpts: on},
		"reality":      {TLS: true, ServerName: desyncTestSNI, RealityOpts: reality, ClientFingerprint: "chrome", FragmentOpts: on},
		"grpc":         {TLS: true, Network: "grpc", GrpcOpts: GrpcOptions{GrpcServiceName: "GunService"}, FragmentOpts: on},
		"api dialer":   {BasicOption: BasicOption{DialerForAPI: dialer.NewDialer(), DialerProxy: "vpn"}, TLS: true, FragmentOpts: on},
		"packets only": {TLS: true, FragmentOpts: FragmentOption{Packets: "tlshello"}},
	} {
		v, err := vless(o)
		require.NoError(t, err, name)
		assert.True(t, cut(v.dialer), name)
	}
	for name, o := range map[string]VlessOption{
		"off":          {TLS: true},
		"empty":        {TLS: true, FragmentOpts: FragmentOption{}},
		"dialer-proxy": {BasicOption: BasicOption{DialerProxy: "vpn"}, TLS: true, FragmentOpts: on},
	} {
		v, err := vless(o)
		require.NoError(t, err, name)
		assert.False(t, cut(v.dialer), name)
	}
	for name, c := range map[string]struct {
		option VlessOption
		err    string
	}{
		"no tls":     {VlessOption{FragmentOpts: on}, "fragment-opts needs tls"},
		"shadow-tls": {VlessOption{TLS: true, ShadowTLSOpts: shadowTLS, FragmentOpts: on}, "not with shadow-tls-opts"},
		"bad length": {VlessOption{TLS: true, FragmentOpts: FragmentOption{Length: "0"}}, "fragment-opts.length"},
		"bad kind":   {VlessOption{TLS: true, FragmentOpts: FragmentOption{Packets: "1-1"}}, "fragment-opts.packets"},
	} {
		_, err := vless(c.option)
		assert.ErrorContains(t, err, c.err, name)
	}

	trojan := func(o TrojanOption) (*Trojan, error) {
		o.Name, o.Server, o.Port, o.Password = "trojan", "127.0.0.1", 443, "password"
		return NewTrojan(o)
	}
	tr, err := trojan(TrojanOption{SNI: desyncTestSNI, FragmentOpts: on})
	require.NoError(t, err)
	assert.True(t, cut(tr.dialer))
	tr, err = trojan(TrojanOption{RealityOpts: reality, ClientFingerprint: "chrome", FragmentOpts: on})
	require.NoError(t, err)
	assert.True(t, cut(tr.dialer), "trojan with reality")
	tr, err = trojan(TrojanOption{})
	require.NoError(t, err)
	assert.False(t, cut(tr.dialer))
	_, err = trojan(TrojanOption{ShadowTLSOpts: shadowTLS, FragmentOpts: on})
	assert.ErrorContains(t, err, "not with shadow-tls-opts")

	anyTLS := func(o AnyTLSOption) (*AnyTLS, error) {
		o.Name, o.Server, o.Port, o.Password = "anytls", "127.0.0.1", 443, "password"
		return NewAnyTLS(o)
	}
	a, err := anyTLS(AnyTLSOption{SNI: desyncTestSNI, FragmentOpts: on})
	require.NoError(t, err)
	assert.True(t, cut(a.dialer))
	_ = a.Close()
	a, err = anyTLS(AnyTLSOption{BasicOption: BasicOption{DialerProxy: "vpn"}, FragmentOpts: on})
	require.NoError(t, err)
	assert.False(t, cut(a.dialer))
	_ = a.Close()
	_, err = anyTLS(AnyTLSOption{ShadowTLSOpts: shadowTLS, FragmentOpts: on})
	assert.ErrorContains(t, err, "not with shadow-tls-opts")
}
