package gun

import (
	"context"
	"io"
	"net"
	"testing"
	"time"

	"github.com/metacubex/mihomo/common/httputils"

	"github.com/metacubex/http"
	"github.com/metacubex/http/http2"
)

func startServer(t *testing.T, config *http.HTTP2Config, handler func(net.Conn)) net.Listener {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	protocols := new(http.Protocols)
	protocols.SetUnencryptedHTTP2(true)
	server := &http.Server{Protocols: protocols, HTTP2: config, Handler: NewServerHandler(ServerOption{
		ServiceName: "gs",
		ConnHandler: func(conn net.Conn, _ *http.Request) { handler(conn) },
	})}
	go func() { _ = server.Serve(l) }()
	t.Cleanup(func() { _ = server.Close() })
	return l
}

func h2cClient(dial func() (net.Conn, error)) *http.Transport {
	protocols := new(http.Protocols)
	protocols.SetUnencryptedHTTP2(true)
	return &http.Transport{Protocols: protocols, DisableCompression: true,
		DialContext: func(context.Context, string, string) (net.Conn, error) { return dial() }}
}

func grpcRequest(ctx context.Context, body io.Reader) *http.Request {
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, "http://gun.test"+ServiceNameToPath("gs"), body)
	req.Header.Set("Content-Type", "application/grpc")
	return req
}

// The response headers have to come before the first data, and the end of the stream
// has to carry the gRPC status.
func TestServerAnswersFirstAndSendsStatus(t *testing.T) {
	release := make(chan struct{})
	l := startServer(t, httputils.ServerHTTP2Config(), func(conn net.Conn) {
		<-release
		_, _ = conn.Write([]byte("hello"))
	})
	tr := h2cClient(func() (net.Conn, error) { return net.Dial("tcp", l.Addr().String()) })
	defer tr.CloseIdleConnections()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	pr, pw := io.Pipe()
	defer pw.Close()
	resp, err := tr.RoundTrip(grpcRequest(ctx, pr))
	close(release)
	if err != nil {
		t.Fatalf("no response before the first data: %v", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil || string(body[len(body)-5:]) != "hello" {
		t.Fatalf("body %q, %v", body, err)
	}
	if status := resp.Trailer.Get("Grpc-Status"); status != "0" {
		t.Fatalf("grpc-status %q, want 0", status)
	}
}

// Read the SETTINGS and the connection window the server really sends.
func TestServerHTTP2ConfigOnTheWire(t *testing.T) {
	l := startServer(t, httputils.ServerHTTP2Config(), func(net.Conn) {})
	conn, err := net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = io.WriteString(conn, http2.ClientPreface)
	framer := http2.NewFramer(conn, conn)
	_ = framer.WriteSettings()
	var window uint32 = 65535
	for settings := false; !settings || window == 65535; {
		frame, err := framer.ReadFrame()
		if err != nil {
			t.Fatal(err)
		}
		switch f := frame.(type) {
		case *http2.SettingsFrame:
			if f.IsAck() {
				continue
			}
			settings = true
			if v, _ := f.Value(http2.SettingMaxConcurrentStreams); v != 4096 {
				t.Errorf("MAX_CONCURRENT_STREAMS = %d", v)
			}
			if v, _ := f.Value(http2.SettingInitialWindowSize); v != 4<<20 {
				t.Errorf("INITIAL_WINDOW_SIZE = %d", v)
			}
		case *http2.WindowUpdateFrame:
			window += f.Increment
		}
	}
	if window != 16<<20 {
		t.Errorf("connection window = %d", window)
	}
}
