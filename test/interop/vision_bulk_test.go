//go:build interop

package interop

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// checkVisionBulk moves a big body each way inside TLS 1.3 through the socks proxy on
// port, several times: Vision then stops padding and goes past the outer TLS in the middle
// of a busy stream, and a byte lost or moved at the switch breaks the inner TLS.
func checkVisionBulk(t *testing.T, port int) {
	t.Helper()
	blob := make([]byte, 16<<20)
	rand.Read(blob)
	want := sha256.Sum256(blob)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet {
			_, _ = w.Write(blob)
			return
		}
		h := sha256.New()
		_, _ = io.Copy(h, r.Body)
		_, _ = io.WriteString(w, hex.EncodeToString(h.Sum(nil)))
	}))
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS13}
	srv.StartTLS()
	defer srv.Close()

	c := socksClient(port, 30*time.Second)
	c.Transport.(*http.Transport).TLSClientConfig = &tls.Config{InsecureSkipVerify: true}
	for range 5 {
		resp, err := c.Get(srv.URL)
		if err != nil {
			t.Fatalf("download: %v", err)
		}
		h := sha256.New()
		n, err := io.Copy(h, resp.Body)
		resp.Body.Close()
		if err != nil || !bytes.Equal(h.Sum(nil), want[:]) {
			t.Fatalf("download: %d bytes, %v", n, err)
		}
		resp, err = c.Post(srv.URL, "application/octet-stream", bytes.NewReader(blob))
		if err != nil {
			t.Fatalf("upload: %v", err)
		}
		body, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil || string(body) != hex.EncodeToString(want[:]) {
			t.Fatalf("upload: %q, %v", body, err)
		}
	}
}
