package httputils

import "github.com/metacubex/http"

// ServerHTTP2Config is for the listeners that carry proxy traffic in HTTP/2 streams (gRPC, XHTTP).
//
// The net/http defaults are 250 streams and 1 MiB per connection. gRPC clients that keep
// a single connection (Xray before v26.12.31) wait for a free stream after that, uploads
// get no more than 1 MiB per round trip for all streams together, and one stalled upload
// stops the others. Xray v26.12.31 takes 1<<20 streams, 6 MiB and 1 GiB (#7824); the
// limits here are lower to bound the memory a client can hold on a small server.
func ServerHTTP2Config() *http.HTTP2Config {
	return &http.HTTP2Config{
		MaxConcurrentStreams:          4096,
		MaxReceiveBufferPerStream:     4 << 20,
		MaxReceiveBufferPerConnection: 16 << 20,
	}
}
