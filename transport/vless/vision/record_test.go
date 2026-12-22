package vision

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"io"
	"net"
	"testing"

	"github.com/metacubex/mihomo/common/buf"
	N "github.com/metacubex/mihomo/common/net"

	"github.com/gofrs/uuid/v5"
	"github.com/stretchr/testify/require"
)

type recordConn struct {
	net.Conn
	written bytes.Buffer
}

func (c *recordConn) Write(b []byte) (int, error) { return c.written.Write(b) }

func tlsRecord(typ byte, n int) []byte {
	r := make([]byte, 5+n)
	_, _ = rand.Read(r[5:])
	r[0], r[1], r[2] = typ, 3, 3
	binary.BigEndian.PutUint16(r[3:], uint16(n))
	return r
}

// unpad reads the padded blocks: the content and the last command.
func unpad(t *testing.T, id uuid.UUID, b []byte) (content []byte, command byte) {
	require.Equal(t, id.Bytes(), b[:uuid.Size])
	r := bytes.NewReader(b[uuid.Size:])
	for r.Len() > 0 {
		var h [5]byte
		_, err := io.ReadFull(r, h[:])
		require.NoError(t, err)
		command = h[0]
		block := make([]byte, int(binary.BigEndian.Uint16(h[1:])))
		_, err = io.ReadFull(r, block)
		require.NoError(t, err)
		content = append(content, block...)
		_, err = r.Seek(int64(binary.BigEndian.Uint16(h[3:])), io.SeekCurrent)
		require.NoError(t, err)
	}
	return
}

// The padding must end on a record boundary however the stream is cut into writes, and
// nothing of the stream may be lost or reordered (XTLS/Xray-core#7164).
func TestVisionSwitchesOnRecordBoundary(t *testing.T) {
	up := append(tlsRecord(0x14, 1), tlsRecord(0x17, 53)...)
	down := tlsRecord(0x16, 1679)
	for range 8 {
		up = append(up, tlsRecord(0x17, 16401)...)
		down = append(down, tlsRecord(0x17, 16401)...)
	}
	cases := []struct {
		name    string
		stream  []byte
		batches []int // then 32 KiB each
		want    int   // where the padding should end
	}{
		{"upload, first batch ends on the boundary", up, []int{64}, 64},
		{"upload, 8 KiB first batch", up, []int{8192}, 64},
		{"upload, boundary inside a short batch", up, []int{100}, 64},
		{"upload, header cut by the batch", up, []int{8, 59}, 64},
		{"download, records cut by every batch", down, []int{1684, 8192, 16384}, 1684 + 16406},
		{"download, header cut by the batch", down, []int{1684 + 3, 16406}, 1684 + 16406},
		{"download, 32 KiB batches", down, []int{1684}, 1684 + 16406},
	}
	for _, xtls := range []bool{true, false} {
		for _, c := range cases {
			t.Run(c.name, func(t *testing.T) {
				id := uuid.Must(uuid.NewV4())
				padded, raw := &recordConn{}, &recordConn{}
				vc := &Conn{
					Conn: padded, netConn: raw, userUUID: id,
					ExtendedWriter:             N.NewExtendedWriter(padded),
					writeFilterApplicationData: true,
					writeOnceUserUUID:          id.Bytes(),
					isTLS:                      true, isTLS12orAbove: true, enableXTLS: xtls,
				}
				vc.filterDone.Store(true)
				var paddedLen int
				for i, j := 0, 0; i < len(c.stream); j++ {
					n := 32 * 1024
					if j < len(c.batches) {
						n = c.batches[j]
					}
					n = min(n, len(c.stream)-i)
					var err error
					if j%2 == 0 {
						_, err = vc.Write(c.stream[i : i+n])
					} else {
						b := N.NewReadWaitOptions(nil, vc)
						buffer := buf.NewSize(b.FrontHeadroom + n + b.RearHeadroom)
						buffer.Resize(b.FrontHeadroom, 0)
						_, _ = buffer.Write(c.stream[i : i+n])
						err = vc.WriteBuffer(buffer)
					}
					require.NoError(t, err)
					i += n
				}
				require.False(t, vc.writeFilterApplicationData)
				var after []byte
				all := padded.written.Bytes()
				if xtls {
					paddedLen, after = len(all), raw.written.Bytes()
				} else { // the rest follows on the same connection
					paddedLen = len(all) - (len(c.stream) - c.want)
					after = all[paddedLen:]
					require.Zero(t, raw.written.Len())
				}
				content, command := unpad(t, id, all[:paddedLen])
				if xtls {
					require.Equal(t, commandPaddingDirect, command)
				} else {
					require.Equal(t, commandPaddingEnd, command)
				}
				require.Equal(t, c.want, len(content))
				require.True(t, bytes.Equal(append(content, after...), c.stream))
			})
		}
	}
}

func TestRecordTracker(t *testing.T) {
	hs, ad := tlsRecord(0x16, 100), tlsRecord(0x17, 100)
	join := func(b ...[]byte) []byte { return bytes.Join(b, nil) }
	for _, c := range []struct {
		name   string
		writes [][]byte
		ends   []int
	}{
		{"aligned", [][]byte{join(ad, ad)}, []int{210}},
		{"cut", [][]byte{join(ad, ad[:50]), ad[50:]}, []int{105, 55}},
		{"carried data, cut", [][]byte{ad[:60], join(ad[60:], ad[:50])}, []int{0, 45}},
		{"carried handshake", [][]byte{hs[:60], join(hs[60:], ad), ad}, []int{0, 0, 105}},
		{"inside a record", [][]byte{ad[:20], ad[20:50], ad[50:]}, []int{0, 0, 55}},
		{"cut header", [][]byte{join(ad, ad[:3]), ad[3:]}, []int{105, 102}},
		{"not tls", [][]byte{[]byte("GET / HTTP/1.1\r\n\r\n"), ad}, []int{0, 105}},
	} {
		var tr recordTracker
		for i, w := range c.writes {
			require.Equal(t, c.ends[i], tr.next(w), "%s, write %d", c.name, i)
		}
	}
}
