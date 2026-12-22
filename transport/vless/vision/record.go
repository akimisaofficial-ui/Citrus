package vision

import (
	"encoding/binary"

	"github.com/metacubex/mihomo/common/buf"
	N "github.com/metacubex/mihomo/common/net"
)

const (
	tlsRecordHeaderLen = 5

	tlsRecordTypeChangeCipherSpec byte = 0x14
	tlsRecordTypeHandshake        byte = 0x16
	tlsRecordTypeApplicationData  byte = 0x17
)

// recordTracker follows the records of the inner TLS stream across writes, so that the
// padding ends on a record boundary however the stream is cut into writes: what goes
// past the outer TLS after the switch then begins with a record header, as in Xray-core
// (XTLS/Xray-core#7452). Unlike Xray's it also keeps a header cut by the end of a write.
type recordTracker struct {
	header    [tlsRecordHeaderLen]byte
	headerLen int  // bytes of the header seen so far, when the last write ended inside one
	remaining int  // bytes of the current record that are still to come
	recordTyp byte // type of the current record
}

// next walks the bytes of one write. It returns the end of the last complete application
// data record in b, 0 if there is none, if b holds (a part of) a handshake record or if
// it is not TLS records.
func (t *recordTracker) next(b []byte) (end int) {
	i := 0
	handshake := false
	for i < len(b) {
		if t.remaining == 0 {
			n := copy(t.header[t.headerLen:], b[i:])
			t.headerLen += n
			i += n
			if t.headerLen < tlsRecordHeaderLen {
				break
			}
			t.headerLen = 0
			t.recordTyp = t.header[0]
			if t.recordTyp < tlsRecordTypeChangeCipherSpec || t.recordTyp > tlsRecordTypeApplicationData || t.header[1] != 0x03 {
				*t = recordTracker{} // not TLS records, start over with the next write
				return 0
			}
			t.remaining = int(binary.BigEndian.Uint16(t.header[3:]))
		}
		handshake = handshake || t.recordTyp == tlsRecordTypeHandshake
		n := min(t.remaining, len(b)-i)
		t.remaining -= n
		i += n
		if t.remaining == 0 && t.recordTyp == tlsRecordTypeApplicationData {
			end = i
		}
	}
	if handshake {
		return 0
	}
	return end
}

// splitBuffer moves the first end bytes of buffer into new buffers fit for WriteBuffer,
// cut like ReshapeBuffer does; the rest stays in buffer.
func (vc *Conn) splitBuffer(buffer *buf.Buffer, end int) []*buf.Buffer {
	options := N.NewReadWaitOptions(nil, vc)
	var buffers []*buf.Buffer
	for end > 0 {
		cutAt := end
		if cutAt >= reshapeLimit {
			cutAt = reshapeCut(buffer.To(end))
		}
		head := options.NewBuffer()
		buf.Must(buf.Error(head.ReadFullFrom(buffer, cutAt)))
		buffers = append(buffers, head)
		end -= cutAt
	}
	return buffers
}
