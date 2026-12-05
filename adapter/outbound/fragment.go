package outbound

import (
	"context"
	"errors"
	"fmt"
	"math"
	"net"
	"strconv"
	"strings"
	"time"

	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/log"

	"github.com/Nemu-x/desync"
	"github.com/metacubex/randv2"
)

// FragmentOption is fragment-opts of a VLESS, Trojan or AnyTLS proxy, with
// the keys and meaning ClashFest and SlothClash give it and Xray's finalmask
// "fragment" with packets "tlshello": the first TLS ClientHello of each TCP
// connection to the server goes out cut into TLS records of length bytes,
// all of them in one write, or with a delay each in a write of its own. The
// cuts are made by github.com/Nemu-x/desync, as tlsrec and split of the
// desync outbound make them. The zero value, fragment-opts: {}, is off.
type FragmentOption struct {
	Packets  string `proxy:"packets,omitempty"`   // "tlshello", the only kind; empty is tlshello
	Length   string `proxy:"length,omitempty"`    // bytes of the hello in a record, "100-200" or "150"; empty is 10-20
	Delay    string `proxy:"delay,omitempty"`     // milliseconds between records, a range; 0 (empty) sends them in one write
	MaxSplit string `proxy:"max-split,omitempty"` // the most records the hello becomes, a range; 0 (empty) is no limit
}

// The values of the keys left out, as in ClashFest and SlothClash.
const (
	fragmentDefaultLength   = "10-20"
	fragmentDefaultDelay    = "0"
	fragmentDefaultMaxSplit = "0"
)

const (
	fragmentRecordHeader = 5
	// fragmentHelloEnd is the end of the largest ClientHello one TLS record
	// holds. The cuts are drawn up to it; desync drops those past the end of
	// the hello the connection sends.
	fragmentHelloEnd = fragmentRecordHeader + 1<<14
)

// fragmentRange is an inclusive range of whole numbers, drawn anew for each
// connection.
type fragmentRange struct{ min, max int }

func (r fragmentRange) draw() int {
	if r.max == r.min {
		return r.min
	}
	// In 64 bits: 0-2147483647 holds one number more than a 32-bit int.
	return r.min + int(randv2.Int64N(int64(r.max-r.min)+1))
}

// parseFragmentRange reads "a" or "a-b"; empty is fallback. A reversed range
// is turned round, as Xray does.
func parseFragmentRange(key, value, fallback string) (fragmentRange, error) {
	text := strings.TrimSpace(value)
	if text == "" {
		text = fallback
	}
	lo, hi, isRange := strings.Cut(text, "-")
	if !isRange {
		hi = lo
	}
	from, errFrom := strconv.Atoi(strings.TrimSpace(lo))
	to, errTo := strconv.Atoi(strings.TrimSpace(hi))
	if errFrom != nil || errTo != nil || from < 0 || to < 0 || from > math.MaxInt32 || to > math.MaxInt32 {
		return fragmentRange{}, fmt.Errorf("fragment-opts.%s: %q is not a number or a range like 10-20", key, text)
	}
	return fragmentRange{min(from, to), max(from, to)}, nil
}

// fragmentConfig is a checked fragment-opts.
type fragmentConfig struct {
	length, delay, maxSplit fragmentRange
}

// parse checks o: nil without an error is off.
func (o FragmentOption) parse() (*fragmentConfig, error) {
	if o == (FragmentOption{}) {
		return nil, nil
	}
	// Xray's other kind, a range of writes ("1-3"), cuts any first write and
	// the writes after the ClientHello too.
	if p := strings.TrimSpace(o.Packets); p != "" && !strings.EqualFold(p, "tlshello") {
		return nil, fmt.Errorf(`fragment-opts.packets: only "tlshello" is supported, not %q`, o.Packets)
	}
	var c fragmentConfig
	var err error
	if c.length, err = parseFragmentRange("length", o.Length, fragmentDefaultLength); err != nil {
		return nil, err
	}
	if c.length.min == 0 {
		return nil, errors.New("fragment-opts.length: a record holds at least 1 byte")
	}
	if c.delay, err = parseFragmentRange("delay", o.Delay, fragmentDefaultDelay); err != nil {
		return nil, err
	}
	if c.maxSplit, err = parseFragmentRange("max-split", o.MaxSplit, fragmentDefaultMaxSplit); err != nil {
		return nil, err
	}
	return &c, nil
}

// options draws the cuts of one connection: records of length bytes from the
// start of the hello, at most max-split of them, each in a write of its own
// after a pause when delay is above 0. desync has one split-delay, so the
// pause is drawn once for the connection, not for each record.
func (c *fragmentConfig) options() desync.Options {
	pieces := c.maxSplit.draw()
	var cuts []desync.Pos
	for at := fragmentRecordHeader; pieces == 0 || len(cuts) < pieces-1; {
		// Compared before it is added: a length near 2^31 would overflow a
		// 32-bit int.
		length := c.length.draw()
		if length >= fragmentHelloEnd-at {
			break
		}
		at += length
		cuts = append(cuts, desync.Pos{Offset: at})
	}
	opts := desync.Options{TLSRec: cuts}
	if c.delay.max > 0 {
		opts.Split = cuts
		opts.SplitDelay = time.Duration(c.delay.draw()) * time.Millisecond
	}
	return opts
}

// fragmentDialer is the dialer of a proxy with fragment-opts: every TCP
// connection it dials gets cuts of its own. UDP passes through.
type fragmentDialer struct {
	C.Dialer
	config *fragmentConfig
}

func (d fragmentDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	c, err := d.Dialer.DialContext(ctx, network, address)
	if err != nil || !strings.HasPrefix(network, "tcp") {
		return c, err
	}
	opts := d.config.options()
	if !opts.Enabled() {
		return c, nil
	}
	// As for the desync outbound: no relay fast path writes past the cuts.
	return &desyncConn{Conn: desync.WrapConn(c, opts), socket: c}, nil
}

// fragmentDialerOf puts the fragment-opts of proxy name on its dialer d. The
// hello it cuts is the one of plain TLS or of REALITY: tls says whether the
// proxy runs TLS, plugin whether shadow-tls, restls or jls makes the hello.
// A proxy that dials through another one (dialer-proxy, also as a hop of a
// chain) leaves its hello whole: it goes inside that proxy's tunnel.
func fragmentDialerOf(name string, option FragmentOption, basic BasicOption, d C.Dialer, tls, plugin bool) (C.Dialer, error) {
	config, err := option.parse()
	if err != nil || config == nil {
		return d, err
	}
	if !tls {
		return nil, errors.New("fragment-opts needs tls: it cuts the TLS ClientHello")
	}
	if plugin {
		return nil, errors.New("fragment-opts works with plain TLS and REALITY, not with shadow-tls-opts, restls-opts or jls-opts")
	}
	if basic.DialerForAPI == nil && basic.DialerProxy != "" {
		log.Infoln("[fragment] %s: fragment-opts is off, the proxy dials through %s", name, basic.DialerProxy)
		return d, nil
	}
	return fragmentDialer{Dialer: d, config: config}, nil
}
