package adapter

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

// fragment-opts as a profile holds it: the mikan panel writes delay as the
// YAML number 0 or as a range, and a number goes where a range may.
func TestParseFragmentOpts(t *testing.T) {
	vless := func(fragment any) map[string]any {
		return map[string]any{
			"name": "vless", "type": "vless", "server": "127.0.0.1", "port": 443,
			"uuid": "b831381d-6324-4d53-ad4f-8cda48b30811", "tls": true, "servername": "example.com",
			"fragment-opts": fragment,
		}
	}
	for _, fragment := range []map[string]any{
		{"packets": "tlshello", "length": "100-200", "delay": 0},
		{"packets": "tlshello", "length": "100-200", "delay": "10-20"},
		{"packets": "tlshello", "length": 150, "delay": 5, "max-split": 4},
		{},
	} {
		_, err := ParseProxy(vless(fragment))
		assert.NoError(t, err, "%v", fragment)
	}
	for _, c := range []struct {
		fragment any
		err      string
	}{
		{map[string]any{"packets": "1-3"}, "fragment-opts.packets"},
		{map[string]any{"packets": "tlshello", "length": "0-5"}, "fragment-opts.length"},
		{map[string]any{"packets": "tlshello", "delay": 1.5}, "fragment-opts.delay"},
		{"tlshello", "fragment-opts"},
	} {
		_, err := ParseProxy(vless(c.fragment))
		assert.ErrorContains(t, err, c.err, "%v", c.fragment)
	}

	for _, mapping := range []map[string]any{
		{"name": "trojan", "type": "trojan", "server": "127.0.0.1", "port": 443, "password": "password"},
		{"name": "anytls", "type": "anytls", "server": "127.0.0.1", "port": 443, "password": "password"},
	} {
		mapping["fragment-opts"] = map[string]any{"packets": "tlshello", "length": "100-200", "delay": 0}
		p, err := ParseProxy(mapping)
		if assert.NoError(t, err, mapping["type"]) {
			_ = p.Close()
		}
		mapping["fragment-opts"] = map[string]any{"packets": "tlshello", "length": "x"}
		_, err = ParseProxy(mapping)
		assert.ErrorContains(t, err, "fragment-opts.length", mapping["type"])
	}
}
