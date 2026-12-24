package inbound_test

import (
	"errors"
	"net"
	"testing"

	adapter "github.com/metacubex/mihomo/adapter/inbound"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/listener"
	"github.com/metacubex/mihomo/listener/inbound"
	"github.com/metacubex/mihomo/listener/inbounduser"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type externalServer struct {
	net.Listener
	users *inbounduser.Set[string]
}

func (s externalServer) Config() string       { return "" }
func (s externalServer) AddrList() []net.Addr { return []net.Addr{s.Addr()} }
func (s externalServer) Users() []C.InboundUser {
	return s.users.Users()
}
func (s externalServer) ReplaceUsers(users []C.InboundUser) (inbounduser.Change, error) {
	return s.users.Replace(users)
}

// TestExternalType checks a listener type of the embedder: its settings reach it, a bad
// configuration is refused as it is parsed, and its users change in place.
func TestExternalType(t *testing.T) {
	mapping := map[string]any{"name": "own", "type": "embedders-own", "listen": "127.0.0.1", "port": "0",
		"users": []map[string]any{{"username": "alice", "password": "a"}}, "settings": map[string]any{"color": "red"}}
	_, err := listener.ParseListener(mapping)
	require.Error(t, err, "not registered yet")

	var got inbound.ExternalServer
	inbound.RegisterExternal("embedders-own", func(s inbound.ExternalServer) error {
		if s.Settings["color"] != "red" {
			return errors.New("wrong color")
		}
		return nil
	}, func(s inbound.ExternalServer, lc C.InboundListenConfig, tunnel C.Tunnel, additions ...adapter.Addition) (inbound.ExternalListener, error) {
		got = s
		l, err := net.Listen("tcp", s.Listen)
		if err != nil {
			return nil, err
		}
		users, err := inbounduser.New(func(u C.InboundUser) (string, error) { return u.Secret, nil }, s.Users)
		return externalServer{l, users}, err
	})
	in, err := listener.ParseListener(mapping)
	require.NoError(t, err)
	addr := startRuntimeInbound(t, in)
	assert.NotZero(t, addr.Port())
	assert.Equal(t, []C.InboundUser{{Name: "alice", Secret: "a"}}, got.Users)

	require.NoError(t, listener.AddInboundUser("own", C.InboundUser{Name: "bob", Secret: "b"}))
	users, err := listener.InboundUsers("own")
	require.NoError(t, err)
	assert.ElementsMatch(t, []string{"alice", "bob"}, names(users))

	mapping["settings"] = map[string]any{"color": "blue"}
	_, err = listener.ParseListener(mapping)
	assert.ErrorContains(t, err, "wrong color")
}
