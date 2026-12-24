package inbound

import (
	"errors"
	"fmt"
	"strings"
	"sync"

	"github.com/metacubex/mihomo/adapter/inbound"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/log"
)

// A program that embeds the core may add listener types of its own (RegisterExternal):
// they go through the configuration, the users API and the reloads as the core's do.

// ExternalServer is what a listener of an embedder's type is started with.
type ExternalServer struct {
	Listen      string // one or more host:port, comma-separated
	Users       []C.InboundUser
	Certificate string
	PrivateKey  string
	Settings    map[string]any
}

// ExternalListener is a running listener of an embedder's type. For the users API it also
// has Users and ReplaceUsers, as the core's listeners do (inbounduser.Set).
type ExternalListener = C.MultiAddrListener

// ExternalStart opens a listener; ExternalServer is checked by its check first.
type ExternalStart func(server ExternalServer, lc C.InboundListenConfig, tunnel C.Tunnel, additions ...inbound.Addition) (ExternalListener, error)

type externalType struct {
	check func(ExternalServer) error
	start ExternalStart
}

var (
	externalMu    sync.RWMutex
	externalTypes = map[string]externalType{}
)

// RegisterExternal adds the listener type typ. check, which may be nil, looks at the
// settings as the configuration is parsed and opens nothing. Call it before any
// configuration is parsed.
func RegisterExternal(typ string, check func(ExternalServer) error, start ExternalStart) {
	externalMu.Lock()
	defer externalMu.Unlock()
	externalTypes[typ] = externalType{check, start}
}

// IsExternal says whether typ was registered.
func IsExternal(typ string) bool {
	externalMu.RLock()
	defer externalMu.RUnlock()
	_, ok := externalTypes[typ]
	return ok
}

type ExternalOption struct {
	BaseOption
	Type        string         `inbound:"type"`
	Users       AuthUsers      `inbound:"users,omitempty"`
	Certificate string         `inbound:"certificate,omitempty"`
	PrivateKey  string         `inbound:"private-key,omitempty"`
	Settings    map[string]any `inbound:"settings,omitempty"`
}

func (o ExternalOption) Equal(config C.InboundConfig) bool {
	return optionToString(o) == optionToString(config)
}

type External struct {
	*Base
	config *ExternalOption
	kind   externalType
	l      ExternalListener
}

func NewExternal(options *ExternalOption) (*External, error) {
	externalMu.RLock()
	kind, ok := externalTypes[options.Type]
	externalMu.RUnlock()
	if !ok {
		return nil, fmt.Errorf("unsupport proxy type: %s", options.Type)
	}
	base, err := newStreamBase(&options.BaseOption)
	if err != nil {
		return nil, err
	}
	e := &External{Base: base, config: options, kind: kind}
	if kind.check != nil {
		if err = kind.check(e.server()); err != nil {
			return nil, fmt.Errorf("%s: %w", options.Type, err)
		}
	}
	return e, nil
}

func (e *External) server() ExternalServer {
	return ExternalServer{Listen: e.RawAddress(), Users: authUsers(e.config.Users), Certificate: e.config.Certificate, PrivateKey: e.config.PrivateKey, Settings: e.config.Settings}
}

// Config implements constant.InboundListener
func (e *External) Config() C.InboundConfig {
	return e.config
}

// Address implements constant.InboundListener
func (e *External) Address() string {
	var addrList []string
	if e.l != nil {
		for _, addr := range e.l.AddrList() {
			addrList = append(addrList, addr.String())
		}
	}
	return strings.Join(addrList, ",")
}

// Listen implements constant.InboundListener
func (e *External) Listen(tunnel C.Tunnel) error {
	l, err := e.kind.start(e.server(), e.ListenConfig(), tunnel, e.Additions()...)
	if err != nil {
		return err
	}
	if l == nil {
		return errors.New(e.config.Type + ": no listener")
	}
	e.l = l
	log.Infoln("%s[%s] proxy listening at: %s", e.config.Type, e.Name(), e.Address())
	return nil
}

// Close implements constant.InboundListener
func (e *External) Close() error {
	if e.l == nil {
		return nil
	}
	return e.l.Close()
}

var _ C.InboundListener = (*External)(nil)

// Users implements constant.InboundUserUpdater
func (e *External) Users() []C.InboundUser {
	return listenerUsers(e.l, func() []C.InboundUser { return authUsers(e.config.Users) })
}

// SetUsers implements constant.InboundUserUpdater
func (e *External) SetUsers(users []C.InboundUser) error {
	return setListenerUsers(e.Name(), e.l, users)
}

// SameExceptUsers implements constant.InboundUserUpdater
func (e *External) SameExceptUsers(config C.InboundConfig) bool {
	return equalExceptUsers(e.config, config)
}

var _ C.InboundUserUpdater = (*External)(nil)

// InboundUsers implements constant.InboundUserLister
func (e *External) InboundUsers() []string { return userNames(e.Users()) }

var _ C.InboundUserLister = (*External)(nil)
