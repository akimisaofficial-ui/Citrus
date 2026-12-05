package reality

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"

	"github.com/metacubex/mihomo/component/publicaddr"
	"github.com/metacubex/mihomo/component/resolver"
)

var errNoPublicDest = errors.New("no public address")

// checkPublicDest refuses, when the config is loaded, a dest that public-dest
// can never let through: the server dials dest for every connection, its own
// clients included, so such a listener would accept nobody. A name is judged
// when it is dialed, see resolvePublicDest.
func checkPublicDest(dest string) error {
	host, _, err := net.SplitHostPort(dest)
	if err != nil {
		return fmt.Errorf("dest %q is not host:port: %w", dest, err)
	}
	if addr, err := netip.ParseAddr(host); err == nil {
		if !publicaddr.IsPublicIP(addr) {
			return fmt.Errorf("dest %s is not a public address", addr)
		}
		return nil
	}
	if isLocalhost(host) {
		return fmt.Errorf("dest %s is this host", host)
	}
	return nil
}

// isLocalhost reports the names that always mean loopback (RFC 6761).
func isLocalhost(host string) bool {
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	return host == "localhost" || strings.HasSuffix(host, ".localhost")
}

// resolvePublicDest turns dest into the address to dial under public-dest: the
// first public address of its host, IPv4 before IPv6. Loopback, private,
// link-local, CGNAT, multicast, unspecified and other non-public addresses
// (see publicaddr.IsPublicIP) are dropped. The address is returned instead of
// the name, so that no second lookup stands between the check and the dial.
func (c Config) resolvePublicDest(ctx context.Context, dest string) (string, error) {
	host, port, err := net.SplitHostPort(dest)
	if err != nil {
		return "", err
	}
	addrs, err := c.lookupDest(ctx, host)
	if err != nil {
		return "", err
	}
	public := make([]netip.Addr, 0, len(addrs))
	for _, addr := range addrs {
		if publicaddr.IsPublicIP(addr) {
			public = append(public, addr.Unmap().WithZone(""))
		}
	}
	if len(public) == 0 {
		return "", fmt.Errorf("%w among %v", errNoPublicDest, addrs)
	}
	if ipv4s, _ := resolver.SortationAddr(public); len(ipv4s) > 0 {
		return net.JoinHostPort(ipv4s[0].String(), port), nil
	}
	return net.JoinHostPort(public[0].String(), port), nil
}

func (c Config) lookupDest(ctx context.Context, host string) ([]netip.Addr, error) {
	if addr, err := netip.ParseAddr(host); err == nil {
		return []netip.Addr{addr}, nil
	}
	lookupIP := c.lookupIP
	if lookupIP == nil {
		lookupIP = resolver.LookupIP
	}
	ctx, cancel := context.WithTimeout(ctx, resolver.DefaultDNSTimeout)
	defer cancel()
	addrs, err := lookupIP(ctx, host)
	if err != nil {
		return nil, err
	}
	if len(addrs) == 0 {
		return nil, fmt.Errorf("%w: %s", resolver.ErrIPNotFound, host)
	}
	return addrs, nil
}
