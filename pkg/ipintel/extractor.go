package ipintel

import (
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"
)

// Extractor trusts forwarding headers only when the immediate peer is in TrustedProxies.
type Extractor struct{ TrustedProxies []netip.Prefix }

func (e Extractor) ClientIP(r *http.Request) (netip.Addr, error) {
	peer, err := remoteAddr(r.RemoteAddr)
	if err != nil {
		return netip.Addr{}, fmt.Errorf("invalid remote address: %w", err)
	}
	if !inPrefixes(peer, e.TrustedProxies) {
		return peer, nil
	}
	// CDN asserted single-address headers are considered only when sent by a trusted peer.
	for _, h := range []string{"CF-Connecting-IP", "Ar-Real-Ip"} {
		if v := strings.TrimSpace(r.Header.Get(h)); v != "" {
			if ip, x := netip.ParseAddr(v); x == nil {
				return ip.Unmap(), nil
			}
		}
	}
	// Walk XFF from the trusted edge inward. The first untrusted hop is the client.
	values := strings.Split(r.Header.Get("X-Forwarded-For"), ",")
	chain := make([]netip.Addr, 0, len(values)+1)
	for _, v := range values {
		ip, x := netip.ParseAddr(strings.TrimSpace(v))
		if x != nil {
			return netip.Addr{}, fmt.Errorf("invalid X-Forwarded-For address %q", v)
		}
		chain = append(chain, ip.Unmap())
	}
	chain = append(chain, peer)
	for i := len(chain) - 1; i >= 0; i-- {
		if !inPrefixes(chain[i], e.TrustedProxies) {
			return chain[i], nil
		}
	}
	return chain[0], nil
}
func remoteAddr(v string) (netip.Addr, error) {
	if h, _, err := net.SplitHostPort(v); err == nil {
		return netip.ParseAddr(h)
	}
	return netip.ParseAddr(v)
}
func inPrefixes(ip netip.Addr, ps []netip.Prefix) bool {
	for _, p := range ps {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}
