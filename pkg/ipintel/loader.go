package ipintel

import (
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"os"
	"sync/atomic"

	"github.com/yl2chen/cidranger"
)

// Range describes a network and its source provider.
type Range struct {
	CIDR         string `json:"cidr"`
	ProviderName string `json:"provider_name"`
	ASN          int    `json:"asn"`
}
type database struct {
	ranger cidranger.Ranger
	ranges []Range
}

// Loader supports lock-free reads and atomic database replacement.
type Loader struct{ current atomic.Pointer[database] }

func NewLoader(path string) (*Loader, error) {
	l := &Loader{}
	if err := l.Reload(path); err != nil {
		return nil, err
	}
	return l, nil
}
func (l *Loader) Reload(path string) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read datacenter database: %w", err)
	}
	var rs []Range
	if err = json.Unmarshal(b, &rs); err != nil {
		return fmt.Errorf("parse datacenter database: %w", err)
	}
	r := cidranger.NewPCTrieRanger()
	for _, item := range rs {
		p, e := netip.ParsePrefix(item.CIDR)
		if e != nil {
			return fmt.Errorf("invalid CIDR %q: %w", item.CIDR, e)
		}
		if e = rangerInsert(r, p, item); e != nil {
			return e
		}
	}
	l.current.Store(&database{ranger: r, ranges: rs})
	return nil
}
func rangerInsert(r cidranger.Ranger, p netip.Prefix, item Range) error {
	ipnet := prefixToIPNet(p)
	if ipnet == nil {
		return fmt.Errorf("unsupported CIDR %q", p)
	}
	return r.Insert(cidranger.NewBasicRangerEntry(*ipnet))
}
func prefixToIPNet(p netip.Prefix) *net.IPNet {
	a := p.Addr()
	bits := p.Bits()
	if a.Is4() {
		b := a.As4()
		return &net.IPNet{IP: net.IP(b[:]), Mask: net.CIDRMask(bits, 32)}
	}
	if a.Is6() {
		b := a.As16()
		return &net.IPNet{IP: net.IP(b[:]), Mask: net.CIDRMask(bits, 128)}
	}
	return nil
}

// Lookup returns the most specific matching metadata. cidranger entries contain only the prefix,
// so metadata is resolved among the (usually small) matching ranges.
func (l *Loader) Lookup(ip netip.Addr) (Range, bool) {
	d := l.current.Load()
	if d == nil {
		return Range{}, false
	}
	n := net.IP(ip.AsSlice())
	hits, err := d.ranger.ContainingNetworks(n)
	if err != nil || len(hits) == 0 {
		return Range{}, false
	}
	best := -1
	var found Range
	for _, x := range d.ranges {
		p, e := netip.ParsePrefix(x.CIDR)
		if e == nil && p.Contains(ip) && p.Bits() > best {
			best = p.Bits()
			found = x
		}
	}
	return found, best >= 0
}
