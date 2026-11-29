package ipintel

import (
	"context"
	"fmt"
	"net/netip"
	"time"

	"github.com/redis/go-redis/v9"
)

type BehaviorConfig struct {
	Window             time.Duration
	IPRequestLimit     int64
	SubnetRequestLimit int64
	FailureLimit       int64
	RequestPenalty     float64
	FailurePenalty     float64
}
type Behavior struct {
	client redis.UniversalClient
	cfg    BehaviorConfig
}

func NewBehavior(client redis.UniversalClient, cfg BehaviorConfig) *Behavior {
	if cfg.Window <= 0 {
		cfg.Window = time.Minute
	}
	if cfg.IPRequestLimit <= 0 {
		cfg.IPRequestLimit = 30
	}
	if cfg.SubnetRequestLimit <= 0 {
		cfg.SubnetRequestLimit = 300
	}
	if cfg.FailureLimit <= 0 {
		cfg.FailureLimit = 5
	}
	if cfg.RequestPenalty <= 0 {
		cfg.RequestPenalty = .2
	}
	if cfg.FailurePenalty <= 0 {
		cfg.FailurePenalty = .4
	}
	return &Behavior{client: client, cfg: cfg}
}
func keys(ip netip.Addr) (string, string) {
	ip = ip.Unmap()
	bits := 24
	if ip.Is6() {
		bits = 48
	}
	return "ipintel:req:ip:" + ip.String(), "ipintel:req:subnet:" + netip.PrefixFrom(ip, bits).Masked().String()
}

// Observe increments both rolling-window velocity counters.
func (b *Behavior) Observe(ctx context.Context, ip netip.Addr) error {
	if b == nil || b.client == nil {
		return nil
	}
	a, s := keys(ip)
	p := b.client.Pipeline()
	p.Incr(ctx, a)
	p.Expire(ctx, a, b.cfg.Window)
	p.Incr(ctx, s)
	p.Expire(ctx, s, b.cfg.Window)
	_, err := p.Exec(ctx)
	return err
}

// RecordResult adds one failed attempt to IP and subnet counters. Solves do not add failures.
func (b *Behavior) RecordResult(ctx context.Context, rawIP string, solved bool) error {
	if b == nil || b.client == nil {
		return nil
	}
	ip, e := netip.ParseAddr(rawIP)
	if e != nil {
		return e
	}
	if solved {
		return nil
	}
	a, s := keys(ip)
	p := b.client.Pipeline()
	for _, k := range []string{a, s} {
		fk := "ipintel:fail:" + k
		p.Incr(ctx, fk)
		p.Expire(ctx, fk, b.cfg.Window)
	}
	_, e = p.Exec(ctx)
	return e
}
func (b *Behavior) Penalty(ctx context.Context, ip netip.Addr) (float64, error) {
	if b == nil || b.client == nil {
		return 0, nil
	}
	a, s := keys(ip)
	vals, e := b.client.MGet(ctx, a, s, "ipintel:fail:"+a, "ipintel:fail:"+s).Result()
	if e != nil {
		return 0, fmt.Errorf("read behavior counters: %w", e)
	}
	penalty := float64(0)
	if count(vals[0]) >= b.cfg.IPRequestLimit || count(vals[1]) >= b.cfg.SubnetRequestLimit {
		penalty += b.cfg.RequestPenalty
	}
	if count(vals[2]) >= b.cfg.FailureLimit || count(vals[3]) >= b.cfg.FailureLimit {
		penalty += b.cfg.FailurePenalty
	}
	if penalty > 1 {
		penalty = 1
	}
	return penalty, nil
}
func count(v interface{}) int64 {
	switch n := v.(type) {
	case string:
		var x int64
		_, _ = fmt.Sscan(n, &x)
		return x
	case int64:
		return n
	}
	return 0
}
