package ipintel

import (
	"context"
	"net/netip"
)

type ScoreResult struct {
	IP                string  `json:"ip"`
	Subnet            string  `json:"subnet"`
	IsDatacenter      bool    `json:"is_datacenter"`
	ProviderName      string  `json:"provider_name,omitempty"`
	ASN               int     `json:"asn,omitempty"`
	StaticScore       float64 `json:"static_score"`
	DynamicPenalty    float64 `json:"dynamic_penalty"`
	FinalScore        float64 `json:"final_score"`
	RecommendedAction string  `json:"recommended_action"`
}
type Scorer struct {
	Database *Loader
	Behavior *Behavior
}

func (s *Scorer) Evaluate(ctx context.Context, ip netip.Addr) (ScoreResult, error) {
	ip = ip.Unmap()
	subnetBits := 24
	if ip.Is6() {
		subnetBits = 48
	}
	r := ScoreResult{IP: ip.String(), Subnet: netip.PrefixFrom(ip, subnetBits).Masked().String(), StaticScore: 1}
	if s.Database != nil {
		if entry, ok := s.Database.Lookup(ip); ok {
			r.IsDatacenter = true
			r.ProviderName = entry.ProviderName
			r.ASN = entry.ASN
			r.StaticScore = .5
		}
	}
	if s.Behavior != nil {
		p, e := s.Behavior.Penalty(ctx, ip)
		if e != nil {
			return r, e
		}
		r.DynamicPenalty = p
	}
	r.FinalScore = clamp(r.StaticScore - r.DynamicPenalty)
	switch {
	case r.FinalScore >= .8:
		r.RecommendedAction = "allow_passive"
	case r.FinalScore >= .4:
		r.RecommendedAction = "standard_challenge"
	case r.FinalScore >= .15:
		r.RecommendedAction = "hard_challenge"
	default:
		r.RecommendedAction = "block"
	}
	return r, nil
}
func clamp(v float64) float64 {
	if v < 0 {
		return 0
	}
	if v > 1 {
		return 1
	}
	return v
}
