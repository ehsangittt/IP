package ipintel

import (
	"context"
	"encoding/json"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCIDRLookup(t *testing.T) {
	p := filepath.Join(t.TempDir(), "datacenters.json")
	if e := os.WriteFile(p, []byte(`[{"cidr":"203.0.113.0/24","provider_name":"Example","asn":123}]`), 0600); e != nil {
		t.Fatal(e)
	}
	l, e := NewLoader(p)
	if e != nil {
		t.Fatal(e)
	}
	got, ok := l.Lookup(netip.MustParseAddr("203.0.113.7"))
	if !ok || got.ASN != 123 {
		t.Fatalf("lookup = %#v, %v", got, ok)
	}
}
func TestExtractorTrustBoundary(t *testing.T) {
	e := Extractor{TrustedProxies: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}}
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "198.51.100.10:444"
	r.Header.Set("CF-Connecting-IP", "1.2.3.4")
	ip, err := e.ClientIP(r)
	if err != nil || ip.String() != "198.51.100.10" {
		t.Fatalf("got %v, %v", ip, err)
	}
	r.RemoteAddr = "192.0.2.5:443"
	ip, err = e.ClientIP(r)
	if err != nil || ip.String() != "1.2.3.4" {
		t.Fatalf("got %v, %v", ip, err)
	}
}
func TestScoring(t *testing.T) {
	p := filepath.Join(t.TempDir(), "d.json")
	_ = os.WriteFile(p, []byte(`[{"cidr":"203.0.113.0/24","provider_name":"DC","asn":9}]`), 0600)
	l, e := NewLoader(p)
	if e != nil {
		t.Fatal(e)
	}
	s := Scorer{Database: l}
	r, e := s.Evaluate(context.Background(), netip.MustParseAddr("203.0.113.3"))
	if e != nil || r.FinalScore != .5 || r.RecommendedAction != "standard_challenge" {
		t.Fatalf("result=%+v err=%v", r, e)
	}
}

func TestAPIRequiresTransportIPAndScores(t *testing.T) {
	api := API{Scorer: &Scorer{}, Extractor: Extractor{}}
	req := httptest.NewRequest("POST", "/v1/score", strings.NewReader(`{}`))
	req.RemoteAddr = "198.51.100.7:4000"
	rec := httptest.NewRecorder()
	api.ServeHTTP(rec, req)
	if rec.Code != 200 {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	var got ScoreResult
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.IP != "198.51.100.7" || got.RecommendedAction != "allow_passive" {
		t.Fatalf("unexpected result: %+v", got)
	}
	forged := httptest.NewRequest("POST", "/v1/score", strings.NewReader(`{"ip":"203.0.113.9"}`))
	forged.RemoteAddr = "198.51.100.7:4000"
	rec = httptest.NewRecorder()
	api.ServeHTTP(rec, forged)
	if rec.Code != 200 {
		t.Fatalf("status=%d body=%s", rec.Code, rec.Body.String())
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.IP != "198.51.100.7" {
		t.Fatalf("trusted client supplied IP was accepted: %s", got.IP)
	}
}
