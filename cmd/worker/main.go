package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/example/ipintel/pkg/ipintel"
)

type sourceASN struct {
	ASN  int
	Name string
}

var providers = []sourceASN{{51074, "ParsPack"}, {205585, "ArvanCloud"}, {25184, "Afranet"}, {49666, "HostIran"}, {58224, "IranServer"}, {43754, "Asiatech-DC"}, {16322, "ParsOnline-IDC"}, {202468, "Shatel-Cloud"}, {39501, "Fanava"}, {44244, "Tebyan"}, {42337, "Respina"}, {50530, "MobinHost"}, {206065, "Server.ir"}, {58091, "HiWeb-DC"}}

func main() {
	out := os.Getenv("IPINTEL_OUTPUT")
	if out == "" {
		out = "data/datacenters.json"
	}
	client := &http.Client{Timeout: 20 * time.Second}
	rs := map[string]ipintel.Range{}
	var failures []string
	for _, p := range providers {
		u := fmt.Sprintf("https://raw.githubusercontent.com/ipverse/as-ip-blocks/master/as/%d/ipv4-aggregated.txt", p.ASN)
		if err := fetchCIDRs(context.Background(), client, u, p.Name, p.ASN, rs); err != nil {
			fmt.Fprintln(os.Stderr, err)
			failures = append(failures, err.Error())
		}
	}
	if url := os.Getenv("FOREIGN_CIDR_URL"); url != "" {
		if err := fetchCIDRs(context.Background(), client, url, "Foreign Datacenter", 0, rs); err != nil {
			fmt.Fprintln(os.Stderr, err)
		}
	} else {
		fmt.Fprintln(os.Stderr, "FOREIGN_CIDR_URL unset; skipping optional foreign range source")
	}
	if len(failures) > 0 {
		fmt.Fprintf(os.Stderr, "warning: %d source(s) failed; publishing available ranges\n", len(failures))
	}
	if len(rs) == 0 {
		fmt.Fprintln(os.Stderr, "no CIDR ranges were downloaded; refusing to write an empty database")
		os.Exit(1)
	}
	if err := writeJSON(out, rs); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
func fetchCIDRs(ctx context.Context, c *http.Client, url, name string, asn int, out map[string]ipintel.Range) error {
	req, e := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if e != nil {
		return e
	}
	resp, e := c.Do(req)
	if e != nil {
		return fmt.Errorf("fetch %s: %w", url, e)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("fetch %s: HTTP %s", url, resp.Status)
	}
	b, e := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	if e != nil {
		return e
	}
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(strings.SplitN(line, "#", 2)[0])
		p, e := netip.ParsePrefix(line)
		if e != nil || !p.Addr().Is4() {
			continue
		}
		p = p.Masked()
		if privateOrReserved(p.Addr()) {
			continue
		}
		k := p.String()
		if _, ok := out[k]; !ok {
			out[k] = ipintel.Range{CIDR: k, ProviderName: name, ASN: asn}
		}
	}
	return nil
}
func privateOrReserved(a netip.Addr) bool {
	return !a.IsGlobalUnicast() || a.IsPrivate() || a.IsLoopback() || a.IsLinkLocalUnicast()
}
func writeJSON(path string, rs map[string]ipintel.Range) error {
	items := make([]ipintel.Range, 0, len(rs))
	for _, r := range rs {
		items = append(items, r)
	}
	b, e := json.MarshalIndent(items, "", "  ")
	if e != nil {
		return e
	}
	if e = os.MkdirAll(filepath.Dir(path), 0755); e != nil {
		return e
	}
	tmp := path + ".tmp"
	if e = os.WriteFile(tmp, append(b, '\n'), 0644); e != nil {
		return e
	}
	return os.Rename(tmp, path)
}
