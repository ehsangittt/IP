package main

import (
	"log"
	"net/http"
	"net/netip"
	"os"
	"strings"
	"time"

	"github.com/example/ipintel/pkg/ipintel"
	"github.com/redis/go-redis/v9"
)

func main() {
	dbPath := env("IPINTEL_DB", "data/datacenters.json")
	db, err := ipintel.NewLoader(dbPath)
	if err != nil {
		log.Fatalf("load database: %v", err)
	}
	client := redis.NewClient(&redis.Options{Addr: env("REDIS_ADDR", "127.0.0.1:6379"), Password: os.Getenv("REDIS_PASSWORD")})
	behavior := ipintel.NewBehavior(client, ipintel.BehaviorConfig{})
	scorer := &ipintel.Scorer{Database: db, Behavior: behavior}
	extractor := ipintel.Extractor{TrustedProxies: parsePrefixes(os.Getenv("TRUSTED_PROXIES"))}
	api := ipintel.API{Scorer: scorer, Extractor: extractor}
	mux := http.NewServeMux()
	mux.Handle("/", api)
	srv := &http.Server{Addr: env("HTTP_ADDR", ":8080"), Handler: mux, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 10 * time.Second, IdleTimeout: 60 * time.Second}
	log.Printf("IP intelligence API listening on %s", srv.Addr)
	log.Fatal(srv.ListenAndServe())
}
func env(k, d string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return d
}
func parsePrefixes(raw string) []netip.Prefix {
	var out []netip.Prefix
	for _, s := range strings.Split(raw, ",") {
		s = strings.TrimSpace(s)
		if s == "" {
			continue
		}
		p, e := netip.ParsePrefix(s)
		if e != nil {
			log.Fatalf("invalid TRUSTED_PROXIES prefix %q: %v", s, e)
		}
		out = append(out, p.Masked())
	}
	return out
}
