// Command check evaluates a supplied IP against the local IP intelligence database.
// It is intended for operator diagnostics, not as a public HTTP endpoint.
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net/netip"
	"os"

	"github.com/example/ipintel/pkg/ipintel"
)

func main() {
	dbPath := flag.String("db", "data/datacenters.json", "path to datacenter database")
	ipText := flag.String("ip", "", "IP address to evaluate")
	flag.Parse()
	if *ipText == "" {
		fmt.Fprintln(os.Stderr, "usage: go run ./cmd/check -ip 185.131.168.10")
		os.Exit(2)
	}
	ip, err := netip.ParseAddr(*ipText)
	if err != nil {
		fmt.Fprintln(os.Stderr, "invalid IP:", err)
		os.Exit(2)
	}
	db, err := ipintel.NewLoader(*dbPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "load database:", err)
		os.Exit(1)
	}
	result, err := (&ipintel.Scorer{Database: db}).Evaluate(context.Background(), ip)
	if err != nil {
		fmt.Fprintln(os.Stderr, "score IP:", err)
		os.Exit(1)
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	if err = enc.Encode(result); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
