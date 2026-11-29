#!/bin/sh
set -eu

# Run from the repository root, whether called by cron or manually.
ROOT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT_DIR"

export IPINTEL_OUTPUT="${IPINTEL_OUTPUT:-$ROOT_DIR/data/datacenters.json}"
go run ./cmd/worker
