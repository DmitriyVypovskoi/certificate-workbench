#!/bin/sh
set -eu
task_root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$task_root"
mkdir -p build/go-cache build/tmp
export GOCACHE="${GOCACHE:-$task_root/build/go-cache}"
export GOTMPDIR="${GOTMPDIR:-$task_root/build/tmp}"
export GOPROXY=off GOTOOLCHAIN=local
export WORKBENCH_HELPER="$task_root/build/openssl-helper"
go test -race ./... -count=1 "$@"
go vet ./...
