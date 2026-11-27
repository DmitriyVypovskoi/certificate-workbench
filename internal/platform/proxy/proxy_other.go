//go:build (!darwin && !windows) || (darwin && !cgo)

package proxy

import (
	"certificateworkbench/internal/network"
	"context"
	"errors"
	"net/url"
)

func Resolve(context.Context, *url.URL) (network.Route, error) {
	return network.Route{}, errors.New("system proxy adapter is unavailable in this build; no direct fallback")
}
