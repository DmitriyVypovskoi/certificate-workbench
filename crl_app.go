package main

import (
	"certificateworkbench/internal/network"
	"certificateworkbench/internal/revocation"
	"context"
	"fmt"
	"time"
)

// The job/workspace lock and immutable input snapshot are owned by RunNetwork.
// Newly discovered URLs go through the same approval, proxy and redirect policy.
func (a *App) runCRLNetwork(ctx context.Context, in NetworkInput, w networkWork, plans []network.Plan, client *network.Client, job string, out NetworkResult) (NetworkResult, error) {
	ctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	docs := []*revocation.CRLDocument{}
	total := 0
	entries := 0
	count := 0
	limitHit := false
	seen := map[string]bool{}
	deselected := map[string]bool{}
	for _, ep := range w.preview.Endpoints {
		deselected[ep.Plan.URL] = true
	}
	for _, p := range plans {
		seen[p.View().URL] = true
		delete(deselected, p.View().URL)
	}
	queue := plans
	for len(queue) > 0 && ctx.Err() == nil {
		wave := queue
		queue = nil
		type pendingCRL struct {
			plan  network.Plan
			index int
		}
		pending := []pendingCRL{}
		accept := func(data []byte, index int) bool {
			if total+len(data) > 64<<20 {
				limitHit = true
				out.Items[index].Status = "unknown"
				out.Items[index].Detail = "CRL collection exceeds 64 MiB"
				return false
			}
			d, e := revocation.AuthenticateCRL(data, w.issuer, w.candidates, time.Now().UTC())
			if e != nil {
				out.Items[index].Status = "unknown"
				out.Items[index].Detail = e.Error()
				return false
			}
			if entries+d.EntryCount() > 500000 {
				limitHit = true
				out.Items[index].Status = "unknown"
				out.Items[index].Detail = "CRL collection exceeds 500000 entries"
				return false
			}
			entries += d.EntryCount()
			total += len(data)
			docs = append(docs, d)
			v := d.Component()
			out.Items[index].Status = v.Status
			out.Items[index].Detail = v.Detail
			out.Items[index].Evidence = v
			urls, e := d.Downloads(w.issuer)
			if e != nil {
				out.Warnings = append(out.Warnings, e.Error())
			}
			for _, raw := range urls {
				p, e := network.NewPlan("crl", raw, "GET", "Additional CRL from signed Freshest CRL or delegated signer certificate. No certificate or private key is uploaded", nil)
				if e != nil {
					out.Warnings = append(out.Warnings, "Additional CRL address blocked: "+raw+" · "+e.Error())
					continue
				}
				url := p.View().URL
				if seen[url] {
					continue
				}
				seen[url] = true
				if deselected[url] {
					out.Warnings = append(out.Warnings, "Additional CRL was deselected in the preview: "+url)
					continue
				}
				if count+len(queue) >= 32 {
					limitHit = true
					out.Warnings = append(out.Warnings, "Additional CRL destination limit reached (32)")
					continue
				}
				queue = append(queue, p)
			}
			return true
		}
		for _, p := range wave {
			if count >= 32 {
				limitHit = true
				out.Warnings = append(out.Warnings, "CRL destination limit reached (32)")
				break
			}
			count++
			i := len(out.Items)
			out.Items = append(out.Items, NetworkItem{URL: p.View().URL, Status: "not-checked", Detail: "No request sent"})
			if !in.Refresh {
				records, e := a.cached("crl", cacheKey(p, w), job)
				if e != nil {
					out.Warnings = append(out.Warnings, "Cache read: "+e.Error())
				}
				for _, r := range records {
					now := time.Now().UTC()
					if r.FetchedAt.IsZero() || r.FetchedAt.After(now.Add(5*time.Minute)) || now.Sub(r.FetchedAt) > 24*time.Hour {
						continue
					}
					d, e := revocation.AuthenticateCRL(r.Data, w.issuer, w.candidates, now)
					if e != nil || !d.CacheUsable(w.cert, now) {
						continue
					}
					if accept(r.Data, i) {
						out.Items[i].FromCache = true
						out.Items[i].FinalURL = r.URL
						out.Items[i].FetchedAt = r.FetchedAt
						break
					}
				}
			}
			if !out.Items[i].FromCache {
				pending = append(pending, pendingCRL{p, i})
			}
		}
		views := []network.View{}
		for _, p := range pending {
			views = append(views, p.plan.View())
		}
		approved := false
		if len(views) > 0 {
			var e error
			approved, e = a.networkApproval(ctx, views)
			if e != nil {
				out.Warnings = append(out.Warnings, e.Error())
			}
		}
		for _, p := range pending {
			if !approved || ctx.Err() != nil {
				out.Items[p.index].Status = "not-checked"
				out.Items[p.index].Detail = "Request declined or cancelled"
				continue
			}
			first := true
			response, e := client.Fetch(ctx, p.plan, func(c context.Context, vs []network.View) (bool, error) {
				if first {
					first = false
					return true, c.Err()
				}
				return a.networkApproval(c, vs)
			})
			if e != nil {
				out.Items[p.index].Status = "unknown"
				out.Items[p.index].Detail = e.Error()
				continue
			}
			out.Items[p.index].FinalURL = response.URL
			out.Items[p.index].Route = response.Route
			out.Items[p.index].FetchedAt = response.FetchedAt
			if accept(response.Data, p.index) {
				if e := a.cachePut(ctx, "crl", cacheKey(p.plan, w), job, response); e != nil {
					out.Warnings = append(out.Warnings, "Cache write: "+e.Error())
				}
			}
		}
	}
	out.CheckedAt = time.Now().UTC()
	v := revocation.EvaluateCRLs(docs, w.cert, w.issuer, out.CheckedAt)
	if limitHit {
		v = revocation.Evidence{Status: "unknown", Detail: "CRL collection limit reached; incomplete collection cannot establish a combined verdict"}
	}
	if ctx.Err() != nil {
		v = revocation.Evidence{Status: "unknown", Detail: "CRL operation cancelled or timed out; no combined verdict"}
	}
	out.CRL = &v
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.netJob != job {
		return out, context.Canceled
	}
	a.record("network-crl", fmt.Sprintf("%s · %d destinations · combined status %s; trust is separate", out.CertificateID, len(out.Items), v.Status))
	out.State = a.snapshot()
	return out, nil
}
