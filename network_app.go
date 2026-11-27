package main

import (
	"certificateworkbench/internal/certificates"
	"certificateworkbench/internal/network"
	"certificateworkbench/internal/platform/proxy"
	"certificateworkbench/internal/revocation"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"github.com/wailsapp/wails/v2/pkg/runtime"
	"golang.org/x/crypto/ocsp"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"
)

type NetworkInput struct {
	ChainCertificate string  `json:"chainCertificate,omitempty"`
	Certificate      CertRef `json:"certificate"`
	Issuer           CertRef `json:"issuer"`
	Kind             string  `json:"kind"`
	Method           string  `json:"method"`
	Selected         []int   `json:"selected"`
	Refresh          bool    `json:"refresh"`
}
type NetworkEndpoint struct {
	Index int          `json:"index"`
	URL   string       `json:"url"`
	Error string       `json:"error"`
	Plan  network.View `json:"plan"`
}
type NetworkPreview struct {
	Endpoints     []NetworkEndpoint `json:"endpoints"`
	Error         string            `json:"error"`
	IssuerOptions []CertRef         `json:"issuerOptions"`
}
type NetworkSettings struct {
	Ask     bool `json:"ask"`
	Running bool `json:"running"`
}
type NetworkItem struct {
	URL       string              `json:"url"`
	FinalURL  string              `json:"finalURL"`
	Status    string              `json:"status"`
	Detail    string              `json:"detail"`
	FromCache bool                `json:"fromCache"`
	Route     string              `json:"route"`
	FetchedAt time.Time           `json:"fetchedAt"`
	Evidence  revocation.Evidence `json:"evidence"`
	Added     int                 `json:"added"`
}
type NetworkResult struct {
	Kind          string               `json:"kind"`
	CertificateID string               `json:"certificateID"`
	IssuerID      string               `json:"issuerID"`
	CheckedAt     time.Time            `json:"checkedAt"`
	Items         []NetworkItem        `json:"items"`
	Warnings      []string             `json:"warnings"`
	State         State                `json:"state"`
	CRL           *revocation.Evidence `json:"crl,omitempty"`
}
type networkWork struct {
	cert, issuer *x509.Certificate
	candidates   []*x509.Certificate
	plans        map[int]network.Plan
	preview      NetworkPreview
}

func (a *App) networkWork(in NetworkInput) (networkWork, error) {
	w := networkWork{plans: map[int]network.Plan{}, preview: NetworkPreview{Endpoints: []NetworkEndpoint{}, IssuerOptions: []CertRef{}}}
	var der []byte
	var e error
	if in.ChainCertificate != "" {
		if in.Kind != "aia" || len(in.ChainCertificate) > 1<<20 {
			return w, errors.New("chain certificate is only supported for bounded AIA requests")
		}
		cs, err := certificates.Parse([]byte(in.ChainCertificate), time.Now().UTC())
		if err != nil || len(cs) != 1 {
			return w, errors.New("select one public chain certificate")
		}
		b, _ := pem.Decode([]byte(cs[0].PEM))
		der = b.Bytes
	} else {
		der, e = a.certificateDER(in.Certificate)
	}
	if e != nil {
		return w, e
	}
	w.cert, e = x509.ParseCertificate(der)
	if e != nil {
		return w, e
	}
	attempts := 0
	searchDeadline := time.Now().Add(2 * time.Second)
suggestions:
	for _, s := range a.sources {
		for i, c := range s.Certificates {
			if c.Subject != w.cert.Issuer.String() {
				continue
			}
			if attempts >= 64 || time.Now().After(searchDeadline) {
				break suggestions
			}
			attempts++
			b, _ := pem.Decode([]byte(c.PEM))
			if b == nil {
				continue
			}
			candidate, e := x509.ParseCertificate(b.Bytes)
			if e == nil && revocation.Issuer(w.cert, candidate) == nil {
				w.preview.IssuerOptions = append(w.preview.IssuerOptions, CertRef{s.ID, i})
			}
		}
	}
	var urls []string
	var body []byte
	method := "GET"
	description := "No certificate, CSR or private key is uploaded"
	switch in.Kind {
	case "aia":
		urls = w.cert.IssuingCertificateURL
	case "crl":
		urls, e = revocation.CRLURLs(w.cert)
		if e != nil {
			return w, e
		}
		for _, source := range a.sources {
			for _, c := range source.Certificates {
				b, _ := pem.Decode([]byte(c.PEM))
				if b == nil {
					continue
				}
				candidate, err := x509.ParseCertificate(b.Bytes)
				if err == nil {
					w.candidates = append(w.candidates, candidate)
				}
				if len(w.candidates) > 256 {
					return w, errors.New("CRL checking supports at most 256 imported signer candidates")
				}
			}
		}
	case "ocsp":
		urls = w.cert.OCSPServer
		method = in.Method
		if method != "GET" && method != "POST" {
			return w, errors.New("choose OCSP GET or POST")
		}
	default:
		return w, errors.New("unsupported network operation")
	}
	if len(urls) > 64 {
		return w, errors.New("certificate has more than 64 endpoints; input is not supported")
	}
	if in.Kind != "aia" {
		der, e = a.certificateDER(in.Issuer)
		if e == nil {
			w.issuer, e = x509.ParseCertificate(der)
		}
		if e == nil {
			e = revocation.Issuer(w.cert, w.issuer)
		}
		if e != nil {
			w.preview.Error = "Choose a matching issuer certificate: " + e.Error()
		} else if in.Kind == "ocsp" {
			body, e = ocsp.CreateRequest(w.cert, w.issuer, nil)
			if e != nil {
				w.preview.Error = e.Error()
			}
			description = fmt.Sprintf("OCSP CertID only: serial %s, issuer name/key hashes. No complete certificate or private key. %d DER bytes.", w.cert.SerialNumber.Text(16), len(body))
		}
	}
	for i, raw := range urls {
		ep := NetworkEndpoint{Index: i, URL: raw}
		endpoint := raw
		requestBody := body
		if in.Kind == "ocsp" && method == "GET" && len(body) > 0 {
			u, e := network.URL(raw)
			if e == nil {
				encoded := url.PathEscape(base64.StdEncoding.EncodeToString(body))
				u.RawPath = strings.TrimRight(u.EscapedPath(), "/") + "/" + encoded
				u.Path, _ = url.PathUnescape(u.RawPath)
				endpoint = u.String()
			}
			requestBody = nil
		}
		p, e := network.NewPlan(in.Kind, endpoint, method, description, requestBody)
		if e != nil {
			ep.Error = e.Error()
		} else {
			ep.Plan = p.View()
			w.plans[i] = p
		}
		w.preview.Endpoints = append(w.preview.Endpoints, ep)
	}
	return w, nil
}
func (a *App) PreviewNetwork(in NetworkInput) (NetworkPreview, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	w, e := a.networkWork(in)
	return w.preview, e
}
func (a *App) NetworkPreferences() NetworkSettings {
	a.mu.Lock()
	defer a.mu.Unlock()
	return NetworkSettings{!a.netDisabled, a.netJob != ""}
}
func (a *App) SetNetworkConfirmations(ask bool) (NetworkSettings, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.netJob != "" {
		return NetworkSettings{!a.netDisabled, true}, errors.New("finish or cancel the current operation first")
	}
	if !ask && !a.netDisabled {
		choice, e := a.ask(runtime.MessageDialogOptions{Title: "Network confirmations", Type: runtime.WarningDialog, Message: "Disable destination confirmations for this session? Explicit AIA/OCSP/CRL actions and TLS captures may contact certificate URLs or the selected TLS host, including corporate private addresses and redirects. TLS captures send a handshake with the selected SNI. Address checks remain enabled. Confirmations return at next launch.", Buttons: []string{"Disable for this session", "Keep asking"}, DefaultButton: "Keep asking", CancelButton: "Keep asking"})
		if e != nil {
			return NetworkSettings{true, false}, e
		}
		if choice != "Disable for this session" {
			return NetworkSettings{true, false}, nil
		}
	}
	a.netDisabled = !ask
	return NetworkSettings{!a.netDisabled, false}, nil
}
func (a *App) CancelNetwork() {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.netCancel != nil {
		a.netCancel()
	}
}
func (a *App) networkApproval(ctx context.Context, views []network.View) (bool, error) {
	if e := ctx.Err(); e != nil {
		return false, e
	}
	a.mu.Lock()
	disabled := a.netDisabled
	a.mu.Unlock()
	if disabled {
		return true, nil
	}
	lines := []string{"Send the following requests? Proxy selection and DNS happen only after approval. HTTPS validation stays enabled; no cookies, client keys or automatic server authentication. Private corporate destinations are allowed; loopback/link-local targets are blocked. With a proxy, the destination IP is not visible to this app."}
	for _, v := range views {
		lines = append(lines, fmt.Sprintf("%s · %s\n%s\nHost: %s · port %s\n%s\n%s\nBody: %d bytes · SHA-256 %s", strings.ToUpper(v.Purpose), v.Method, v.URL, v.Host, v.Port, v.Address, v.Data, v.BodyBytes, v.BodyHash))
	}
	choice, e := a.ask(runtime.MessageDialogOptions{Title: "Review network destinations", Type: runtime.QuestionDialog, Message: strings.Join(lines, "\n\n"), Buttons: []string{"Send requests", "Cancel"}, DefaultButton: "Cancel", CancelButton: "Cancel"})
	if e != nil {
		return false, e
	}
	if e = ctx.Err(); e != nil {
		return false, e
	}
	return choice == "Send requests", nil
}

type cacheRecord struct {
	Version   int       `json:"version"`
	Key       string    `json:"key"`
	URL       string    `json:"url"`
	FetchedAt time.Time `json:"fetchedAt"`
	Data      []byte    `json:"data"`
}

func hashData(data []byte) string { h := sha256.Sum256(data); return hex.EncodeToString(h[:]) }
func cacheKey(p network.Plan, w networkWork) string {
	s := p.View().ID + hashData(w.cert.Raw)
	if w.issuer != nil {
		s += hashData(w.issuer.Raw)
	}
	return hashData([]byte(s))
}
func (a *App) cached(kind, key, job string) ([]cacheRecord, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.netJob != job || a.store == nil {
		return nil, context.Canceled
	}
	area, e := a.store.Area("cache/" + kind)
	if e != nil {
		return nil, e
	}
	defer area.Close()
	names, e := area.Names()
	if e != nil {
		return nil, e
	}
	sort.Sort(sort.Reverse(sort.StringSlice(names)))
	records := []cacheRecord{}
	for _, name := range names {
		if !strings.HasPrefix(name, key+"-") || !strings.HasSuffix(name, ".json") {
			continue
		}
		b, e := area.Read(name)
		if e != nil {
			continue
		}
		var r cacheRecord
		if json.Unmarshal(b, &r) == nil && r.Version == 1 && r.Key == key && len(r.Data) > 0 {
			records = append(records, r)
			if len(records) >= 3 {
				break
			}
		}
	}
	sort.Slice(records, func(i, j int) bool { return records[i].FetchedAt.After(records[j].FetchedAt) })
	return records, nil
}
func (a *App) cachePut(ctx context.Context, kind, key, job string, response network.Response) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if e := ctx.Err(); e != nil {
		return e
	}
	if a.netJob != job || a.store == nil {
		return context.Canceled
	}
	area, e := a.store.Area("cache/" + kind)
	if e != nil {
		return e
	}
	defer area.Close()
	b, e := json.Marshal(cacheRecord{1, key, response.URL, response.FetchedAt, response.Data})
	if e != nil {
		return e
	}
	usage, e := area.Usage()
	if e != nil {
		return e
	}
	if usage+int64(len(b)) > 64<<20 {
		return errors.New("cache area exceeds 64 MiB; use Clear downloaded cache to free space")
	}
	plan, e := area.Prepare(key+"-"+time.Now().UTC().Format("20060102T150405.000000000")+"-"+token()+".json", b)
	if e != nil {
		return e
	}
	defer plan.Destroy()
	if plan.Exists() {
		return errors.New("unexpected cache filename collision; old entry preserved")
	}
	return area.Commit(plan)
}
func verifyNetwork(kind string, data []byte, w networkWork, now time.Time) (revocation.Evidence, []byte, int, error) {
	if kind == "ocsp" {
		v, e := revocation.OCSP(data, w.cert, w.issuer, now)
		return v, nil, 0, e
	}
	if kind == "crl" {
		v, e := revocation.CRL(data, w.cert, w.issuer, now)
		return v, nil, 0, e
	}
	cs, e := certificates.Parse(data, now)
	if e != nil {
		return revocation.Evidence{}, nil, 0, e
	}
	result := []byte{}
	seen := map[string]bool{}
	count := 0
	for _, c := range cs {
		b, _ := pem.Decode([]byte(c.PEM))
		if b == nil {
			continue
		}
		issuer, e := x509.ParseCertificate(b.Bytes)
		if e == nil && revocation.Issuer(w.cert, issuer) == nil && !seen[c.ID] {
			seen[c.ID] = true
			result = append(result, []byte(c.PEM)...)
			count++
		}
	}
	if count == 0 {
		return revocation.Evidence{}, nil, 0, errors.New("AIA response contains no certificate that verifies the selected certificate's issuer signature")
	}
	return revocation.Evidence{Status: "issuer-found", Detail: "Issuer signature relationship checked; no trust anchor was added", ExpiresAt: now.Add(24 * time.Hour)}, result, count, nil
}
func (a *App) RunNetwork(in NetworkInput) (NetworkResult, error) {
	a.mu.Lock()
	out := NetworkResult{Kind: in.Kind, Items: []NetworkItem{}, Warnings: []string{}, CheckedAt: time.Now().UTC()}
	if a.store == nil || a.netJob != "" {
		a.mu.Unlock()
		return out, errors.New("choose a workspace and finish any current network operation")
	}
	w, e := a.networkWork(in)
	if e != nil {
		a.mu.Unlock()
		return out, e
	}
	if w.preview.Error != "" {
		a.mu.Unlock()
		return out, errors.New(w.preview.Error)
	}
	if len(in.Selected) == 0 || len(in.Selected) > 16 {
		a.mu.Unlock()
		return out, errors.New("select between 1 and 16 destinations")
	}
	plans := []network.Plan{}
	seen := map[int]bool{}
	for _, index := range in.Selected {
		p, ok := w.plans[index]
		if !ok || seen[index] {
			a.mu.Unlock()
			return out, errors.New("invalid or duplicate destination selection")
		}
		seen[index] = true
		plans = append(plans, p)
	}
	ctx, cancel := context.WithCancel(a.operationContext())
	job := token()
	a.netJob = job
	a.netCancel = cancel
	client := a.netClient
	if client == nil {
		client = &network.Client{Proxy: proxy.Resolve}
	}
	out.CertificateID = hashData(w.cert.Raw)
	if w.issuer != nil {
		out.IssuerID = hashData(w.issuer.Raw)
	}
	a.mu.Unlock()
	defer func() {
		cancel()
		a.mu.Lock()
		if a.netJob == job {
			a.netJob = ""
			a.netCancel = nil
		}
		a.mu.Unlock()
	}()
	if in.Kind == "crl" {
		return a.runCRLNetwork(ctx, in, w, plans, client, job, out)
	}
	pending := []int{}
	cachedBodies := map[int][]byte{}
	out.Items = make([]NetworkItem, len(plans))
	for i, p := range plans {
		out.Items[i] = NetworkItem{URL: p.View().URL, Status: "not-checked", Detail: "No request sent"}
		if !in.Refresh {
			records, e := a.cached(in.Kind, cacheKey(p, w), job)
			if e != nil {
				out.Warnings = append(out.Warnings, "Cache read: "+e.Error())
			}
			for _, r := range records {
				if r.FetchedAt.IsZero() || r.FetchedAt.After(time.Now().Add(5*time.Minute)) || (in.Kind == "aia" && time.Since(r.FetchedAt) > 24*time.Hour) {
					continue
				}
				v, _, count, e := verifyNetwork(in.Kind, r.Data, w, time.Now().UTC())
				if e == nil {
					out.Items[i] = NetworkItem{URL: p.View().URL, FinalURL: r.URL, Status: v.Status, Detail: v.Detail, FromCache: true, FetchedAt: r.FetchedAt, Evidence: v, Added: count}
					if in.Kind == "aia" {
						cachedBodies[i] = r.Data
						out.Items[i].Evidence.ExpiresAt = r.FetchedAt.Add(24 * time.Hour)
					}
					break
				}
			}
		}
		if !out.Items[i].FromCache {
			pending = append(pending, i)
		}
	}
	views := []network.View{}
	for _, i := range pending {
		views = append(views, plans[i].View())
	}
	approved := false
	if len(views) > 0 {
		approved, e = a.networkApproval(ctx, views)
		if e != nil {
			out.Warnings = append(out.Warnings, e.Error())
		}
	}
	for _, i := range pending {
		if !approved || ctx.Err() != nil {
			out.Items[i].Detail = "Request declined or cancelled"
			continue
		}
		p := plans[i]
		first := true
		response, err := client.Fetch(ctx, p, func(c context.Context, vs []network.View) (bool, error) {
			if first {
				first = false
				return true, c.Err()
			}
			return a.networkApproval(c, vs)
		})
		if err != nil {
			out.Items[i].Status = "unknown"
			out.Items[i].Detail = err.Error()
			if errors.Is(err, context.Canceled) || errors.Is(err, network.ErrDeclined) {
				out.Items[i].Status = "not-checked"
			}
			continue
		}
		v, _, count, err := verifyNetwork(in.Kind, response.Data, w, time.Now().UTC())
		out.Items[i].FinalURL = response.URL
		out.Items[i].Route = response.Route
		out.Items[i].FetchedAt = response.FetchedAt
		if err != nil {
			out.Items[i].Status = "unknown"
			out.Items[i].Detail = err.Error()
			continue
		}
		out.Items[i].Status = v.Status
		out.Items[i].Detail = v.Detail
		out.Items[i].Evidence = v
		out.Items[i].Added = count
		if in.Kind == "aia" {
			cachedBodies[i] = response.Data
		}
		if e := a.cachePut(ctx, in.Kind, cacheKey(p, w), job, response); e != nil {
			out.Warnings = append(out.Warnings, "Cache write: "+e.Error())
		}
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.netJob != job {
		return out, context.Canceled
	}
	if in.Kind == "aia" && ctx.Err() == nil {
		combined := []byte{}
		for i := range plans {
			if b := cachedBodies[i]; b != nil {
				_, issuerPEM, _, e := verifyNetwork(in.Kind, b, w, time.Now().UTC())
				if e == nil {
					combined = append(combined, issuerPEM...)
				}
			}
		}
		if len(combined) > 0 {
			if e = a.add("aia-"+out.CertificateID[:12]+".pem", combined, false); e != nil {
				out.Warnings = append(out.Warnings, "Issuer import: "+e.Error())
			}
		}
	}
	out.CheckedAt = time.Now().UTC()
	for i := range out.Items {
		r := &out.Items[i]
		if (r.Status == "good" || r.Status == "revoked") && !r.Evidence.ExpiresAt.After(out.CheckedAt) {
			r.Status = "unknown"
			r.Detail = "Evidence expired during this operation; check again"
		}
	}
	a.record("network-"+in.Kind, fmt.Sprintf("%s · %d destinations; revocation does not establish trust", out.CertificateID, len(plans)))
	out.State = a.snapshot()
	return out, nil
}

func (a *App) ClearNetworkCache() (string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.store == nil || a.netJob != "" {
		return "", errors.New("choose a workspace and finish the current network operation first")
	}
	type deletion struct {
		kind, name string
		hash       [32]byte
	}
	files := []deletion{}
	var total int64
	pattern := regexp.MustCompile(`^[a-f0-9]{64}-[0-9]{8}T[0-9]{6}\.[0-9]{9}-[a-f0-9]{32}\.json$`)
	for _, kind := range []string{"aia", "ocsp", "crl"} {
		area, e := a.store.Area("cache/" + kind)
		if e != nil {
			return "", e
		}
		names, e := area.Names()
		if e != nil {
			area.Close()
			return "", e
		}
		for _, name := range names {
			if !pattern.MatchString(name) {
				continue
			}
			b, e := area.Read(name)
			if e != nil {
				area.Close()
				return "", e
			}
			files = append(files, deletion{kind, name, sha256.Sum256(b)})
			total += int64(len(b))
		}
		area.Close()
	}
	if len(files) == 0 {
		return "No Workbench response-cache files to remove.", nil
	}
	choice, e := a.ask(runtime.MessageDialogOptions{Title: "Clear downloaded cache", Type: runtime.WarningDialog, Message: fmt.Sprintf("Remove %d Workbench response-cache files (%.1f MiB) from this workspace's cache/aia, cache/ocsp and cache/crl folders? Future checks will need a new download and the usual network approval.\n\n%s", len(files), float64(total)/(1<<20), a.store.Path), Buttons: []string{"Clear cache", "Cancel"}, DefaultButton: "Cancel", CancelButton: "Cancel"})
	if e != nil {
		return "", e
	}
	if choice != "Clear cache" {
		return "Cache unchanged.", nil
	}
	removed := 0
	for _, file := range files {
		area, e := a.store.Area("cache/" + file.kind)
		if e == nil {
			e = area.RemoveCache(file.name, file.hash)
			area.Close()
		}
		if e != nil {
			return "", fmt.Errorf("removed %d cache files; stopped: %w", removed, e)
		}
		removed++
	}
	a.record("cache-cleared", fmt.Sprintf("%d downloaded response files", removed))
	return fmt.Sprintf("Removed %d cached response files.", removed), nil
}
