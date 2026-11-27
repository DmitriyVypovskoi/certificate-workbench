package main

import (
	"bytes"
	"certificateworkbench/internal/chains"
	"certificateworkbench/internal/platform/trust"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

type ChainCert struct {
	ID      string `json:"id"`
	Subject string `json:"subject"`
	Issuer  string `json:"issuer"`
	PEM     string `json:"pem"`
	Origin  string `json:"origin"`
}
type SystemTrustView struct {
	Status       string      `json:"status"`
	Detail       string      `json:"detail"`
	Revision     string      `json:"revision"`
	Certificates []ChainCert `json:"certificates"`
	Anchors      []string    `json:"anchors"`
	Excluded     []string    `json:"excluded"`
	Unsupported  []string    `json:"unsupported"`
}
type ChainConfig struct {
	Entries      []ChainCert    `json:"entries,omitempty"`
	Version      int            `json:"version"`
	Certificates []string       `json:"certificates"`
	Path         []string       `json:"path"`
	Anchors      []string       `json:"anchors"`
	Excluded     []string       `json:"excluded"`
	UseSystem    bool           `json:"useSystem"`
	Purpose      chains.Purpose `json:"purpose"`
	Name         string         `json:"name"`
	At           string         `json:"at"`
}
type ChainCheck struct {
	PathStatus       string `json:"pathStatus"`
	NameStatus       string `json:"nameStatus"`
	PurposeStatus    string `json:"purposeStatus"`
	RevocationStatus string `json:"revocationStatus"`
	Reason           string `json:"reason"`
	Depth            int    `json:"depth"`
	SelectionID      string `json:"selectionID"`
	ProfileRevision  string `json:"profileRevision"`
	CheckedAt        string `json:"checkedAt"`
	Policy           string `json:"policy"`
	Mode             string `json:"mode"`
}

func (a *App) LoadSystemTrust() SystemTrustView {
	a.mu.Lock()
	defer a.mu.Unlock()
	v := SystemTrustView{Status: "unavailable", Certificates: []ChainCert{}, Anchors: []string{}, Excluded: []string{}, Unsupported: []string{}}
	a.systemTrust = nil
	exe, e := os.Executable()
	if e != nil {
		v.Detail = e.Error()
		return v
	}
	s, e := trust.ReadSystem(a.operationContext(), filepath.Dir(exe))
	if e != nil {
		v.Detail = e.Error()
		return v
	}
	seen := map[string]bool{}
	appendPublic := func(der []byte, origin string) {
		id := chains.Fingerprint(der)
		if seen[id] {
			return
		}
		seen[id] = true
		if c, err := x509.ParseCertificate(der); err == nil {
			v.Certificates = append(v.Certificates, chainCert(c, origin))
		}
	}
	for _, entry := range s.Entries {
		appendPublic(entry.DER, "System snapshot")
	}
	for _, der := range s.Candidates {
		appendPublic(der, "Local certificate store")
	}
	d, e := s.Decisions()
	if e != nil {
		v.Detail = fmt.Sprintf("System trust snapshot is incomplete: %v (domain errors: %v; local certificate enumeration status: %d). Select a custom profile explicitly to validate.", e, s.DomainErrors, s.CandidateError)
		return v
	}
	a.systemTrust = &s
	v.Status = "available"
	v.Revision = s.Revision
	v.Detail = s.Source
	v.Excluded = append(v.Excluded, d.Excluded...)
	v.Unsupported = append(v.Unsupported, d.Unsupported...)
	for _, b := range d.Anchors {
		v.Anchors = append(v.Anchors, chains.Fingerprint(b))
	}
	if s.CandidateError != 0 {
		v.Detail += fmt.Sprintf("; local certificate enumeration unavailable (%d)", s.CandidateError)
	}
	return v
}
func chainCert(c *x509.Certificate, origin string) ChainCert {
	return ChainCert{chains.Fingerprint(c.Raw), c.Subject.String(), c.Issuer.String(), string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})), origin}
}
func (a *App) parseChain(in ChainConfig) (map[string]*x509.Certificate, chains.Profile, time.Time, error) {
	if in.Version != 1 || len(in.Certificates) > 512 || len(in.Path) > 32 || len(in.Anchors) > 512 || len(in.Excluded) > 4096 {
		return nil, chains.Profile{}, time.Time{}, errors.New("invalid profile version or certificate count")
	}
	pool := map[string]*x509.Certificate{}
	total := 0
	for _, text := range in.Certificates {
		total += len(text)
		if total > 3<<20 {
			return nil, chains.Profile{}, time.Time{}, errors.New("chain inputs exceed 3 MiB")
		}
		block, rest := pem.Decode([]byte(text))
		if !bytes.HasPrefix(bytes.TrimSpace([]byte(text)), []byte("-----BEGIN CERTIFICATE-----")) || block == nil || block.Type != "CERTIFICATE" || len(block.Headers) > 0 || len(bytes.TrimSpace(rest)) != 0 || bytes.Count([]byte(text), []byte("-----BEGIN")) != 1 {
			return nil, chains.Profile{}, time.Time{}, errors.New("profile certificates must be single PEM certificates")
		}
		c, e := x509.ParseCertificate(block.Bytes)
		if e != nil {
			return nil, chains.Profile{}, time.Time{}, e
		}
		pool[chains.Fingerprint(c.Raw)] = c
	}
	anchors := [][]byte{}
	excluded := append([]string{}, in.Excluded...)
	unsupported := []string{}
	revision := "custom"
	if in.UseSystem {
		if a.systemTrust == nil {
			return nil, chains.Profile{}, time.Time{}, errors.New("system trust is unavailable; refresh it or explicitly select a custom profile")
		}
		d, e := a.systemTrust.Decisions()
		if e != nil {
			return nil, chains.Profile{}, time.Time{}, e
		}
		anchors = append(anchors, d.Anchors...)
		excluded = append(excluded, d.Excluded...)
		unsupported = d.Unsupported
		revision = a.systemTrust.Revision
		for _, der := range a.systemTrust.Candidates {
			if c, e := x509.ParseCertificate(der); e == nil {
				pool[chains.Fingerprint(c.Raw)] = c
			}
		}
		for _, entry := range a.systemTrust.Entries {
			if c, e := x509.ParseCertificate(entry.DER); e == nil {
				pool[chains.Fingerprint(c.Raw)] = c
			}
		}
	}
	for _, id := range in.Anchors {
		c := pool[strings.ToLower(id)]
		if c == nil {
			return nil, chains.Profile{}, time.Time{}, errors.New("a custom anchor is missing")
		}
		anchors = append(anchors, c.Raw)
	}
	profile, e := chains.NewProfile(anchors, excluded)
	if e != nil {
		return nil, profile, time.Time{}, e
	}
	profile, e = profile.WithUnsupported(unsupported)
	if e != nil {
		return nil, profile, time.Time{}, e
	}
	profile = profile.WithSourceRevision(revision)
	at := time.Now().UTC()
	if in.At != "" {
		at, e = time.Parse(time.RFC3339, in.At)
		if e != nil {
			return nil, profile, at, errors.New("verification time must be an ISO UTC timestamp")
		}
	}
	if in.Purpose != chains.TLSServer && in.Purpose != chains.TLSClient && in.Purpose != chains.General {
		return nil, profile, at, errors.New("choose a validation purpose")
	}
	return pool, profile, at, nil
}
func (a *App) ValidateChain(in ChainConfig) (ChainCheck, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	r := ChainCheck{PathStatus: "not-performed", NameStatus: "not-performed", PurposeStatus: "not-performed", RevocationStatus: "not-performed", Depth: -1}
	pool, profile, at, e := a.parseChain(in)
	if e != nil {
		return r, e
	}
	path := [][]byte{}
	for _, id := range in.Path {
		c := pool[strings.ToLower(id)]
		if c == nil {
			return r, errors.New("a selected certificate is missing")
		}
		path = append(path, c.Raw)
	}
	selection, e := chains.NewSelection(path, profile, in.Purpose, in.Name, at)
	if e != nil {
		return r, e
	}
	engine, e := a.engine()
	if e != nil {
		return r, e
	}
	result, e := engine.VerifySelectedPath(a.operationContext(), selection)
	if e != nil {
		return r, e
	}
	if in.UseSystem && result.PathStatus == "pass" && len(path) > 0 {
		decisions, err := a.systemTrust.Decisions()
		if err != nil {
			return r, err
		}
		for _, anchor := range decisions.Anchors {
			if bytes.Equal(anchor, path[len(path)-1]) {
				if err := trust.VerifySystemPath(a.operationContext(), path, in.Purpose, in.Name, at); err != nil {
					result.PathStatus = "unknown"
					result.Reason = err.Error()
				}
				break
			}
		}
	}
	mode := "Custom trust profile"
	if in.UseSystem {
		mode = "System snapshot + local additions/exclusions (conservative)"
	}
	r = ChainCheck{result.PathStatus, result.NameStatus, result.PurposeStatus, result.RevocationStatus, result.Reason, result.ErrorDepth, result.SelectionID, result.ProfileRevision, result.CheckedAt.Format(time.RFC3339), result.ValidationPolicy, mode}
	a.record("chain-validated", r.PathStatus+" · "+selection.ID())
	return r, nil
}

type Candidate struct {
	Path     []string `json:"path"`
	Complete bool     `json:"complete"`
}

func (a *App) BuildChainCandidates(in ChainConfig, leaf string) ([]Candidate, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if in.UseSystem && a.systemTrust == nil {
		in.UseSystem = false
	}
	pool, profile, at, e := a.parseChain(in)
	if e != nil {
		return nil, e
	}
	leaf = strings.ToLower(leaf)
	if pool[leaf] == nil {
		return nil, errors.New("select a leaf certificate")
	}
	if len(pool) > 2048 {
		return nil, errors.New("candidate pool exceeds 2048 certificates")
	}
	ids := make([]string, 0, len(pool))
	for id := range pool {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	out := []Candidate{}
	steps := 0
	deadline := time.Now().Add(5 * time.Second)
	var walk func([]string)
	walk = func(path []string) {
		if len(out) >= 32 || steps >= 50000 || time.Now().After(deadline) {
			return
		}
		steps++
		last := path[len(path)-1]
		ders := [][]byte{}
		for _, id := range path {
			ders = append(ders, pool[id].Raw)
		}
		s, err := chains.NewSelection(ders, profile, in.Purpose, in.Name, at)
		complete := err == nil && s.TrustIssue() == ""
		if complete {
			out = append(out, Candidate{append([]string{}, path...), true})
			return
		}
		if len(path) >= 16 {
			out = append(out, Candidate{append([]string{}, path...), false})
			return
		}
		found := false
		child := pool[last]
		for _, id := range ids {
			steps++
			if steps >= 50000 || time.Now().After(deadline) {
				return
			}
			if id == last {
				continue
			}
			used := false
			for _, p := range path {
				if p == id {
					used = true
				}
			}
			if used {
				continue
			}
			issuer := pool[id]
			if k, ok := issuer.PublicKey.(*rsa.PublicKey); ok && k.N.BitLen() > 16384 {
				continue
			}
			if !bytes.Equal(child.RawIssuer, issuer.RawSubject) {
				continue
			}
			if child.CheckSignatureFrom(issuer) != nil {
				continue
			}
			found = true
			walk(append(append([]string{}, path...), id))
			if len(out) >= 32 || steps >= 50000 || time.Now().After(deadline) {
				return
			}
		}
		if !found {
			out = append(out, Candidate{append([]string{}, path...), false})
		}
	}
	walk([]string{leaf})
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Complete != out[j].Complete {
			return out[i].Complete
		}
		if out[i].Complete {
			return len(out[i].Path) < len(out[j].Path)
		}
		return len(out[i].Path) > len(out[j].Path)
	})
	if len(out) == 0 {
		out = append(out, Candidate{[]string{leaf}, false})
	}
	return out, nil
}
func (a *App) SaveChainConfig(kind, name string, in ChainConfig) (string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if kind != "chains" && kind != "trust-profiles" {
		return "", errors.New("invalid configuration kind")
	}
	if !strings.HasSuffix(name, ".json") {
		return "", errors.New("configuration filename must end in .json")
	}
	in.Entries = nil
	check := in
	check.UseSystem = false
	if _, _, _, e := a.parseChain(check); e != nil {
		return "", e
	}
	if kind == "trust-profiles" {
		in.Path = []string{}
	}
	b, e := json.MarshalIndent(in, "", "  ")
	if e != nil {
		return "", e
	}
	action, e := a.saveFiles(kind, []NamedData{{name, b}})
	if action == "saved" {
		a.record("configuration-saved", kind+"/"+name)
	}
	return action, e
}
func (a *App) ListChainConfigs(kind string) ([]string, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if kind != "chains" && kind != "trust-profiles" {
		return nil, errors.New("invalid configuration kind")
	}
	if a.store == nil {
		return []string{}, nil
	}
	area, e := a.store.Area(kind)
	if e != nil {
		return nil, e
	}
	defer area.Close()
	names, e := area.Names()
	if e != nil {
		return nil, e
	}
	out := []string{}
	for _, n := range names {
		if strings.HasSuffix(n, ".json") {
			out = append(out, n)
		}
	}
	sort.Strings(out)
	return out, nil
}
func (a *App) LoadChainConfig(kind, name string) (ChainConfig, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	var in ChainConfig
	if kind != "chains" && kind != "trust-profiles" {
		return in, errors.New("invalid configuration kind")
	}
	if a.store == nil {
		return in, errors.New("choose a workspace first")
	}
	area, e := a.store.Area(kind)
	if e != nil {
		return in, e
	}
	defer area.Close()
	b, e := area.Read(name)
	if e != nil {
		return in, e
	}
	d := json.NewDecoder(bytes.NewReader(b))
	d.DisallowUnknownFields()
	if e = d.Decode(&in); e != nil {
		return in, e
	}
	in.Entries = nil
	if d.Decode(new(any)) != io.EOF {
		return in, errors.New("trailing configuration data")
	}
	check := in
	check.UseSystem = false
	pool, _, _, e := a.parseChain(check)
	if e != nil {
		return in, e
	}
	in.Entries = []ChainCert{}
	ids := []string{}
	for id := range pool {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		in.Entries = append(in.Entries, chainCert(pool[id], "Saved "+name))
	}

	for _, ids := range []*[]string{&in.Path, &in.Anchors, &in.Excluded} {
		if *ids == nil {
			*ids = []string{}
		}
		for i, id := range *ids {
			(*ids)[i] = strings.ToLower(id)
		}
	}
	return in, nil
}
