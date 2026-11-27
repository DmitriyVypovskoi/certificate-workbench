package tlsprobe

import (
	"context"
	"errors"
	"net"
	"testing"
)

func TestIndependentConnectionNames(t *testing.T) {
	o := Defaults()
	o.Host = "portal.example.test"
	o.EnableIPOverride = true
	o.IPOverride = "192.0.2.25"
	o.SNIMode = SNICustom
	o.ServerName = "other.example.test"
	p, err := NewPlan(o)
	if err != nil {
		t.Fatal(err)
	}
	if p.Address() != "192.0.2.25:443" || p.ServerName() != "other.example.test" || p.Options().VerifyName != o.Host {
		t.Fatalf("conflated connection identities: %+v", p)
	}
	o.EnableIPOverride = false
	o.IPOverride = "stale invalid input"
	p, err = NewPlan(o)
	if err != nil {
		t.Fatal(err)
	}
	if p.Address() != "portal.example.test:443" || p.Options().IPOverride != "" {
		t.Fatal("disabled override affected plan")
	}
	o.SNIMode = SNIOff
	p, err = NewPlan(o)
	if err != nil || p.ServerName() != "" {
		t.Fatalf("disable SNI: %v", err)
	}
}

func TestIPv6AndSNI(t *testing.T) {
	o := Defaults()
	o.Host = "2001:db8::1"
	p, err := NewPlan(o)
	if err != nil {
		t.Fatal(err)
	}
	if p.Address() != "[2001:db8::1]:443" || p.ServerName() != "" {
		t.Fatal("IP must not become SNI")
	}
	o.Host = "example.test"
	o.EnableIPOverride = true
	o.IPOverride = "2001:db8::1"
	p, err = NewPlan(o)
	if err != nil || p.ServerName() != o.Host {
		t.Fatalf("IP override changed auto SNI: %v", err)
	}
}

func TestPlansOwnTheirOptions(t *testing.T) {
	o := Defaults()
	o.Host = "example.test"
	o.ALPN = []string{"h2"}
	p, err := NewPlan(o)
	if err != nil {
		t.Fatal(err)
	}
	o.ALPN[0] = "http/1.1"
	x := p.Options()
	x.ALPN[0] = "mutated"
	if p.Options().ALPN[0] != "h2" {
		t.Fatal("mutable plan")
	}
	q, err := NewPlan(o)
	if err != nil {
		t.Fatal(err)
	}
	if q.ID() == p.ID() {
		t.Fatal("approval identifier did not bind ALPN change")
	}
}

func TestRejectInvalidPlans(t *testing.T) {
	for _, host := range []string{"", "https://example.test", "x.test/path", "x.test:443", "user@x.test", "-x.test", "*.x.test", "x..test", "x.test\n", "x.test;touch", "fe80::1%en0"} {
		t.Run(host, func(t *testing.T) {
			o := Defaults()
			o.Host = host
			if _, err := NewPlan(o); err == nil {
				t.Fatal("invalid host accepted")
			}
		})
	}
	for _, mutate := range []func(*Options){
		func(o *Options) { o.Port = 65536 },
		func(o *Options) { o.SNIMode = "unexpected" },
		func(o *Options) { o.SNIMode = SNICustom; o.ServerName = "192.0.2.1" },
		func(o *Options) { o.EnableIPOverride = true; o.IPOverride = "example.test" },
		func(o *Options) { o.ALPN = []string{"h2", "h2"} },
		func(o *Options) { o.TLSVersion = "1.0" },
		func(o *Options) { o.TotalTimeout = 0 },
	} {
		o := Defaults()
		o.Host = "example.test"
		mutate(&o)
		if _, err := NewPlan(o); err == nil {
			t.Fatalf("invalid options accepted: %+v", o)
		}
	}
}

type connectorFunc func(context.Context, Plan) (net.Conn, error)

func (f connectorFunc) Connect(c context.Context, p Plan) (net.Conn, error) { return f(c, p) }

type engineFunc func(context.Context, net.Conn, Plan) (Result, error)

func (f engineFunc) Probe(c context.Context, n net.Conn, p Plan) (Result, error) { return f(c, n, p) }

func TestApprovalPrecedesEveryConnection(t *testing.T) {
	o := Defaults()
	o.Host = "example.test"
	p, _ := NewPlan(o)
	connections, approvals := 0, 0
	allow := false
	want := errors.New("test transport stops here")
	s, err := NewService(connectorFunc(func(context.Context, Plan) (net.Conn, error) { connections++; return nil, want }), engineFunc(func(context.Context, net.Conn, Plan) (Result, error) {
		t.Fatal("engine must not run")
		return Result{}, nil
	}), func(context.Context, Plan) (bool, error) { approvals++; return allow, nil })
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.Run(context.Background(), p)
	if !errors.Is(err, ErrDeclined) || connections != 0 {
		t.Fatal("declined plan connected")
	}
	allow = true
	for range 2 {
		if _, err = s.Run(context.Background(), p); !errors.Is(err, want) {
			t.Fatal(err)
		}
	}
	if approvals != 3 || connections != 2 {
		t.Fatalf("approval reused: %d / %d", approvals, connections)
	}
}

func TestCancellationDuringApprovalCannotConnect(t *testing.T) {
	o := Defaults()
	o.Host = "example.test"
	p, _ := NewPlan(o)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s, _ := NewService(connectorFunc(func(context.Context, Plan) (net.Conn, error) { t.Fatal("cancelled plan connected"); return nil, nil }), engineFunc(func(context.Context, net.Conn, Plan) (Result, error) { return Result{}, nil }), func(context.Context, Plan) (bool, error) { cancel(); return true, nil })
	if _, err := s.Run(ctx, p); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}
