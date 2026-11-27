package tlsprobe

import (
	"context"
	"errors"
	"net"
	"time"
)

var ErrDeclined = errors.New("connection not approved")

type Result struct {
	PlanID                 string
	CapturedAt             time.Time
	Status                 string
	LocalHandshakeComplete bool
	CertificatesDER        [][]byte
	TLSVersion             string
	Cipher                 string
	ALPN                   string
	StapledOCSP            []byte
	EngineVersion          string
	TrustStatus            string
	NameStatus             string
	RevocationStatus       string
	Diagnostic             string
}

// Connector will be implemented by Network Broker. It owns address/proxy
// policy; an Engine receives only an already-authorized byte stream.
type Connector interface {
	Connect(context.Context, Plan) (net.Conn, error)
}
type Engine interface {
	Probe(context.Context, net.Conn, Plan) (Result, error)
}
type Approval func(context.Context, Plan) (bool, error)

type Service struct {
	connector Connector
	engine    Engine
	approve   Approval
}

func NewService(c Connector, e Engine, a Approval) (*Service, error) {
	if c == nil || e == nil || a == nil {
		return nil, errors.New("connector, engine and approval policy are required")
	}
	return &Service{connector: c, engine: e, approve: a}, nil
}

func (s *Service) Run(ctx context.Context, p Plan) (Result, error) {
	r := Result{PlanID: p.ID(), Status: "not-checked", TrustStatus: "not-performed", NameStatus: "not-performed", RevocationStatus: "not-performed"}
	if p.ID() == "" {
		return r, errors.New("invalid plan")
	}
	if err := ctx.Err(); err != nil {
		return r, err
	}
	// User deliberation does not consume the connection time budget.
	yes, err := s.approve(ctx, p)
	if err != nil {
		return r, err
	}
	if err := ctx.Err(); err != nil {
		return r, err
	}
	if !yes {
		return r, ErrDeclined
	}
	o := p.Options()
	ctx, cancel := context.WithTimeout(ctx, o.TotalTimeout)
	defer cancel()
	connectCtx, stop := context.WithTimeout(ctx, o.ConnectTimeout)
	conn, err := s.connector.Connect(connectCtx, p)
	stop()
	if err != nil {
		r.Status = "failed"
		return r, err
	}
	defer conn.Close()
	handshakeCtx, stopHandshake := context.WithTimeout(ctx, o.HandshakeTimeout)
	defer stopHandshake()
	return s.engine.Probe(handshakeCtx, conn, p)
}
