package ddns

import (
	"context"
	"errors"
)

// ErrAuthRejected indicates the DDNS provider rejected the token (e.g. DuckDNS "KO").
var ErrAuthRejected = errors.New("ddns authentication rejected")

// UpdateRequest holds parameters sent to a DDNS provider.
type UpdateRequest struct {
	Domains []string
	Token   string
	IPv4    string
	IPv6    string
}

// UpdateResult summarizes the provider's response.
type UpdateResult struct {
	Changed bool
	Summary string
}

// Provider updates DNS records at a dynamic DNS service.
type Provider interface {
	Name() string
	Update(ctx context.Context, req UpdateRequest) (UpdateResult, error)
}
