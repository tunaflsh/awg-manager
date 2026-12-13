package ddns

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const DefaultDuckDNSURL = "https://www.duckdns.org/update"

// DuckDNSProvider implements Provider for DuckDNS (https://www.duckdns.org).
type DuckDNSProvider struct {
	BaseURL    string
	HTTPClient *http.Client
}

// NewDuckDNSProvider returns a DuckDNSProvider with a 20s HTTP timeout.
func NewDuckDNSProvider() *DuckDNSProvider {
	return &DuckDNSProvider{
		BaseURL: DefaultDuckDNSURL,
		HTTPClient: &http.Client{
			Timeout: 20 * time.Second,
		},
	}
}

// Name returns "duckdns".
func (p *DuckDNSProvider) Name() string { return "duckdns" }

// Update performs a verbose DuckDNS HTTPS update without leaking the token into errors.
func (p *DuckDNSProvider) Update(ctx context.Context, req UpdateRequest) (UpdateResult, error) {
	base := p.BaseURL
	if base == "" {
		base = DefaultDuckDNSURL
	}
	client := p.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 20 * time.Second}
	}

	u, err := url.Parse(base)
	if err != nil {
		return UpdateResult{}, fmt.Errorf("invalid duckdns base URL: %w", err)
	}
	q := u.Query()
	q.Set("domains", strings.Join(req.Domains, ","))
	q.Set("token", req.Token)
	if req.IPv4 != "" {
		q.Set("ip", req.IPv4)
	}
	if req.IPv6 != "" {
		q.Set("ipv6", req.IPv6)
	}
	q.Set("verbose", "true")
	u.RawQuery = q.Encode()

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return UpdateResult{}, fmt.Errorf("create duckdns request: %w", sanitizeURLError(err))
	}
	httpReq.Header.Set("User-Agent", "awg-manager")

	resp, err := client.Do(httpReq)
	if err != nil {
		return UpdateResult{}, fmt.Errorf("duckdns request failed: %w", sanitizeURLError(err))
	}
	defer resp.Body.Close()

	bodyBytes, err := io.ReadAll(io.LimitReader(resp.Body, 4096))
	if err != nil {
		return UpdateResult{}, fmt.Errorf("read duckdns response: %w", err)
	}
	body := strings.TrimSpace(string(bodyBytes))
	summary := strings.Join(strings.Fields(body), " ")

	if resp.StatusCode != http.StatusOK {
		return UpdateResult{}, fmt.Errorf("duckdns HTTP %d: %s", resp.StatusCode, summary)
	}

	switch {
	case strings.HasPrefix(body, "OK"):
		return UpdateResult{
			Changed: strings.Contains(body, "UPDATED"),
			Summary: summary,
		}, nil
	case strings.HasPrefix(body, "KO"):
		return UpdateResult{}, fmt.Errorf("%w: %s", ErrAuthRejected, summary)
	default:
		return UpdateResult{}, fmt.Errorf("unexpected duckdns answer: %s", summary)
	}
}

// sanitizeURLError strips query parameters (notably the DuckDNS token) from *url.Error.
func sanitizeURLError(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		if parsed, parseErr := url.Parse(ue.URL); parseErr == nil {
			parsed.RawQuery = ""
			return &url.Error{Op: ue.Op, URL: parsed.String(), Err: ue.Err}
		}
		return &url.Error{Op: ue.Op, URL: "<redacted>", Err: ue.Err}
	}
	return err
}
