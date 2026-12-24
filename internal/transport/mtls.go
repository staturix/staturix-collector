package transport

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/staturix/staturix-collector/internal/config"
	"github.com/staturix/staturix-collector/internal/schema"
)

type Client struct {
	bearerToken string
	httpClient  *http.Client
	ingestURL   string
	configURL   string
	userAgent   string
}

// NewMTLSClient keeps the existing mTLS default. Synthetic staging demos may
// instead explicitly reference a bearer-token environment variable over HTTPS.
func NewMTLSClient(cfg config.MTLSConfig) (*Client, error) {
	ingest, err := url.Parse(cfg.IngestURL)
	if err != nil || ingest.Scheme != "https" || ingest.Host == "" || ingest.User != nil {
		return nil, fmt.Errorf("ingest_url must be an HTTPS URL without embedded credentials")
	}
	configURL := cfg.EffectiveConfigURL()
	control, err := url.Parse(configURL)
	if err != nil || control.Scheme != "https" || control.Host == "" || control.User != nil {
		return nil, fmt.Errorf("config_url must be an HTTPS URL without embedded credentials")
	}
	hasCert, hasKey := cfg.ClientCertPath != "", cfg.ClientKeyPath != ""
	if hasCert != hasKey {
		return nil, fmt.Errorf("client certificate and key must be configured together")
	}
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS13}
	if hasCert {
		cert, err := tls.LoadX509KeyPair(cfg.ClientCertPath, cfg.ClientKeyPath)
		if err != nil {
			return nil, fmt.Errorf("load client mTLS cert/key: %w", err)
		}
		tlsCfg.Certificates = []tls.Certificate{cert}
	}
	if cfg.CACertPath != "" {
		ca, err := os.ReadFile(cfg.CACertPath)
		if err != nil {
			return nil, fmt.Errorf("read gateway trust CA: %w", err)
		}
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(ca) {
			return nil, fmt.Errorf("invalid gateway trust CA")
		}
		tlsCfg.RootCAs = pool
	}
	token := ""
	if cfg.BearerTokenEnv != "" {
		if !regexp.MustCompile(`^[A-Z_][A-Z0-9_]{0,127}$`).MatchString(cfg.BearerTokenEnv) {
			return nil, fmt.Errorf("bearer_token_env must reference an environment variable")
		}
		token = os.Getenv(cfg.BearerTokenEnv)
		if len(token) < 32 || strings.ContainsAny(token, "\r\n") {
			return nil, fmt.Errorf("bearer token environment variable must contain at least 32 characters")
		}
		if !strings.EqualFold(control.Host, ingest.Host) {
			return nil, fmt.Errorf("bearer staging ingestion and configuration must use the same gateway")
		}
	}
	if !hasCert && token == "" {
		return nil, fmt.Errorf("configure a client certificate/key or an explicit staging bearer_token_env")
	}
	timeout := cfg.TimeoutSeconds
	if timeout <= 0 {
		timeout = 30
	}
	return &Client{ingestURL: cfg.IngestURL, configURL: configURL, userAgent: "staturix-collector", bearerToken: token, httpClient: &http.Client{
		Transport: &http.Transport{TLSClientConfig: tlsCfg, Proxy: http.ProxyFromEnvironment}, Timeout: time.Duration(timeout) * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return fmt.Errorf("gateway redirects are not allowed")
		},
	}}, nil
}

// Rejection distinguishes permanent bad payloads from network/server/rate-limit
// failures. Authentication failures stop the cycle but retain valid queued data.
type Rejection struct{ StatusCode int }

func (e *Rejection) Error() string {
	return fmt.Sprintf("ingest gateway rejected payload: HTTP %d", e.StatusCode)
}
func IsPermanentRejection(err error) bool {
	var e *Rejection
	return errors.As(err, &e) && e.StatusCode >= 400 && e.StatusCode < 500 && e.StatusCode != 408 && e.StatusCode != 425 && e.StatusCode != 429
}
func IsPayloadRejection(err error) bool {
	var e *Rejection
	if !errors.As(err, &e) {
		return false
	}
	switch e.StatusCode {
	case 400, 409, 410, 413, 415, 422:
		return true
	}
	return false
}

// NewClientWithHTTP builds a transport Client with a custom http.Client (used in unit tests).
func NewClientWithHTTP(ingestURL, configURL string, httpClient *http.Client) *Client {
	return &Client{
		ingestURL:  ingestURL,
		configURL:  configURL,
		userAgent:  "staturix-collector",
		httpClient: httpClient,
	}
}

func (c *Client) Push(ctx context.Context, env *schema.TelemetryEnvelope) error {
	if err := env.Validate(); err != nil {
		return err
	}
	body, err := json.Marshal(env)
	if err != nil {
		return err
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.ingestURL, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if c.bearerToken != "" {
		req.Header.Set("Authorization", "Bearer "+c.bearerToken)
	}
	req.Header.Set("User-Agent", "staturix-collector/"+env.CollectorVersion)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("mTLS push failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return &Rejection{StatusCode: resp.StatusCode}
	}
	return nil
}

// FetchConfig polls GET /v1/config?tenant_id=... over the outbound mTLS channel
// to retrieve remote Pause Sync state, poll interval updates, and non-secret overrides.
func (c *Client) FetchConfig(ctx context.Context, tenantID, collectorVersion string) (*config.RemoteConfig, error) {
	if c.configURL == "" {
		return nil, fmt.Errorf("control-plane config_url is not configured")
	}

	u, err := url.Parse(c.configURL)
	if err != nil {
		return nil, fmt.Errorf("parse config_url: %w", err)
	}
	q := u.Query()
	q.Set("tenant_id", tenantID)
	u.RawQuery = q.Encode()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	if c.bearerToken != "" {
		req.Header.Set("Authorization", "Bearer "+c.bearerToken)
	}
	if collectorVersion != "" {
		req.Header.Set("User-Agent", "staturix-collector/"+collectorVersion)
	} else {
		req.Header.Set("User-Agent", c.userAgent)
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("mTLS config pull failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("config endpoint returned HTTP %d", resp.StatusCode)
	}

	var remote config.RemoteConfig
	if err := json.NewDecoder(io.LimitReader(resp.Body, 256<<10)).Decode(&remote); err != nil {
		return nil, fmt.Errorf("decode remote config: %w", err)
	}
	if remote.TenantID != "" && remote.TenantID != tenantID {
		return nil, fmt.Errorf("remote config tenant mismatch: expected %q, got %q", tenantID, remote.TenantID)
	}
	return &remote, nil
}
