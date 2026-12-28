package connectors

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/staturix/staturix-collector/internal/config"
	"github.com/staturix/staturix-collector/internal/schema"
)

// EntraIDConnector queries Microsoft Graph strictly via read-only $count=true&$top=1
// endpoints to discover production endpoint and privileged account counts with zero PII.
type EntraIDConnector struct {
	domain string
	cfg    config.ConnectorConfig
	client *http.Client
}

func NewEntraIDConnector(domain string, cfg config.ConnectorConfig) *EntraIDConnector {
	return &EntraIDConnector{domain: domain, cfg: cfg}
}

func (c *EntraIDConnector) Name() string   { return "entra_id_directory" }
func (c *EntraIDConnector) Domain() string { return c.domain }

type entraOAuthResp struct {
	AccessToken string `json:"access_token"`
}

type entraCountResp struct {
	Count *int `json:"@odata.count"`
}

func (c *EntraIDConnector) Collect(ctx context.Context, tenantID, collectorVersion string, mock bool) (*schema.TelemetryEnvelope, error) {
	if mock {
		return schema.NewEnvelope(tenantID, collectorVersion, c.Name(), c.domain, schema.HealthHealthy, map[string]float64{
			"endpoints_discovered_active_30d": 4050,
			"endpoints_discovered_total":      4320,
			"privileged_accounts_discovered":  480,
			"directory_users_enabled":         4600,
		}), nil
	}

	httpClient := c.client
	if httpClient == nil {
		var err error
		httpClient, err = newVendorHTTPClient(c.cfg)
		if err != nil {
			return nil, fmt.Errorf("entra_id_directory: %w", err)
		}
	}

	baseURL := strings.TrimRight(strings.TrimSpace(c.cfg.BaseURL), "/")
	if baseURL == "" {
		baseURL = "https://graph.microsoft.com/v1.0"
	}

	token, err := c.getOAuthToken(ctx, httpClient)
	if err != nil {
		return nil, fmt.Errorf("entra_id_directory oauth2 failed: %w", err)
	}

	cutoff30d := time.Now().UTC().Add(-30 * 24 * time.Hour).Format(time.RFC3339)

	// 1. Total enabled devices ($count=true&$top=1, zero PII)
	totalFilter := url.QueryEscape("accountEnabled eq true")
	endpointsTotal, err := c.getODataCount(ctx, httpClient, baseURL+"/devices?$count=true&$top=1&$select=id&$filter="+totalFilter, token)
	if err != nil {
		return nil, fmt.Errorf("entra_id_directory devices total query: %w", err)
	}

	// 2. Active devices seen in last 30 days ($count=true&$top=1, zero PII)
	activeFilter := url.QueryEscape("accountEnabled eq true and approximateLastSignInDateTime ge " + cutoff30d)
	endpointsActive30d, err := c.getODataCount(ctx, httpClient, baseURL+"/devices?$count=true&$top=1&$select=id&$filter="+activeFilter, token)
	if err != nil {
		return nil, fmt.Errorf("entra_id_directory active devices query: %w", err)
	}

	// 3. Enabled directory users ($count=true&$top=1, zero PII)
	usersEnabled, err := c.getODataCount(ctx, httpClient, baseURL+"/users?$count=true&$top=1&$select=id&$filter="+totalFilter, token)
	if err != nil {
		return nil, fmt.Errorf("entra_id_directory users query: %w", err)
	}

	// 4. Privileged role assignments ($count=true&$top=1, zero PII)
	privCount, err := c.getODataCount(ctx, httpClient, baseURL+"/roleManagement/directory/roleAssignments?$count=true&$top=1&$select=id", token)
	if err != nil {
		return nil, fmt.Errorf("entra_id_directory privileged role assignments query: %w", err)
	}

	if endpointsTotal == 0 && usersEnabled == 0 {
		return schema.NewFailureEnvelope(
			tenantID, collectorVersion, c.Name(), c.domain,
			schema.OutcomeInvalid, schema.HealthUnknown, "empty_directory_inventory",
		), nil
	}

	metrics := map[string]float64{
		"endpoints_discovered_active_30d": float64(endpointsActive30d),
		"endpoints_discovered_total":      float64(endpointsTotal),
		"privileged_accounts_discovered":  float64(privCount),
		"directory_users_enabled":         float64(usersEnabled),
	}
	return schema.NewEnvelope(tenantID, collectorVersion, c.Name(), c.domain, schema.HealthHealthy, metrics), nil
}

func (c *EntraIDConnector) getOAuthToken(ctx context.Context, client *http.Client) (string, error) {
	if c.cfg.APIKeyEnv != "" {
		if tok := strings.TrimSpace(os.Getenv(c.cfg.APIKeyEnv)); tok != "" {
			return tok, nil
		}
	}

	clientID := strings.TrimSpace(os.Getenv(c.cfg.ClientIDEnv))
	clientSecret := strings.TrimSpace(os.Getenv(c.cfg.SecretEnv))
	if clientID == "" || clientSecret == "" {
		return "", fmt.Errorf("set local env vars %s and %s", c.cfg.ClientIDEnv, c.cfg.SecretEnv)
	}

	tokenURL := strings.TrimSpace(c.cfg.TokenURL)
	if tokenURL == "" {
		td := strings.TrimSpace(c.cfg.TenantDomain)
		if td == "" {
			return "", fmt.Errorf("token_url or tenant_domain is required for entra_id_directory")
		}
		tokenURL = fmt.Sprintf("https://login.microsoftonline.com/%s/oauth2/v2.0/token", url.PathEscape(td))
	}

	form := url.Values{}
	form.Set("grant_type", "client_credentials")
	form.Set("client_id", clientID)
	form.Set("client_secret", clientSecret)
	form.Set("scope", "https://graph.microsoft.com/.default")

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, tokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")

	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", fmt.Errorf("HTTP %d from Entra token endpoint", resp.StatusCode)
	}

	var out entraOAuthResp
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&out); err != nil {
		return "", err
	}
	if strings.TrimSpace(out.AccessToken) == "" {
		return "", fmt.Errorf("empty access_token from Entra ID")
	}
	return out.AccessToken, nil
}

func (c *EntraIDConnector) getODataCount(ctx context.Context, client *http.Client, endpoint, token string) (int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("ConsistencyLevel", "eventual")
	req.Header.Set("Accept", "application/json")

	resp, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return 0, fmt.Errorf("HTTP %d from %s", resp.StatusCode, endpoint)
	}

	var out entraCountResp
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&out); err != nil {
		return 0, err
	}
	if out.Count == nil || *out.Count < 0 {
		return 0, fmt.Errorf("missing @odata.count in Graph response from %s", endpoint)
	}
	return *out.Count, nil
}
