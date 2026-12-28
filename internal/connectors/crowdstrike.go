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

// CrowdStrikeConnector queries CrowdStrike Falcon Cloud API using OAuth2 client credentials
// with strictly read-only scopes:
//   - Hosts: Read
//   - Prevention Policies: Read
//
// Uses limit=1 pagination metadata queries so zero hostnames, IPs, or user identifiers are fetched.
type CrowdStrikeConnector struct {
	domain string
	cfg    config.ConnectorConfig
	client *http.Client
}

func NewCrowdStrikeConnector(domain string, cfg config.ConnectorConfig) *CrowdStrikeConnector {
	return &CrowdStrikeConnector{
		domain: domain,
		cfg:    cfg,
	}
}

func (c *CrowdStrikeConnector) Name() string   { return "crowdstrike_falcon" }
func (c *CrowdStrikeConnector) Domain() string { return c.domain }

type csOAuthResp struct {
	AccessToken string `json:"access_token"`
	TokenType   string `json:"token_type"`
	ExpiresIn   int    `json:"expires_in"`
}

type csPaginationResp struct {
	Meta struct {
		Pagination struct {
			Total *int `json:"total"`
		} `json:"pagination"`
	} `json:"meta"`
}

type csPreventionPoliciesResp struct {
	Resources []struct {
		Enabled            bool `json:"enabled"`
		PreventionSettings []struct {
			Settings []struct {
				Value any `json:"value"`
			} `json:"settings"`
		} `json:"prevention_settings"`
	} `json:"resources"`
}

func (c *CrowdStrikeConnector) Collect(ctx context.Context, tenantID, collectorVersion string, mock bool) (*schema.TelemetryEnvelope, error) {
	if mock {
		return schema.NewEnvelope(tenantID, collectorVersion, c.Name(), c.domain, schema.HealthHealthy, map[string]float64{
			"hosts_active_7d":                  4095,
			"hosts_licensed":                   4200,
			"licenses_utilized_pct":            97.5,
			"sensors_healthy_pct":              98.7,
			"prevention_policies_enforced_pct": 96.5,
			"sensor_rfm_free_pct":              99.2,
		}), nil
	}

	httpClient := c.client
	if httpClient == nil {
		var err error
		httpClient, err = newVendorHTTPClient(c.cfg)
		if err != nil {
			return nil, fmt.Errorf("crowdstrike_falcon: %w", err)
		}
	}

	baseURL := strings.TrimRight(c.cfg.BaseURL, "/")
	if baseURL == "" {
		baseURL = "https://api.crowdstrike.com"
	}

	token, clientID, clientSecret, err := c.getOAuthToken(ctx, httpClient, baseURL)
	if err != nil {
		return nil, fmt.Errorf("crowdstrike_falcon oauth2 failed: %w", err)
	}
	defer c.revokeOAuthToken(context.Background(), httpClient, baseURL, token, clientID, clientSecret)

	// 1. Total enrolled hosts (limit=1 -> reads pagination.total only, zero host PII)
	totalHosts, err := c.queryDeviceTotal(ctx, httpClient, baseURL, token, "")
	if err != nil {
		return nil, fmt.Errorf("crowdstrike_falcon total hosts query: %w", err)
	}
	if totalHosts <= 0 {
		return schema.NewFailureEnvelope(
			tenantID, collectorVersion, c.Name(), c.domain,
			schema.OutcomeInvalid, schema.HealthUnknown, "zero_enrolled_hosts_reported",
		), nil
	}

	// 2. Active hosts seen in the last 7 days
	sevenDaysAgo := time.Now().UTC().Add(-7 * 24 * time.Hour).Format("2006-01-02T15:04:05Z")
	active7d, err := c.queryDeviceTotal(ctx, httpClient, baseURL, token, fmt.Sprintf("last_seen:>='%s'", sevenDaysAgo))
	if err != nil {
		return nil, fmt.Errorf("crowdstrike_falcon active 7d query: %w", err)
	}
	if active7d > totalHosts {
		active7d = totalHosts
	}

	// 3. Healthy sensors (not in Reduced Functionality Mode)
	rfmFreeHosts, err := c.queryDeviceTotal(ctx, httpClient, baseURL, token, "reduced_functionality_mode:'no'")
	if err != nil {
		return nil, fmt.Errorf("crowdstrike_falcon rfm query: %w", err)
	}
	if rfmFreeHosts > totalHosts {
		rfmFreeHosts = totalHosts
	}

	// 4. Prevention policies enforced vs. detect-only
	enforcedPct, activePolicies, err := c.queryPreventionEnforcementPct(ctx, httpClient, baseURL, token)
	if err != nil {
		return nil, fmt.Errorf("crowdstrike_falcon prevention policies query: %w", err)
	}
	if activePolicies == 0 {
		return schema.NewFailureEnvelope(
			tenantID, collectorVersion, c.Name(), c.domain,
			schema.OutcomeInvalid, schema.HealthUnknown, "no_active_prevention_policies_reported",
		), nil
	}

	// Aggregate strictly in RAM (compute RFM-free % against active7d hosts so 45-day stale hosts don't distort health)
	sensorsHealthyPct := clampPct(float64(active7d) / float64(totalHosts) * 100.0)
	rfmDenom := active7d
	if rfmDenom <= 0 {
		rfmDenom = totalHosts
	}
	rfmFreePct := clampPct(float64(rfmFreeHosts) / float64(rfmDenom) * 100.0)

	var licenseUtilPct float64
	if c.cfg.LicensedQty > 0 {
		licenseUtilPct = clampPct(float64(active7d) / float64(c.cfg.LicensedQty) * 100.0)
	}

	status := schema.HealthHealthy
	if active7d == 0 {
		status = schema.HealthOffline
	} else if enforcedPct < 90.0 || sensorsHealthyPct < 85.0 || rfmFreePct < 90.0 {
		status = schema.HealthDegraded
	}

	metrics := map[string]float64{
		"hosts_total_enrolled":             float64(totalHosts),
		"hosts_active_7d":                  float64(active7d),
		"sensors_healthy_pct":              sensorsHealthyPct,
		"sensor_rfm_free_pct":              rfmFreePct,
		"prevention_policies_enforced_pct": enforcedPct,
	}
	if c.cfg.LicensedQty > 0 {
		metrics["hosts_licensed"] = float64(c.cfg.LicensedQty)
		metrics["licenses_utilized_pct"] = licenseUtilPct
	}
	if c.cfg.InScopeAssets > 0 {
		metrics["in_scope_assets"] = float64(c.cfg.InScopeAssets)
		metrics["asset_coverage_pct"] = clampPct(float64(active7d) / float64(c.cfg.InScopeAssets) * 100.0)
	}

	return schema.NewEnvelope(tenantID, collectorVersion, c.Name(), c.domain, status, metrics), nil
}

func (c *CrowdStrikeConnector) getOAuthToken(ctx context.Context, client *http.Client, baseURL string) (string, string, string, error) {
	clientID := strings.TrimSpace(os.Getenv(c.cfg.ClientIDEnv))
	clientSecret := strings.TrimSpace(os.Getenv(c.cfg.SecretEnv))
	if clientID == "" || clientSecret == "" {
		return "", "", "", fmt.Errorf("missing local env vars %s and/or %s", c.cfg.ClientIDEnv, c.cfg.SecretEnv)
	}

	form := url.Values{}
	form.Set("client_id", clientID)
	form.Set("client_secret", clientSecret)

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+"/oauth2/token", strings.NewReader(form.Encode()))
	if err != nil {
		return "", "", "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")

	resp, err := client.Do(req)
	if err != nil {
		return "", "", "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", "", "", fmt.Errorf("oauth2/token returned HTTP %d", resp.StatusCode)
	}
	var out csOAuthResp
	if err := json.NewDecoder(io.LimitReader(resp.Body, 32768)).Decode(&out); err != nil {
		return "", "", "", err
	}
	if out.AccessToken == "" {
		return "", "", "", fmt.Errorf("empty access_token in oauth2 response")
	}
	return out.AccessToken, clientID, clientSecret, nil
}

func (c *CrowdStrikeConnector) revokeOAuthToken(ctx context.Context, client *http.Client, baseURL, token, clientID, clientSecret string) {
	form := url.Values{}
	form.Set("token", token)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+"/oauth2/revoke", strings.NewReader(form.Encode()))
	if err != nil {
		return
	}
	req.SetBasicAuth(clientID, clientSecret)
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := client.Do(req)
	if err == nil {
		resp.Body.Close()
	}
}

func (c *CrowdStrikeConnector) queryDeviceTotal(ctx context.Context, client *http.Client, baseURL, token, fqlFilter string) (int, error) {
	endpoint := baseURL + "/devices/queries/devices-scroll/v1?limit=1"
	if fqlFilter != "" {
		endpoint += "&filter=" + url.QueryEscape(fqlFilter)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/json")

	resp, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return 0, fmt.Errorf("HTTP %d from %s", resp.StatusCode, endpoint)
	}
	var out csPaginationResp
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&out); err != nil {
		return 0, err
	}
	if out.Meta.Pagination.Total == nil {
		return 0, fmt.Errorf("missing meta.pagination.total from %s", endpoint)
	}
	if *out.Meta.Pagination.Total < 0 {
		return 0, nil
	}
	return *out.Meta.Pagination.Total, nil
}

func (c *CrowdStrikeConnector) queryPreventionEnforcementPct(ctx context.Context, client *http.Client, baseURL, token string) (float64, int, error) {
	const pageLimit = 100
	const maxPages = 5
	var activePolicies, enforcingPolicies int

	for page := 0; page < maxPages; page++ {
		offset := page * pageLimit
		endpoint := fmt.Sprintf("%s/policy/combined/prevention/v1?limit=%d", baseURL, pageLimit)
		if offset > 0 {
			endpoint += fmt.Sprintf("&offset=%d", offset)
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
		if err != nil {
			return 0, 0, err
		}
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Accept", "application/json")

		resp, err := client.Do(req)
		if err != nil {
			return 0, 0, err
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			resp.Body.Close()
			return 0, 0, fmt.Errorf("HTTP %d from %s", resp.StatusCode, endpoint)
		}
		var out csPreventionPoliciesResp
		err = json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&out)
		resp.Body.Close()
		if err != nil {
			return 0, 0, err
		}
		if out.Resources == nil {
			return 0, 0, fmt.Errorf("missing resources array from %s", endpoint)
		}

		for _, pol := range out.Resources {
			if !pol.Enabled {
				continue
			}
			activePolicies++
			if policyHasPreventionEnabled(pol.PreventionSettings) {
				enforcingPolicies++
			}
		}
		if len(out.Resources) < pageLimit {
			break
		}
	}

	if activePolicies == 0 {
		return 0, 0, nil
	}
	return clampPct(float64(enforcingPolicies) / float64(activePolicies) * 100.0), activePolicies, nil
}

// policyHasPreventionEnabled distinguishes real Prevent/Block mode from Detect-Only policies.
// In Falcon API payloads, Detect-Only sliders still carry {"detection":"MODERATE","prevention":"DISABLED","enabled":true}.
func policyHasPreventionEnabled(groups []struct {
	Settings []struct {
		Value any `json:"value"`
	} `json:"settings"`
}) bool {
	for _, grp := range groups {
		for _, s := range grp.Settings {
			m, ok := s.Value.(map[string]any)
			if !ok {
				continue
			}
			if prev, hasPrev := m["prevention"].(string); hasPrev {
				p := strings.ToUpper(strings.TrimSpace(prev))
				if p != "" && p != "DISABLED" && p != "NONE" {
					return true
				}
				// Explicitly disabled prevention slider — do NOT fall through to m["enabled"]
				continue
			}
			// If a setting explicitly configures detection-only without prevention, skip
			if _, hasDet := m["detection"]; hasDet {
				continue
			}
			if enabled, ok := m["enabled"].(bool); ok && enabled {
				return true
			}
		}
	}
	return false
}
