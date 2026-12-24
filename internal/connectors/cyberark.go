package connectors

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"

	"github.com/staturix/staturix-collector/internal/config"
	"github.com/staturix/staturix-collector/internal/schema"
)

// CyberArkConnector queries CyberArk PVWA (Self-Hosted or Privilege Cloud) using strictly
// read-only metadata and component health REST endpoints.
//
// Strictly NEVER accesses /Accounts/{id}/Password/Retrieve or any credential checkout endpoint.
type CyberArkConnector struct {
	domain string
	cfg    config.ConnectorConfig
	client *http.Client
}

func NewCyberArkConnector(domain string, cfg config.ConnectorConfig) *CyberArkConnector {
	return &CyberArkConnector{
		domain: domain,
		cfg:    cfg,
	}
}

func (c *CyberArkConnector) Name() string   { return "cyberark_pvwa" }
func (c *CyberArkConnector) Domain() string { return c.domain }

// Minimal wire structs — pointer fields distinguish missing JSON keys from explicit zero.
type cyberArkCountResp struct {
	Count *int `json:"count"`
}

type cyberArkComponentDetail struct {
	ComponentID string `json:"ComponentID"`
	IsLoggedOn  bool   `json:"IsLoggedOn"`
}

type cyberArkMonitoringResp struct {
	Components []cyberArkComponentDetail `json:"Components"`
}

func (c *CyberArkConnector) Collect(ctx context.Context, tenantID, collectorVersion string, mock bool) (*schema.TelemetryEnvelope, error) {
	if mock {
		return schema.NewEnvelope(tenantID, collectorVersion, c.Name(), c.domain, schema.HealthHealthy, map[string]float64{
			"privileged_accounts_vaulted_pct":  94.1,
			"safes_monitored":                  142,
			"licenses_utilized_pct":            91.0,
			"cpm_rotation_success_pct":         97.8,
			"psm_session_recording_uptime_pct": 99.9,
			"accounts_failed_rotation_count":   18,
			"accounts_compliant_policy_pct":    94.1,
		}), nil
	}

	httpClient := c.client
	if httpClient == nil {
		var err error
		httpClient, err = newVendorHTTPClient(c.cfg)
		if err != nil {
			return nil, fmt.Errorf("cyberark_pvwa: %w", err)
		}
	}

	baseURL := strings.TrimRight(c.cfg.BaseURL, "/")
	if baseURL == "" {
		return nil, fmt.Errorf("cyberark_pvwa: base_url is required")
	}

	token, loggedIn, err := c.authenticate(ctx, httpClient, baseURL)
	if err != nil {
		return nil, fmt.Errorf("cyberark_pvwa auth failed: %w", err)
	}
	if loggedIn {
		defer c.logoff(context.Background(), httpClient, baseURL, token)
	}

	// 1. Total Safes (GET /Safes?limit=1 -> reads count only)
	safesCount, err := c.getCount(ctx, httpClient, baseURL+"/Safes?limit=1", token)
	if err != nil {
		return nil, fmt.Errorf("cyberark_pvwa safes query: %w", err)
	}

	// 2. Total Vaulted Accounts (GET /Accounts?limit=1 -> reads count only)
	totalAccts, err := c.getCount(ctx, httpClient, baseURL+"/Accounts?limit=1", token)
	if err != nil {
		return nil, fmt.Errorf("cyberark_pvwa accounts query: %w", err)
	}

	// 3. Accounts with CPM rotation failure (GET /Accounts?limit=1&filter=status eq Failure)
	failedURL := baseURL + "/Accounts?limit=1&filter=" + url.QueryEscape("status eq Failure")
	failedAccts, err := c.getCount(ctx, httpClient, failedURL, token)
	if err != nil {
		return nil, fmt.Errorf("cyberark_pvwa failed rotation query: %w", err)
	}

	// 4. Component Health Summary (GET /ComponentsMonitoringSummary)
	compResp, err := c.getComponentHealth(ctx, httpClient, baseURL+"/ComponentsMonitoringSummary", token)
	if err != nil {
		return nil, fmt.Errorf("cyberark_pvwa components summary: %w", err)
	}

	// Fail honestly on zero denominators instead of defaulting to 100% HEALTHY
	if totalAccts <= 0 {
		return schema.NewFailureEnvelope(
			tenantID, collectorVersion, c.Name(), c.domain,
			schema.OutcomeInvalid, schema.HealthUnknown, "zero_vaulted_accounts_reported",
		), nil
	}

	var psmTotal, psmUp, cpmTotal, cpmUp int
	for _, comp := range compResp.Components {
		id := strings.ToUpper(comp.ComponentID)
		if strings.HasPrefix(id, "PSM") {
			psmTotal++
			if comp.IsLoggedOn {
				psmUp++
			}
		}
		if strings.HasPrefix(id, "CPM") {
			cpmTotal++
			if comp.IsLoggedOn {
				cpmUp++
			}
		}
	}

	if psmTotal == 0 {
		return schema.NewFailureEnvelope(
			tenantID, collectorVersion, c.Name(), c.domain,
			schema.OutcomeInvalid, schema.HealthUnknown, "no_psm_components_reported",
		), nil
	}

	// Point-in-time non-failure account ratio and component logon availability
	cpmHealthyAcctPct := clampPct(float64(totalAccts-failedAccts) / float64(totalAccts) * 100.0)
	psmAvailPct := clampPct(float64(psmUp) / float64(psmTotal) * 100.0)

	var licenseUtilPct float64
	if c.cfg.LicensedQty > 0 {
		licenseUtilPct = clampPct(float64(totalAccts) / float64(c.cfg.LicensedQty) * 100.0)
	}

	status := schema.HealthHealthy
	if (cpmTotal > 0 && cpmUp == 0) || psmUp == 0 {
		status = schema.HealthOffline
	} else if cpmHealthyAcctPct < 90.0 || psmAvailPct < 100.0 {
		status = schema.HealthDegraded
	}

	metrics := map[string]float64{
		"safes_monitored":                  float64(safesCount),
		"total_vaulted_accounts":           float64(totalAccts),
		"accounts_failed_rotation_count":   float64(failedAccts),
		"cpm_rotation_success_pct":         cpmHealthyAcctPct,
		"accounts_compliant_policy_pct":    cpmHealthyAcctPct,
		"licenses_utilized_pct":            licenseUtilPct,
		"psm_session_recording_uptime_pct": psmAvailPct,
	}

	return schema.NewEnvelope(tenantID, collectorVersion, c.Name(), c.domain, status, metrics), nil
}

func (c *CyberArkConnector) authenticate(ctx context.Context, client *http.Client, baseURL string) (string, bool, error) {
	if c.cfg.APIKeyEnv != "" {
		if tok := strings.TrimSpace(os.Getenv(c.cfg.APIKeyEnv)); tok != "" {
			return tok, false, nil
		}
	}
	if c.cfg.UsernameEnv != "" && c.cfg.PasswordEnv != "" {
		user := os.Getenv(c.cfg.UsernameEnv)
		pass := os.Getenv(c.cfg.PasswordEnv)
		if user != "" && pass != "" {
			authType := c.cfg.AuthType
			if authType == "" || strings.EqualFold(authType, "token") {
				authType = "CyberArk"
			}
			payload, _ := json.Marshal(map[string]any{
				"username":          user,
				"password":          pass,
				"concurrentSession": true,
			})
			req, err := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+"/Auth/"+authType+"/Logon", bytes.NewReader(payload))
			if err != nil {
				return "", false, err
			}
			req.Header.Set("Content-Type", "application/json")
			resp, err := client.Do(req)
			if err != nil {
				return "", false, err
			}
			defer resp.Body.Close()
			if resp.StatusCode < 200 || resp.StatusCode >= 300 {
				return "", false, fmt.Errorf("logon returned HTTP %d", resp.StatusCode)
			}
			raw, err := io.ReadAll(io.LimitReader(resp.Body, 8192))
			if err != nil {
				return "", false, err
			}
			var tok string
			if err := json.Unmarshal(raw, &tok); err != nil {
				tok = strings.Trim(strings.TrimSpace(string(raw)), `"`)
			}
			if tok == "" {
				return "", false, fmt.Errorf("empty session token from PVWA logon")
			}
			return tok, true, nil
		}
	}
	return "", false, fmt.Errorf("set local env var %s (or %s + %s)", c.cfg.APIKeyEnv, c.cfg.UsernameEnv, c.cfg.PasswordEnv)
}

func (c *CyberArkConnector) logoff(ctx context.Context, client *http.Client, baseURL, token string) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+"/Auth/Logoff", nil)
	if err != nil {
		return
	}
	req.Header.Set("Authorization", token)
	resp, err := client.Do(req)
	if err == nil {
		resp.Body.Close()
	}
}

func (c *CyberArkConnector) getCount(ctx context.Context, client *http.Client, endpoint, token string) (int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Authorization", token)
	req.Header.Set("Accept", "application/json")

	resp, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return 0, fmt.Errorf("HTTP %d from %s", resp.StatusCode, endpoint)
	}
	var out cyberArkCountResp
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&out); err != nil {
		return 0, err
	}
	if out.Count == nil {
		return 0, fmt.Errorf("missing required 'count' field in response from %s", endpoint)
	}
	return *out.Count, nil
}

func (c *CyberArkConnector) getComponentHealth(ctx context.Context, client *http.Client, endpoint, token string) (*cyberArkMonitoringResp, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", token)
	req.Header.Set("Accept", "application/json")

	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("HTTP %d from %s", resp.StatusCode, endpoint)
	}
	var out cyberArkMonitoringResp
	if err := json.NewDecoder(io.LimitReader(resp.Body, 2<<20)).Decode(&out); err != nil {
		return nil, err
	}
	if out.Components == nil {
		return nil, fmt.Errorf("missing required 'Components' array in response from %s", endpoint)
	}
	return &out, nil
}
