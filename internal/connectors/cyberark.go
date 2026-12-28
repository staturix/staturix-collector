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

// CyberArkConnector queries CyberArk PAM (Self-Hosted PVWA or Privilege Cloud Standard / ISPSS)
// using strictly read-only count and system-summary REST endpoints.
//
// Strictly NEVER accesses /Accounts/{id}/Password/Retrieve, ComponentsMonitoringDetails (which
// exposes component IPs/usernames), or any credential checkout endpoint.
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

// cyberArkComponentSummary mirrors GET /PasswordVault/API/ComponentsMonitoringSummary.
// Supports official ConnectedComponentCount / ComponentTotalCount fields (zero IPs/usernames)
// as well as legacy instance-level IsLoggedOn fallbacks.
type cyberArkComponentSummary struct {
	ComponentID             string `json:"ComponentID"`
	ComponentName           string `json:"ComponentName"`
	ConnectedComponentCount *int   `json:"ConnectedComponentCount"`
	ComponentTotalCount     *int   `json:"ComponentTotalCount"`
	ComponentSpecificStat   *int   `json:"ComponentSpecificStat"`
	IsLoggedOn              *bool  `json:"IsLoggedOn"`
}

type cyberArkMonitoringResp struct {
	Components []cyberArkComponentSummary `json:"Components"`
}

type cyberArkOAuthTokenResp struct {
	AccessToken string `json:"access_token"`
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

	authHeader, loggedIn, err := c.authenticate(ctx, httpClient, baseURL)
	if err != nil {
		return nil, fmt.Errorf("cyberark_pvwa auth failed: %w", err)
	}
	if loggedIn {
		defer c.logoff(context.Background(), httpClient, baseURL, authHeader)
	}

	// 1. Total Safes (GET /Safes?limit=1 -> reads count only)
	safesCount, err := c.getCount(ctx, httpClient, baseURL+"/Safes?limit=1", authHeader)
	if err != nil {
		return nil, fmt.Errorf("cyberark_pvwa safes query: %w", err)
	}

	// 2. Total Vaulted Accounts (GET /Accounts?limit=1 -> reads count only)
	totalAccts, err := c.getCount(ctx, httpClient, baseURL+"/Accounts?limit=1", authHeader)
	if err != nil {
		return nil, fmt.Errorf("cyberark_pvwa accounts query: %w", err)
	}

	// 3. Accounts with CPM / Policy failures (official savedFilter=PolicyFailures)
	failedURL := baseURL + "/Accounts?limit=1&savedFilter=PolicyFailures"
	failedAccts, err := c.getCount(ctx, httpClient, failedURL, authHeader)
	if err != nil {
		return nil, fmt.Errorf("cyberark_pvwa failed rotation query: %w", err)
	}
	if failedAccts < 0 {
		failedAccts = 0
	}
	if failedAccts > totalAccts && totalAccts > 0 {
		failedAccts = totalAccts
	}

	// 4. Component Health Summary (GET /ComponentsMonitoringSummary — aggregate counts, zero PII/IPs)
	compResp, err := c.getComponentHealth(ctx, httpClient, baseURL+"/ComponentsMonitoringSummary", authHeader)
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
		id := strings.ToUpper(strings.TrimSpace(comp.ComponentID))
		isPSM := id == "SESSIONMANAGEMENT" || strings.HasPrefix(id, "PSM")
		isCPM := id == "CPM" || strings.HasPrefix(id, "CPM")
		if !isPSM && !isCPM {
			continue
		}

		var compTotal, compUp int
		if comp.ComponentTotalCount != nil && comp.ConnectedComponentCount != nil {
			if *comp.ComponentTotalCount > 0 {
				compTotal = *comp.ComponentTotalCount
			}
			compUp = *comp.ConnectedComponentCount
			if compUp < 0 {
				compUp = 0
			}
			if compUp > compTotal {
				compUp = compTotal
			}
		} else if comp.IsLoggedOn != nil {
			compTotal = 1
			if *comp.IsLoggedOn {
				compUp = 1
			}
		} else {
			continue
		}

		if isPSM {
			psmTotal += compTotal
			psmUp += compUp
		}
		if isCPM {
			cpmTotal += compTotal
			cpmUp += compUp
		}
	}

	if psmTotal == 0 && cpmTotal == 0 {
		return schema.NewFailureEnvelope(
			tenantID, collectorVersion, c.Name(), c.domain,
			schema.OutcomeInvalid, schema.HealthUnknown, "no_psm_or_cpm_components_reported",
		), nil
	}

	// Separate account policy compliance (Enforcement) from CPM component availability (Health)
	// so the same ratio is never double-counted across two scoring pillars.
	acctCompliantPct := clampPct(float64(totalAccts-failedAccts) / float64(totalAccts) * 100.0)
	cpmAvailPct := acctCompliantPct
	if cpmTotal > 0 {
		cpmAvailPct = clampPct(float64(cpmUp) / float64(cpmTotal) * 100.0)
	}
	var psmAvailPct float64
	if psmTotal > 0 {
		psmAvailPct = clampPct(float64(psmUp) / float64(psmTotal) * 100.0)
	}

	var licenseUtilPct float64
	if c.cfg.LicensedQty > 0 {
		licenseUtilPct = clampPct(float64(totalAccts) / float64(c.cfg.LicensedQty) * 100.0)
	}

	status := schema.HealthHealthy
	if (cpmTotal > 0 && cpmUp == 0) || (psmTotal > 0 && psmUp == 0) {
		status = schema.HealthOffline
	} else if acctCompliantPct < 95.0 || (psmTotal > 0 && psmAvailPct < 100.0) || (cpmTotal > 0 && cpmUp < cpmTotal) {
		status = schema.HealthDegraded
	}

	metrics := map[string]float64{
		"safes_monitored":                float64(safesCount),
		"total_vaulted_accounts":         float64(totalAccts),
		"accounts_failed_rotation_count": float64(failedAccts),
		"cpm_rotation_success_pct":       cpmAvailPct,
		"accounts_compliant_policy_pct":  acctCompliantPct,
	}
	if psmTotal > 0 {
		metrics["psm_session_recording_uptime_pct"] = psmAvailPct
	}
	if c.cfg.LicensedQty > 0 {
		metrics["licenses_utilized_pct"] = licenseUtilPct
	}
	if c.cfg.InScopeAssets > 0 {
		metrics["in_scope_assets"] = float64(c.cfg.InScopeAssets)
		metrics["asset_coverage_pct"] = clampPct(float64(totalAccts) / float64(c.cfg.InScopeAssets) * 100.0)
	}

	return schema.NewEnvelope(tenantID, collectorVersion, c.Name(), c.domain, status, metrics), nil
}

func (c *CyberArkConnector) authenticate(ctx context.Context, client *http.Client, baseURL string) (string, bool, error) {
	// Mode 1: Pre-supplied session or Bearer token via APIKeyEnv
	if c.cfg.APIKeyEnv != "" {
		if tok := strings.TrimSpace(os.Getenv(c.cfg.APIKeyEnv)); tok != "" {
			authType := strings.ToLower(strings.TrimSpace(c.cfg.AuthType))
			if (authType == "ispss" || authType == "oauth2" || authType == "bearer") &&
				!strings.HasPrefix(strings.ToLower(tok), "bearer ") {
				return "Bearer " + tok, false, nil
			}
			return tok, false, nil
		}
	}

	// Mode 2: CyberArk Privilege Cloud ISPSS OAuth2 Client Credentials
	// POST https://<identity-tenant>.id.cyberark.cloud/oauth2/platformtoken
	authTypeLower := strings.ToLower(strings.TrimSpace(c.cfg.AuthType))
	if (authTypeLower == "ispss" || authTypeLower == "oauth2") && strings.TrimSpace(c.cfg.TokenURL) == "" {
		return "", false, fmt.Errorf("auth_type=%s requires token_url (e.g. https://<tenant>.id.cyberark.cloud/oauth2/platformtoken)", c.cfg.AuthType)
	}
	if c.cfg.TokenURL != "" && c.cfg.ClientIDEnv != "" && c.cfg.SecretEnv != "" {
		clientID := strings.TrimSpace(os.Getenv(c.cfg.ClientIDEnv))
		clientSecret := strings.TrimSpace(os.Getenv(c.cfg.SecretEnv))
		if clientID != "" && clientSecret != "" {
			form := url.Values{}
			form.Set("grant_type", "client_credentials")
			form.Set("client_id", clientID)
			form.Set("client_secret", clientSecret)

			req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimSpace(c.cfg.TokenURL), strings.NewReader(form.Encode()))
			if err != nil {
				return "", false, err
			}
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			req.Header.Set("Accept", "application/json")

			resp, err := client.Do(req)
			if err != nil {
				return "", false, err
			}
			defer resp.Body.Close()
			if resp.StatusCode < 200 || resp.StatusCode >= 300 {
				return "", false, fmt.Errorf("ISPSS oauth2 token endpoint returned HTTP %d", resp.StatusCode)
			}
			var out cyberArkOAuthTokenResp
			if err := json.NewDecoder(io.LimitReader(resp.Body, 16384)).Decode(&out); err != nil {
				return "", false, fmt.Errorf("decode ISPSS oauth2 token: %w", err)
			}
			if strings.TrimSpace(out.AccessToken) == "" {
				return "", false, fmt.Errorf("empty access_token from CyberArk Identity")
			}
			return "Bearer " + strings.TrimSpace(out.AccessToken), false, nil
		}
	}

	// Mode 3: Self-Hosted PVWA Logon (POST /PasswordVault/API/Auth/<AuthType>/Logon)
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

	return "", false, fmt.Errorf("configure CyberArk credentials via %s, ISPSS (%s + %s + token_url), or PVWA (%s + %s)",
		c.cfg.APIKeyEnv, c.cfg.ClientIDEnv, c.cfg.SecretEnv, c.cfg.UsernameEnv, c.cfg.PasswordEnv)
}

func (c *CyberArkConnector) logoff(ctx context.Context, client *http.Client, baseURL, authHeader string) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+"/Auth/Logoff", nil)
	if err != nil {
		return
	}
	req.Header.Set("Authorization", authHeader)
	resp, err := client.Do(req)
	if err == nil {
		resp.Body.Close()
	}
}

func (c *CyberArkConnector) getCount(ctx context.Context, client *http.Client, endpoint, authHeader string) (int, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Authorization", authHeader)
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

func (c *CyberArkConnector) getComponentHealth(ctx context.Context, client *http.Client, endpoint, authHeader string) (*cyberArkMonitoringResp, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", authHeader)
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
