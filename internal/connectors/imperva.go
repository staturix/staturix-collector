package connectors

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"

	"github.com/staturix/staturix-collector/internal/config"
	"github.com/staturix/staturix-collector/internal/schema"
)

// ImpervaConnector queries Imperva SecureSphere MX (On-Prem WAF/DAM) using strictly
// read-only configuration and gateway health REST endpoints.
//
// Strictly NEVER accesses HTTP/DB traffic payloads, audit event forensics, or policy write endpoints.
type ImpervaConnector struct {
	domain string
	cfg    config.ConnectorConfig
	client *http.Client
}

func NewImpervaConnector(domain string, cfg config.ConnectorConfig) *ImpervaConnector {
	return &ImpervaConnector{domain: domain, cfg: cfg}
}

func (c *ImpervaConnector) Name() string   { return "imperva_waf_dam" }
func (c *ImpervaConnector) Domain() string { return c.domain }

type impervaSessionResp struct {
	SessionID string `json:"session-id"`
}

type impervaGatewaysResp struct {
	Gateways []struct {
		Status string `json:"status"`
	} `json:"gateways"`
}

type impervaSitesResp struct {
	Sites []struct {
		ServerGroups []struct {
			Services []struct {
				Type string `json:"type"`
			} `json:"services"`
		} `json:"server-groups"`
	} `json:"sites"`
}

type impervaPoliciesResp struct {
	Policies []struct {
		Enabled bool   `json:"enabled"`
		Action  string `json:"action"`
	} `json:"policies"`
}

func (c *ImpervaConnector) Collect(ctx context.Context, tenantID, collectorVersion string, mock bool) (*schema.TelemetryEnvelope, error) {
	if mock {
		return schema.NewEnvelope(tenantID, collectorVersion, c.Name(), c.domain, schema.HealthHealthy, map[string]float64{
			"apps_or_dbs_protected_count":    48,
			"licensed_capacity_utilized_pct": 88.5,
			"gateway_uptime_pct":             99.9,
			"policies_blocking_vs_alert_pct": 92.0,
		}), nil
	}

	httpClient := c.client
	if httpClient == nil {
		var err error
		httpClient, err = newVendorHTTPClient(c.cfg)
		if err != nil {
			return nil, fmt.Errorf("imperva_waf_dam: %w", err)
		}
	}

	baseURL := strings.TrimRight(c.cfg.BaseURL, "/")
	if baseURL == "" {
		return nil, fmt.Errorf("imperva_waf_dam: base_url is required")
	}

	sessionCookie, loggedIn, err := c.authenticate(ctx, httpClient, baseURL)
	if err != nil {
		return nil, fmt.Errorf("imperva_waf_dam auth failed: %w", err)
	}
	if loggedIn {
		defer c.logout(context.Background(), httpClient, baseURL, sessionCookie)
	}

	var gwResp impervaGatewaysResp
	if err := c.getJSON(ctx, httpClient, baseURL+"/conf/gateways", sessionCookie, &gwResp); err != nil {
		return nil, fmt.Errorf("imperva_waf_dam gateways query: %w", err)
	}
	if gwResp.Gateways == nil {
		return nil, fmt.Errorf("imperva_waf_dam gateways query: missing required 'gateways' array")
	}

	var sitesResp impervaSitesResp
	if err := c.getJSON(ctx, httpClient, baseURL+"/conf/sites", sessionCookie, &sitesResp); err != nil {
		return nil, fmt.Errorf("imperva_waf_dam sites query: %w", err)
	}

	var polResp impervaPoliciesResp
	if err := c.getJSON(ctx, httpClient, baseURL+"/conf/policies/security", sessionCookie, &polResp); err != nil {
		return nil, fmt.Errorf("imperva_waf_dam policies query: %w", err)
	}
	if polResp.Policies == nil {
		return nil, fmt.Errorf("imperva_waf_dam policies query: missing required 'policies' array")
	}

	// Fail honestly on zero denominators instead of defaulting to 100% HEALTHY
	gwTotal := len(gwResp.Gateways)
	if gwTotal == 0 {
		return schema.NewFailureEnvelope(
			tenantID, collectorVersion, c.Name(), c.domain,
			schema.OutcomeInvalid, schema.HealthUnknown, "no_gateways_reported",
		), nil
	}

	var gwUp int
	for _, g := range gwResp.Gateways {
		st := strings.ToLower(g.Status)
		if st == "running" || st == "up" || st == "active" {
			gwUp++
		}
	}
	gwAvailPct := clampPct(float64(gwUp) / float64(gwTotal) * 100.0)

	var protectedCount int
	for _, s := range sitesResp.Sites {
		for _, sg := range s.ServerGroups {
			protectedCount += len(sg.Services)
		}
	}

	var licenseUtilPct float64
	if c.cfg.LicensedQty > 0 {
		licenseUtilPct = clampPct(float64(protectedCount) / float64(c.cfg.LicensedQty) * 100.0)
	}

	var activePols, blockingPols int
	for _, p := range polResp.Policies {
		if !p.Enabled {
			continue
		}
		activePols++
		if strings.EqualFold(p.Action, "block") {
			blockingPols++
		}
	}
	if activePols == 0 {
		return schema.NewFailureEnvelope(
			tenantID, collectorVersion, c.Name(), c.domain,
			schema.OutcomeInvalid, schema.HealthUnknown, "no_active_policies_reported",
		), nil
	}
	blockingPct := clampPct(float64(blockingPols) / float64(activePols) * 100.0)

	status := schema.HealthHealthy
	if gwUp == 0 {
		status = schema.HealthOffline
	} else if gwAvailPct < 100.0 || blockingPct < 75.0 {
		status = schema.HealthDegraded
	}

	metrics := map[string]float64{
		"gateways_total":                 float64(gwTotal),
		"gateway_uptime_pct":             gwAvailPct,
		"apps_or_dbs_protected_count":    float64(protectedCount),
		"licensed_capacity_utilized_pct": licenseUtilPct,
		"policies_blocking_vs_alert_pct": blockingPct,
	}
	return schema.NewEnvelope(tenantID, collectorVersion, c.Name(), c.domain, status, metrics), nil
}

func (c *ImpervaConnector) authenticate(ctx context.Context, client *http.Client, baseURL string) (string, bool, error) {
	if c.cfg.APIKeyEnv != "" {
		if tok := strings.TrimSpace(os.Getenv(c.cfg.APIKeyEnv)); tok != "" {
			return tok, false, nil
		}
	}
	if c.cfg.UsernameEnv != "" && c.cfg.PasswordEnv != "" {
		user := os.Getenv(c.cfg.UsernameEnv)
		pass := os.Getenv(c.cfg.PasswordEnv)
		if user != "" && pass != "" {
			req, err := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+"/auth/session", nil)
			if err != nil {
				return "", false, err
			}
			req.SetBasicAuth(user, pass)
			req.Header.Set("Accept", "application/json")
			resp, err := client.Do(req)
			if err != nil {
				return "", false, err
			}
			defer resp.Body.Close()
			if resp.StatusCode < 200 || resp.StatusCode >= 300 {
				return "", false, fmt.Errorf("MX auth/session returned HTTP %d", resp.StatusCode)
			}
			var s impervaSessionResp
			if err := json.NewDecoder(io.LimitReader(resp.Body, 8192)).Decode(&s); err != nil {
				return "", false, err
			}
			if s.SessionID == "" {
				return "", false, fmt.Errorf("empty session-id from Imperva MX")
			}
			return s.SessionID, true, nil
		}
	}
	return "", false, fmt.Errorf("set local env var %s (or %s + %s)", c.cfg.APIKeyEnv, c.cfg.UsernameEnv, c.cfg.PasswordEnv)
}

func (c *ImpervaConnector) logout(ctx context.Context, client *http.Client, baseURL, sessionCookie string) {
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, baseURL+"/auth/session", nil)
	if err != nil {
		return
	}
	req.Header.Set("Cookie", sessionCookie)
	resp, err := client.Do(req)
	if err == nil {
		resp.Body.Close()
	}
}

func (c *ImpervaConnector) getJSON(ctx context.Context, client *http.Client, endpoint, sessionCookie string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Cookie", sessionCookie)
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("HTTP %d from %s", resp.StatusCode, endpoint)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(out)
}
