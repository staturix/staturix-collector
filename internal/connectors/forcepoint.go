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

// ForcepointConnector queries Forcepoint Security Manager (FSM) DLP REST API (/dlp/rest/v1)
// using strictly read-only deployment health and policy enforcement endpoints.
// Also supports bank-side summary-proxy endpoints (/system/health, /endpoints/summary, /policies/summary).
//
// Strictly NEVER queries /incidents, DLP forensic evidence, matched text, or user identities.
type ForcepointConnector struct {
	domain string
	cfg    config.ConnectorConfig
	client *http.Client
}

func NewForcepointConnector(domain string, cfg config.ConnectorConfig) *ForcepointConnector {
	return &ForcepointConnector{domain: domain, cfg: cfg}
}

func (c *ForcepointConnector) Name() string   { return "forcepoint_dlp" }
func (c *ForcepointConnector) Domain() string { return c.domain }

type fpAuthResp struct {
	AccessToken string `json:"access_token"`
}

type fpDeployStatusResp struct {
	Status           string `json:"status"`
	DeploymentStatus string `json:"deployment_status"`
	Components       []struct {
		Status string `json:"status"`
	} `json:"components"`
}

type fpEnabledPolicyNamesResp struct {
	PolicyNames []string `json:"policyNames"`
	Policies    []string `json:"policies"`
}

type fpSeverityActionResp struct {
	Rules []struct {
		Enabled *bool  `json:"enabled"`
		Action  string `json:"action"`
	} `json:"rules"`
}

type fpHealthResp struct {
	PolicyEngineUptimePct *float64 `json:"policy_engine_uptime_pct"`
	Status                string   `json:"status"`
}

type fpEndpointsSummaryResp struct {
	Active7d         *int `json:"active_7d"`
	Stale30d         int  `json:"stale_30d"`
	VersionCompliant int  `json:"version_compliant"`
}

type fpPoliciesSummaryResp struct {
	BlockingMode  int `json:"blocking_mode"`
	AuditOnlyMode int `json:"audit_only_mode"`
}

func (c *ForcepointConnector) Collect(ctx context.Context, tenantID, collectorVersion string, mock bool) (*schema.TelemetryEnvelope, error) {
	if mock {
		return schema.NewEnvelope(tenantID, collectorVersion, c.Name(), c.domain, schema.HealthDegraded, map[string]float64{
			"endpoints_active_7d":            3570,
			"endpoints_licensed":             4200,
			"licenses_utilized_pct":          85.0,
			"policy_engine_uptime_pct":       99.4,
			"policies_blocking_vs_audit_pct": 78.6,
			"agent_version_compliant_pct":    81.2,
		}), nil
	}

	httpClient := c.client
	if httpClient == nil {
		var err error
		httpClient, err = newVendorHTTPClient(c.cfg)
		if err != nil {
			return nil, fmt.Errorf("forcepoint_dlp: %w", err)
		}
	}

	baseURL := strings.TrimRight(c.cfg.BaseURL, "/")
	if baseURL == "" {
		return nil, fmt.Errorf("forcepoint_dlp: base_url is required")
	}

	token, err := c.authenticate(ctx, httpClient, baseURL)
	if err != nil {
		return nil, fmt.Errorf("forcepoint_dlp auth failed: %w", err)
	}

	// 1. Policy Engine / Deployment Health (official GET /deploy/status, fallback /system/health)
	engineUptimePct, engineState, err := c.fetchEngineHealth(ctx, httpClient, baseURL, token)
	if err != nil {
		return nil, fmt.Errorf("forcepoint_dlp health query: %w", err)
	}

	// 2. Policy Blocking vs. Audit-Only Enforcement (official GET /policy/rules/severity-action, fallback /policies/summary)
	blockingPols, totalPols, err := c.fetchPolicyEnforcement(ctx, httpClient, baseURL, token)
	if err != nil {
		return nil, fmt.Errorf("forcepoint_dlp policies query: %w", err)
	}
	if totalPols == 0 {
		return schema.NewFailureEnvelope(
			tenantID, collectorVersion, c.Name(), c.domain,
			schema.OutcomeInvalid, schema.HealthUnknown, "no_active_policies_reported",
		), nil
	}
	blockingPct := clampPct(float64(blockingPols) / float64(totalPols) * 100.0)

	metrics := map[string]float64{
		"policy_engine_uptime_pct":       clampPct(engineUptimePct),
		"policies_blocking_vs_audit_pct": blockingPct,
	}

	// 3. Optional Endpoint Agent Summary (supported via /endpoints/summary proxy; skipped cleanly on 404 for stock FSM)
	var epResp fpEndpointsSummaryResp
	epErr := c.getJSON(ctx, httpClient, baseURL+"/endpoints/summary", token, &epResp)
	var agentVersionCompliantPct float64
	hasEndpointMetrics := false
	if epErr == nil && epResp.Active7d != nil {
		hasEndpointMetrics = true
		active7d := *epResp.Active7d
		if active7d < 0 {
			active7d = 0
		}
		stale30d := epResp.Stale30d
		if stale30d < 0 {
			stale30d = 0
		}
		var licenseUtilPct float64
		if c.cfg.LicensedQty > 0 {
			licenseUtilPct = clampPct(float64(active7d) / float64(c.cfg.LicensedQty) * 100.0)
		}
		if active7d > 0 {
			agentVersionCompliantPct = clampPct(float64(epResp.VersionCompliant) / float64(active7d) * 100.0)
		}
		metrics["endpoints_active_7d"] = float64(active7d)
		metrics["endpoints_stale_30d"] = float64(stale30d)
		if c.cfg.LicensedQty > 0 {
			metrics["endpoints_licensed"] = float64(c.cfg.LicensedQty)
			metrics["licenses_utilized_pct"] = licenseUtilPct
		}
		if c.cfg.InScopeAssets > 0 {
			metrics["in_scope_assets"] = float64(c.cfg.InScopeAssets)
			metrics["asset_coverage_pct"] = clampPct(float64(active7d) / float64(c.cfg.InScopeAssets) * 100.0)
		}
		metrics["agent_version_compliant_pct"] = agentVersionCompliantPct
	} else if epErr != nil && !isHTTPNotFound(epErr) {
		return nil, fmt.Errorf("forcepoint_dlp endpoints summary query: %w", epErr)
	}

	status := schema.HealthHealthy
	if engineState == "DOWN" || engineUptimePct == 0 {
		status = schema.HealthOffline
	} else if engineState == "DEGRADED" || engineUptimePct < 98.0 || blockingPct < 85.0 || (hasEndpointMetrics && agentVersionCompliantPct < 85.0) {
		status = schema.HealthDegraded
	}

	return schema.NewEnvelope(tenantID, collectorVersion, c.Name(), c.domain, status, metrics), nil
}

func (c *ForcepointConnector) authenticate(ctx context.Context, client *http.Client, baseURL string) (string, error) {
	// Mode 1: Pre-supplied JWT Bearer token via APIKeyEnv
	if c.cfg.APIKeyEnv != "" {
		if tok := strings.TrimSpace(os.Getenv(c.cfg.APIKeyEnv)); tok != "" {
			return tok, nil
		}
	}

	// Mode 2: Official Forcepoint DLP FSM JWT Login (POST /dlp/rest/v1/auth/access-token)
	if c.cfg.UsernameEnv != "" && c.cfg.PasswordEnv != "" {
		user := os.Getenv(c.cfg.UsernameEnv)
		pass := os.Getenv(c.cfg.PasswordEnv)
		if user != "" && pass != "" {
			payload, _ := json.Marshal(map[string]string{
				"username": user,
				"password": pass,
			})
			req, err := http.NewRequestWithContext(ctx, http.MethodPost, baseURL+"/auth/access-token", bytes.NewReader(payload))
			if err != nil {
				return "", err
			}
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Accept", "application/json")
			resp, err := client.Do(req)
			if err != nil {
				return "", err
			}
			defer resp.Body.Close()
			if resp.StatusCode < 200 || resp.StatusCode >= 300 {
				return "", fmt.Errorf("auth/access-token returned HTTP %d", resp.StatusCode)
			}
			var out fpAuthResp
			if err := json.NewDecoder(io.LimitReader(resp.Body, 16384)).Decode(&out); err != nil {
				return "", err
			}
			if strings.TrimSpace(out.AccessToken) == "" {
				return "", fmt.Errorf("empty access_token from Forcepoint FSM")
			}
			return strings.TrimSpace(out.AccessToken), nil
		}
	}

	return "", fmt.Errorf("set local env var %s (or %s + %s)", c.cfg.APIKeyEnv, c.cfg.UsernameEnv, c.cfg.PasswordEnv)
}

func (c *ForcepointConnector) fetchEngineHealth(ctx context.Context, client *http.Client, baseURL, token string) (float64, string, error) {
	// Official Forcepoint FSM endpoint: GET /deploy/status
	var deployResp fpDeployStatusResp
	err := c.getJSON(ctx, client, baseURL+"/deploy/status", token, &deployResp)
	if err == nil {
		if len(deployResp.Components) > 0 {
			var up int
			for _, comp := range deployResp.Components {
				if isForcepointStatusHealthy(comp.Status) {
					up++
				}
			}
			pct := clampPct(float64(up) / float64(len(deployResp.Components)) * 100.0)
			if up == 0 {
				return 0, "DOWN", nil
			}
			if up < len(deployResp.Components) {
				return pct, "DEGRADED", nil
			}
			return pct, "UP", nil
		}
		deployState := strings.TrimSpace(deployResp.DeploymentStatus)
		if deployState == "" {
			deployState = strings.TrimSpace(deployResp.Status)
		}
		if deployState != "" {
			if isForcepointStatusHealthy(deployState) {
				return 100.0, "UP", nil
			}
			if strings.EqualFold(deployState, "FAILED") || strings.EqualFold(deployState, "DOWN") {
				return 0.0, "DOWN", nil
			}
			return 75.0, "DEGRADED", nil
		}
	} else if !isHTTPNotFound(err) {
		return 0, "", err
	}

	// Fallback: summary proxy GET /system/health
	var healthResp fpHealthResp
	if err := c.getJSON(ctx, client, baseURL+"/system/health", token, &healthResp); err != nil {
		return 0, "", err
	}
	if healthResp.PolicyEngineUptimePct == nil {
		return 0, "", fmt.Errorf("missing policy_engine_uptime_pct in /system/health")
	}
	state := "UP"
	if strings.EqualFold(healthResp.Status, "DOWN") {
		state = "DOWN"
	} else if strings.EqualFold(healthResp.Status, "DEGRADED") {
		state = "DEGRADED"
	}
	return *healthResp.PolicyEngineUptimePct, state, nil
}

func isForcepointStatusHealthy(st string) bool {
	switch strings.ToLower(strings.TrimSpace(st)) {
	case "up", "running", "deployed", "synced", "success", "healthy", "completed", "no_pending_deployment", "in_progress":
		return true
	default:
		return false
	}
}

func isForcepointBlockingAction(action string) bool {
	act := strings.ToLower(strings.TrimSpace(action))
	for _, kw := range []string{"block", "quarantine", "drop", "prevent", "deny", "encrypt"} {
		if strings.Contains(act, kw) {
			return true
		}
	}
	return false
}

func (c *ForcepointConnector) fetchPolicyEnforcement(ctx context.Context, client *http.Client, baseURL, token string) (int, int, error) {
	// 1. Official Forcepoint FSM flow: GET /policy/enabled-names?type=dlp -> GET /policy/rules/severity-action?policyName=<name>
	var namesResp fpEnabledPolicyNamesResp
	if err := c.getJSON(ctx, client, baseURL+"/policy/enabled-names?type=dlp", token, &namesResp); err == nil {
		policyNames := namesResp.PolicyNames
		if len(policyNames) == 0 {
			policyNames = namesResp.Policies
		}
		if len(policyNames) > 0 {
			var blocking, total int
			const maxPolicies = 50
			for i, name := range policyNames {
				if i >= maxPolicies {
					break
				}
				var rulesResp fpSeverityActionResp
				ep := baseURL + "/policy/rules/severity-action?policyName=" + url.QueryEscape(name)
				if err := c.getJSON(ctx, client, ep, token, &rulesResp); err == nil && rulesResp.Rules != nil {
					for _, r := range rulesResp.Rules {
						if r.Enabled != nil && !*r.Enabled {
							continue
						}
						total++
						if isForcepointBlockingAction(r.Action) {
							blocking++
						}
					}
				}
			}
			if total > 0 {
				return blocking, total, nil
			}
		}
	}

	// 2. Direct /policy/rules/severity-action (used by FSM aggregates & local stub)
	var rulesResp fpSeverityActionResp
	err := c.getJSON(ctx, client, baseURL+"/policy/rules/severity-action", token, &rulesResp)
	if err == nil && rulesResp.Rules != nil {
		var blocking, total int
		for _, r := range rulesResp.Rules {
			if r.Enabled != nil && !*r.Enabled {
				continue
			}
			total++
			if isForcepointBlockingAction(r.Action) {
				blocking++
			}
		}
		return blocking, total, nil
	} else if err != nil && !isHTTPNotFound(err) {
		return 0, 0, err
	}

	// 3. Fallback: summary proxy GET /policies/summary
	var polResp fpPoliciesSummaryResp
	if err := c.getJSON(ctx, client, baseURL+"/policies/summary", token, &polResp); err != nil {
		return 0, 0, err
	}
	return polResp.BlockingMode, polResp.BlockingMode + polResp.AuditOnlyMode, nil
}

func (c *ForcepointConnector) getJSON(ctx context.Context, client *http.Client, endpoint, token string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return &errHTTPStatus{StatusCode: resp.StatusCode, Endpoint: endpoint}
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 2<<20)).Decode(out)
}
