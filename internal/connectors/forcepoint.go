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

// ForcepointConnector queries Forcepoint Security Manager (FSM) DLP REST API using
// strictly read-only system health, endpoint summary, and policy enforcement endpoints.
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

type fpHealthResp struct {
	PolicyEngineUptimePct float64 `json:"policy_engine_uptime_pct"`
	Status                string  `json:"status"`
}

type fpEndpointsSummaryResp struct {
	Active7d         int `json:"active_7d"`
	Stale30d         int `json:"stale_30d"`
	VersionCompliant int `json:"version_compliant"`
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

	token := strings.TrimSpace(os.Getenv(c.cfg.APIKeyEnv))
	if token == "" {
		return nil, fmt.Errorf("forcepoint_dlp: missing local env var %s", c.cfg.APIKeyEnv)
	}

	var healthResp fpHealthResp
	if err := c.getJSON(ctx, httpClient, baseURL+"/system/health", token, &healthResp); err != nil {
		return nil, fmt.Errorf("forcepoint_dlp health query: %w", err)
	}

	var epResp fpEndpointsSummaryResp
	if err := c.getJSON(ctx, httpClient, baseURL+"/endpoints/summary", token, &epResp); err != nil {
		return nil, fmt.Errorf("forcepoint_dlp endpoints summary query: %w", err)
	}

	var polResp fpPoliciesSummaryResp
	if err := c.getJSON(ctx, httpClient, baseURL+"/policies/summary", token, &polResp); err != nil {
		return nil, fmt.Errorf("forcepoint_dlp policies summary query: %w", err)
	}

	var licenseUtilPct float64
	if c.cfg.LicensedQty > 0 {
		licenseUtilPct = clampPct(float64(epResp.Active7d) / float64(c.cfg.LicensedQty) * 100.0)
	}

	agentVersionCompliantPct := 100.0
	if epResp.Active7d > 0 {
		agentVersionCompliantPct = clampPct(float64(epResp.VersionCompliant) / float64(epResp.Active7d) * 100.0)
	}

	totalPols := polResp.BlockingMode + polResp.AuditOnlyMode
	blockingPct := 100.0
	if totalPols > 0 {
		blockingPct = clampPct(float64(polResp.BlockingMode) / float64(totalPols) * 100.0)
	}

	status := schema.HealthHealthy
	if strings.EqualFold(healthResp.Status, "DOWN") {
		status = schema.HealthOffline
	} else if strings.EqualFold(healthResp.Status, "DEGRADED") || blockingPct < 80.0 || agentVersionCompliantPct < 85.0 {
		status = schema.HealthDegraded
	}

	metrics := map[string]float64{
		"endpoints_active_7d":            float64(epResp.Active7d),
		"endpoints_stale_30d":            float64(epResp.Stale30d),
		"endpoints_licensed":             float64(c.cfg.LicensedQty),
		"licenses_utilized_pct":          licenseUtilPct,
		"policy_engine_uptime_pct":       clampPct(healthResp.PolicyEngineUptimePct),
		"policies_blocking_vs_audit_pct": blockingPct,
		"agent_version_compliant_pct":    agentVersionCompliantPct,
	}
	return schema.NewEnvelope(tenantID, collectorVersion, c.Name(), c.domain, status, metrics), nil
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
		return fmt.Errorf("HTTP %d from %s", resp.StatusCode, endpoint)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 2<<20)).Decode(out)
}
