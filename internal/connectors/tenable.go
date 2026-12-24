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

// TenableConnector supports both Tenable.sc (On-Prem Edge Collector) and Tenable.io (Cloud Pull)
// using strictly read-only API keys (x-apikey / X-ApiKeys).
//
// Strictly NEVER launches scans, accesses scan credentials, or exports raw host/IP lists.
type TenableConnector struct {
	domain string
	cfg    config.ConnectorConfig
	client *http.Client
}

func NewTenableConnector(domain string, cfg config.ConnectorConfig) *TenableConnector {
	return &TenableConnector{domain: domain, cfg: cfg}
}

func (c *TenableConnector) Name() string   { return "tenable_exposure" }
func (c *TenableConnector) Domain() string { return c.domain }

type tenableSCScannersResp struct {
	Response []struct {
		Status string `json:"status"`
	} `json:"response"`
}

type tenableSCReposResp struct {
	Response []struct {
		IPCount string `json:"ipCount"`
	} `json:"response"`
}

type tenableSCScanResultsResp struct {
	Response struct {
		Usable []struct {
			Status string `json:"status"`
		} `json:"usable"`
	} `json:"response"`
}

type tenableIOAssetsResp struct {
	Total int `json:"total"`
}

type tenableIOScannersResp struct {
	Scanners []struct {
		Status string `json:"status"`
	} `json:"scanners"`
}

func (c *TenableConnector) Collect(ctx context.Context, tenantID, collectorVersion string, mock bool) (*schema.TelemetryEnvelope, error) {
	if mock {
		return schema.NewEnvelope(tenantID, collectorVersion, c.Name(), c.domain, schema.HealthHealthy, map[string]float64{
			"assets_scanned_30d":              3890,
			"assets_licensed":                 4200,
			"licenses_utilized_pct":           92.6,
			"scanners_online_pct":             100.0,
			"scan_completion_rate_pct":        96.4,
			"assets_without_critical_vpr_pct": 91.3,
		}), nil
	}

	httpClient := c.client
	if httpClient == nil {
		var err error
		httpClient, err = newVendorHTTPClient(c.cfg)
		if err != nil {
			return nil, fmt.Errorf("tenable_exposure: %w", err)
		}
	}

	baseURL := strings.TrimRight(c.cfg.BaseURL, "/")
	if baseURL == "" {
		return nil, fmt.Errorf("tenable_exposure: base_url is required")
	}

	accessKey := strings.TrimSpace(os.Getenv(c.cfg.AccessKeyEnv))
	secretKey := strings.TrimSpace(os.Getenv(c.cfg.SecretKeyEnv))
	if accessKey == "" || secretKey == "" {
		return nil, fmt.Errorf("tenable_exposure: missing local env vars %s and/or %s", c.cfg.AccessKeyEnv, c.cfg.SecretKeyEnv)
	}

	if c.cfg.IngestionMode == config.ModeCloudPull {
		return c.collectTenableIO(ctx, httpClient, baseURL, accessKey, secretKey, tenantID, collectorVersion)
	}
	return c.collectTenableSC(ctx, httpClient, baseURL, accessKey, secretKey, tenantID, collectorVersion)
}

func (c *TenableConnector) collectTenableSC(ctx context.Context, client *http.Client, baseURL, accessKey, secretKey, tenantID, version string) (*schema.TelemetryEnvelope, error) {
	authHeader := fmt.Sprintf("accesskey=%s; secretkey=%s;", accessKey, secretKey)

	var scResp tenableSCScannersResp
	if err := c.getJSON(ctx, client, baseURL+"/scanner?fields=status", "x-apikey", authHeader, &scResp); err != nil {
		return nil, fmt.Errorf("tenable.sc scanners query: %w", err)
	}

	var repoResp tenableSCReposResp
	if err := c.getJSON(ctx, client, baseURL+"/repository?fields=ipCount", "x-apikey", authHeader, &repoResp); err != nil {
		return nil, fmt.Errorf("tenable.sc repositories query: %w", err)
	}

	var srResp tenableSCScanResultsResp
	if err := c.getJSON(ctx, client, baseURL+"/scanResult?fields=status", "x-apikey", authHeader, &srResp); err != nil {
		return nil, fmt.Errorf("tenable.sc scanResult query: %w", err)
	}

	var scTotal, scUp int
	for _, s := range scResp.Response {
		scTotal++
		if s.Status == "1" || strings.EqualFold(s.Status, "working") || strings.EqualFold(s.Status, "on") {
			scUp++
		}
	}
	scannersOnlinePct := 100.0
	if scTotal > 0 {
		scannersOnlinePct = clampPct(float64(scUp) / float64(scTotal) * 100.0)
	}

	var totalAssets int
	for _, r := range repoResp.Response {
		var n int
		_, _ = fmt.Sscanf(r.IPCount, "%d", &n)
		totalAssets += n
	}

	var scansTotal, scansCompleted int
	for _, sr := range srResp.Response.Usable {
		scansTotal++
		if strings.EqualFold(sr.Status, "Completed") {
			scansCompleted++
		}
	}
	scanCompletionPct := 100.0
	if scansTotal > 0 {
		scanCompletionPct = clampPct(float64(scansCompleted) / float64(scansTotal) * 100.0)
	}

	var licenseUtilPct float64
	if c.cfg.LicensedQty > 0 {
		licenseUtilPct = clampPct(float64(totalAssets) / float64(c.cfg.LicensedQty) * 100.0)
	}

	status := schema.HealthHealthy
	if scTotal > 0 && scUp == 0 {
		status = schema.HealthOffline
	} else if scannersOnlinePct < 100.0 || scanCompletionPct < 85.0 {
		status = schema.HealthDegraded
	}

	metrics := map[string]float64{
		"assets_scanned_30d":       float64(totalAssets),
		"assets_licensed":          float64(c.cfg.LicensedQty),
		"licenses_utilized_pct":    licenseUtilPct,
		"scanners_online_pct":      scannersOnlinePct,
		"scan_completion_rate_pct": scanCompletionPct,
	}
	return schema.NewEnvelope(tenantID, version, c.Name(), c.domain, status, metrics), nil
}

func (c *TenableConnector) collectTenableIO(ctx context.Context, client *http.Client, baseURL, accessKey, secretKey, tenantID, version string) (*schema.TelemetryEnvelope, error) {
	authHeader := fmt.Sprintf("accessKey=%s; secretKey=%s", accessKey, secretKey)

	var assetsResp tenableIOAssetsResp
	if err := c.getJSON(ctx, client, baseURL+"/assets?limit=1", "X-ApiKeys", authHeader, &assetsResp); err != nil {
		return nil, fmt.Errorf("tenable.io assets query: %w", err)
	}

	var scResp tenableIOScannersResp
	if err := c.getJSON(ctx, client, baseURL+"/scanners", "X-ApiKeys", authHeader, &scResp); err != nil {
		return nil, fmt.Errorf("tenable.io scanners query: %w", err)
	}

	var scTotal, scUp int
	for _, s := range scResp.Scanners {
		scTotal++
		if strings.EqualFold(s.Status, "on") {
			scUp++
		}
	}
	scannersOnlinePct := 100.0
	if scTotal > 0 {
		scannersOnlinePct = clampPct(float64(scUp) / float64(scTotal) * 100.0)
	}

	var licenseUtilPct float64
	if c.cfg.LicensedQty > 0 {
		licenseUtilPct = clampPct(float64(assetsResp.Total) / float64(c.cfg.LicensedQty) * 100.0)
	}

	status := schema.HealthHealthy
	if scTotal > 0 && scUp == 0 {
		status = schema.HealthOffline
	} else if scannersOnlinePct < 100.0 {
		status = schema.HealthDegraded
	}

	metrics := map[string]float64{
		"assets_scanned_30d":    float64(assetsResp.Total),
		"assets_licensed":       float64(c.cfg.LicensedQty),
		"licenses_utilized_pct": licenseUtilPct,
		"scanners_online_pct":   scannersOnlinePct,
	}
	return schema.NewEnvelope(tenantID, version, c.Name(), c.domain, status, metrics), nil
}

func (c *TenableConnector) getJSON(ctx context.Context, client *http.Client, endpoint, hdrName, hdrVal string, out any) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return err
	}
	req.Header.Set(hdrName, hdrVal)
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
