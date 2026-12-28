package connectors

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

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
		Status json.RawMessage `json:"status"`
	} `json:"response"`
}

type tenableSCReposResp struct {
	Response []struct {
		IPCount json.RawMessage `json:"ipCount"`
	} `json:"response"`
}

type tenableSCScanResultsResp struct {
	Response struct {
		Usable []struct {
			Status string `json:"status"`
		} `json:"usable"`
		Manageable []struct {
			Status string `json:"status"`
		} `json:"manageable"`
	} `json:"response"`
}

type tenableIOAssetsResp struct {
	Total *int `json:"total"`
}

type tenableIOScannersResp struct {
	Scanners []struct {
		Status string `json:"status"`
	} `json:"scanners"`
}

type tenableIOScansResp struct {
	Scans []struct {
		Status string `json:"status"`
	} `json:"scans"`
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

func parseFlexibleInt(raw json.RawMessage) int {
	trimmed := strings.TrimSpace(string(raw))
	if trimmed == "" || trimmed == "null" {
		return 0
	}
	trimmed = strings.Trim(trimmed, `"`)
	n, err := strconv.Atoi(trimmed)
	if err != nil || n < 0 {
		return 0
	}
	return n
}

func isTenableSCScannerWorking(raw json.RawMessage) bool {
	s := strings.Trim(strings.TrimSpace(string(raw)), `"`)
	if strings.EqualFold(s, "working") || strings.EqualFold(s, "on") || strings.EqualFold(s, "updating plugins") {
		return true
	}
	if n, err := strconv.Atoi(s); err == nil && n > 0 {
		// Tenable.sc status bitmask: bit 0 (1) = Working; 16384 = Updating Plugins (transient healthy state)
		return (n&1) == 1 || (n&16384) == 16384
	}
	return false
}

func (c *TenableConnector) collectTenableSC(ctx context.Context, client *http.Client, baseURL, accessKey, secretKey, tenantID, version string) (*schema.TelemetryEnvelope, error) {
	authHeader := fmt.Sprintf("accesskey=%s; secretkey=%s;", accessKey, secretKey)

	var scResp tenableSCScannersResp
	if err := c.getJSON(ctx, client, baseURL+"/scanner?fields=status", "x-apikey", authHeader, &scResp); err != nil {
		return nil, fmt.Errorf("tenable.sc scanners query: %w", err)
	}
	if scResp.Response == nil {
		return nil, fmt.Errorf("tenable.sc scanners query: missing required 'response' array")
	}

	var repoResp tenableSCReposResp
	if err := c.getJSON(ctx, client, baseURL+"/repository?fields=ipCount", "x-apikey", authHeader, &repoResp); err != nil {
		return nil, fmt.Errorf("tenable.sc repositories query: %w", err)
	}

	since30d := time.Now().UTC().Add(-30 * 24 * time.Hour).Unix()
	var srResp tenableSCScanResultsResp
	if err := c.getJSON(ctx, client, fmt.Sprintf("%s/scanResult?fields=status&startTime=%d", baseURL, since30d), "x-apikey", authHeader, &srResp); err != nil {
		return nil, fmt.Errorf("tenable.sc scanResult query: %w", err)
	}

	scTotal := len(scResp.Response)
	if scTotal == 0 {
		return schema.NewFailureEnvelope(
			tenantID, version, c.Name(), c.domain,
			schema.OutcomeInvalid, schema.HealthUnknown, "no_scanners_reported",
		), nil
	}

	var scUp int
	for _, s := range scResp.Response {
		if isTenableSCScannerWorking(s.Status) {
			scUp++
		}
	}
	scannersOnlinePct := clampPct(float64(scUp) / float64(scTotal) * 100.0)

	var totalAssets int
	for _, r := range repoResp.Response {
		totalAssets += parseFlexibleInt(r.IPCount)
	}

	var scansTotal, scansCompleted int
	scanList := srResp.Response.Usable
	if len(scanList) == 0 {
		scanList = srResp.Response.Manageable
	}
	for _, sr := range scanList {
		scansTotal++
		if strings.EqualFold(sr.Status, "Completed") {
			scansCompleted++
		}
	}
	var scanCompletionPct float64
	if scansTotal > 0 {
		scanCompletionPct = clampPct(float64(scansCompleted) / float64(scansTotal) * 100.0)
	}

	var licenseUtilPct float64
	if c.cfg.LicensedQty > 0 {
		licenseUtilPct = clampPct(float64(totalAssets) / float64(c.cfg.LicensedQty) * 100.0)
	}

	status := schema.HealthHealthy
	if scUp == 0 {
		status = schema.HealthOffline
	} else if scannersOnlinePct < 100.0 || scansTotal == 0 || scanCompletionPct < 90.0 {
		status = schema.HealthDegraded
	}

	metrics := map[string]float64{
		"assets_scanned_30d":       float64(totalAssets),
		"scanners_online_pct":      scannersOnlinePct,
		"scan_completion_rate_pct": scanCompletionPct,
	}
	if c.cfg.LicensedQty > 0 {
		metrics["assets_licensed"] = float64(c.cfg.LicensedQty)
		metrics["licenses_utilized_pct"] = licenseUtilPct
	}
	if c.cfg.InScopeAssets > 0 {
		metrics["in_scope_assets"] = float64(c.cfg.InScopeAssets)
		metrics["asset_coverage_pct"] = clampPct(float64(totalAssets) / float64(c.cfg.InScopeAssets) * 100.0)
	}
	return schema.NewEnvelope(tenantID, version, c.Name(), c.domain, status, metrics), nil
}

func (c *TenableConnector) collectTenableIO(ctx context.Context, client *http.Client, baseURL, accessKey, secretKey, tenantID, version string) (*schema.TelemetryEnvelope, error) {
	authHeader := fmt.Sprintf("accessKey=%s; secretKey=%s", accessKey, secretKey)

	// Prefer /workbenches/assets?date_range=30 (aligned with 30-day exposure window); fallback to /assets on 404.
	var assetsResp tenableIOAssetsResp
	err := c.getJSON(ctx, client, baseURL+"/workbenches/assets?date_range=30", "X-ApiKeys", authHeader, &assetsResp)
	if err != nil && isHTTPNotFound(err) {
		err = c.getJSON(ctx, client, baseURL+"/assets", "X-ApiKeys", authHeader, &assetsResp)
	}
	if err != nil {
		return nil, fmt.Errorf("tenable.io assets query: %w", err)
	}
	if assetsResp.Total == nil {
		return nil, fmt.Errorf("tenable.io assets query: missing required 'total' field")
	}

	var scResp tenableIOScannersResp
	if err := c.getJSON(ctx, client, baseURL+"/scanners", "X-ApiKeys", authHeader, &scResp); err != nil {
		return nil, fmt.Errorf("tenable.io scanners query: %w", err)
	}
	if scResp.Scanners == nil {
		return nil, fmt.Errorf("tenable.io scanners query: missing required 'scanners' array")
	}

	scTotal := len(scResp.Scanners)
	if scTotal == 0 {
		return schema.NewFailureEnvelope(
			tenantID, version, c.Name(), c.domain,
			schema.OutcomeInvalid, schema.HealthUnknown, "no_scanners_reported",
		), nil
	}

	var scUp int
	for _, s := range scResp.Scanners {
		if strings.EqualFold(s.Status, "on") {
			scUp++
		}
	}
	scannersOnlinePct := clampPct(float64(scUp) / float64(scTotal) * 100.0)

	// Query Tenable.io /scans to populate scan_completion_rate_pct (powers CBK-VUL-01).
	var scansTotal, scansCompleted int
	var scansResp tenableIOScansResp
	if err := c.getJSON(ctx, client, baseURL+"/scans", "X-ApiKeys", authHeader, &scansResp); err == nil {
		for _, sc := range scansResp.Scans {
			st := strings.ToLower(strings.TrimSpace(sc.Status))
			if st == "" || st == "empty" || st == "draft" {
				continue
			}
			scansTotal++
			if st == "completed" {
				scansCompleted++
			}
		}
	}

	totalAssets := *assetsResp.Total
	if totalAssets < 0 {
		totalAssets = 0
	}
	var licenseUtilPct float64
	if c.cfg.LicensedQty > 0 {
		licenseUtilPct = clampPct(float64(totalAssets) / float64(c.cfg.LicensedQty) * 100.0)
	}

	status := schema.HealthHealthy
	if scUp == 0 {
		status = schema.HealthOffline
	} else if scannersOnlinePct < 100.0 || totalAssets == 0 {
		status = schema.HealthDegraded
	}

	metrics := map[string]float64{
		"assets_scanned_30d":  float64(totalAssets),
		"scanners_online_pct": scannersOnlinePct,
	}
	if scansTotal > 0 {
		scanCompletionPct := clampPct(float64(scansCompleted) / float64(scansTotal) * 100.0)
		metrics["scan_completion_rate_pct"] = scanCompletionPct
		if status == schema.HealthHealthy && scanCompletionPct < 90.0 {
			status = schema.HealthDegraded
		}
	}
	if c.cfg.LicensedQty > 0 {
		metrics["assets_licensed"] = float64(c.cfg.LicensedQty)
		metrics["licenses_utilized_pct"] = licenseUtilPct
	}
	if c.cfg.InScopeAssets > 0 {
		metrics["in_scope_assets"] = float64(c.cfg.InScopeAssets)
		metrics["asset_coverage_pct"] = clampPct(float64(totalAssets) / float64(c.cfg.InScopeAssets) * 100.0)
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
		return &errHTTPStatus{StatusCode: resp.StatusCode, Endpoint: endpoint}
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 32<<20)).Decode(out)
}
