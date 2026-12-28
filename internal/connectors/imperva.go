package connectors

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"

	"github.com/staturix/staturix-collector/internal/config"
	"github.com/staturix/staturix-collector/internal/schema"
)

// ImpervaConnector queries Imperva SecureSphere MX (On-Prem WAF/DAM) using strictly
// read-only configuration and gateway health REST endpoints.
//
// Strictly NEVER accesses HTTP/DB traffic payloads, audit event forensics, or policy write endpoints.
// Site, server group, service, and policy names are discarded in RAM — only numeric aggregates egress.
type impervaScope string

const (
	impervaScopeCombined impervaScope = "combined"
	impervaScopeWAF      impervaScope = "waf"
	impervaScopeDAM      impervaScope = "dam"
)

type ImpervaConnector struct {
	name   string
	scope  impervaScope
	domain string
	cfg    config.ConnectorConfig
	client *http.Client
}

func NewImpervaConnector(domain string, cfg config.ConnectorConfig) *ImpervaConnector {
	return &ImpervaConnector{name: "imperva_waf_dam", scope: impervaScopeCombined, domain: domain, cfg: cfg}
}

func NewImpervaWAFConnector(domain string, cfg config.ConnectorConfig) *ImpervaConnector {
	return &ImpervaConnector{name: "imperva_waf", scope: impervaScopeWAF, domain: domain, cfg: cfg}
}

func NewImpervaDAMConnector(domain string, cfg config.ConnectorConfig) *ImpervaConnector {
	return &ImpervaConnector{name: "imperva_dam", scope: impervaScopeDAM, domain: domain, cfg: cfg}
}

func (c *ImpervaConnector) Name() string {
	if c.name != "" {
		return c.name
	}
	return "imperva_waf_dam"
}
func (c *ImpervaConnector) Domain() string { return c.domain }

type errHTTPStatus struct {
	StatusCode int
	Endpoint   string
}

func (e *errHTTPStatus) Error() string {
	return fmt.Sprintf("HTTP %d from %s", e.StatusCode, e.Endpoint)
}

func isHTTPNotFound(err error) bool {
	var st *errHTTPStatus
	return errors.As(err, &st) && (st.StatusCode == http.StatusNotFound || st.StatusCode == http.StatusMethodNotAllowed)
}

type impervaSessionResp struct {
	SessionID string `json:"session-id"`
}

type impervaGatewayItem struct {
	Status        string `json:"status"`
	GatewayStatus string `json:"gateway-status"`
	Running       *bool  `json:"running"`
}

type impervaGatewaysResp struct {
	Gateways []impervaGatewayItem `json:"gateways"`
}

type impervaSitesRawResp struct {
	Sites []json.RawMessage `json:"sites"`
}

type impervaLegacySiteObj struct {
	ServerGroups []struct {
		Services []json.RawMessage `json:"services"`
	} `json:"server-groups"`
}

type impervaServerGroupsResp struct {
	ServerGroupsDash  []string `json:"server-groups"`
	ServerGroupsCamel []string `json:"serverGroups"`
}

type impervaWebServicesResp struct {
	WebServicesDash  []string `json:"web-services"`
	WebServicesCamel []string `json:"webServices"`
}

type impervaDBServicesResp struct {
	DBServicesDash  []string `json:"db-services"`
	DBServicesCamel []string `json:"dbServices"`
}

type impervaPolicyItem struct {
	Enabled bool   `json:"enabled"`
	Action  string `json:"action"`
}

type impervaPoliciesResp struct {
	Policies []json.RawMessage `json:"policies"`
}

var (
	// Strictly Web Application policies for imperva_waf so L3/L4 firewall rules never mask Alert-Only WAF drift.
	impervaWAFPolicyPaths = []string{
		"/conf/policies/security/webApplicationCustomPolicies",
	}
	impervaDAMPolicyPaths = []string{
		"/conf/policies/security/dbServiceCustomPolicies",
	}
	impervaTypedPolicyPaths = []string{
		"/conf/policies/security/webApplicationCustomPolicies",
		"/conf/policies/security/dbServiceCustomPolicies",
	}
)

func (c *ImpervaConnector) policyPaths() []string {
	switch c.scope {
	case impervaScopeWAF:
		return impervaWAFPolicyPaths
	case impervaScopeDAM:
		return impervaDAMPolicyPaths
	default:
		return impervaTypedPolicyPaths
	}
}

func (c *ImpervaConnector) Collect(ctx context.Context, tenantID, collectorVersion string, mock bool) (*schema.TelemetryEnvelope, error) {
	if mock {
		switch c.scope {
		case impervaScopeWAF:
			return schema.NewEnvelope(tenantID, collectorVersion, c.Name(), c.domain, schema.HealthHealthy, map[string]float64{
				"apps_or_dbs_protected_count":    32,
				"licensed_capacity_utilized_pct": 91.4,
				"gateway_uptime_pct":             99.9,
				"policies_blocking_vs_alert_pct": 94.0,
			}), nil
		case impervaScopeDAM:
			return schema.NewEnvelope(tenantID, collectorVersion, c.Name(), c.domain, schema.HealthHealthy, map[string]float64{
				"apps_or_dbs_protected_count":    18,
				"licensed_capacity_utilized_pct": 90.0,
				"gateway_uptime_pct":             99.8,
				"policies_blocking_vs_alert_pct": 91.0,
			}), nil
		default:
			return schema.NewEnvelope(tenantID, collectorVersion, c.Name(), c.domain, schema.HealthHealthy, map[string]float64{
				"apps_or_dbs_protected_count":    48,
				"licensed_capacity_utilized_pct": 88.5,
				"gateway_uptime_pct":             99.9,
				"policies_blocking_vs_alert_pct": 92.0,
			}), nil
		}
	}

	httpClient := c.client
	if httpClient == nil {
		var err error
		httpClient, err = newVendorHTTPClient(c.cfg)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", c.Name(), err)
		}
	}

	baseURL := strings.TrimRight(c.cfg.BaseURL, "/")
	if baseURL == "" {
		return nil, fmt.Errorf("%s: base_url is required", c.Name())
	}

	sessionCookie, loggedIn, err := c.authenticate(ctx, httpClient, baseURL)
	if err != nil {
		return nil, fmt.Errorf("%s auth failed: %w", c.Name(), err)
	}
	if loggedIn {
		defer c.logout(context.Background(), httpClient, baseURL, sessionCookie)
	}

	// 1. Gateway Health (GET /conf/gateways)
	var gwResp impervaGatewaysResp
	if err := c.getJSON(ctx, httpClient, baseURL+"/conf/gateways", sessionCookie, &gwResp); err != nil {
		return nil, fmt.Errorf("%s gateways query: %w", c.Name(), err)
	}
	if gwResp.Gateways == nil {
		return nil, fmt.Errorf("%s gateways query: missing required 'gateways' array", c.Name())
	}

	// 2. Protected Apps & Databases (hierarchical SecureSphere MX sites -> serverGroups -> webServices / dbServices)
	protectedCount, err := c.countProtectedServices(ctx, httpClient, baseURL, sessionCookie)
	if err != nil {
		return nil, fmt.Errorf("%s sites/services query: %w", c.Name(), err)
	}

	// 3. Security Policies (typed WAF / DAM policy endpoints, with fallback to /conf/policies/security)
	policies, err := c.collectSecurityPolicies(ctx, httpClient, baseURL, sessionCookie)
	if err != nil {
		return nil, fmt.Errorf("%s policies query: %w", c.Name(), err)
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
		if isImpervaGatewayUp(g) {
			gwUp++
		}
	}
	gwAvailPct := clampPct(float64(gwUp) / float64(gwTotal) * 100.0)

	var licenseUtilPct float64
	if c.cfg.LicensedQty > 0 {
		licenseUtilPct = clampPct(float64(protectedCount) / float64(c.cfg.LicensedQty) * 100.0)
	}

	var activePols, blockingPols int
	for _, p := range policies {
		if !p.Enabled {
			continue
		}
		activePols++
		if strings.EqualFold(strings.TrimSpace(p.Action), "block") {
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
	} else if gwAvailPct < 100.0 || blockingPct < 85.0 {
		status = schema.HealthDegraded
	}

	metrics := map[string]float64{
		"gateways_total":                 float64(gwTotal),
		"gateway_uptime_pct":             gwAvailPct,
		"apps_or_dbs_protected_count":    float64(protectedCount),
		"policies_blocking_vs_alert_pct": blockingPct,
	}
	if c.cfg.LicensedQty > 0 {
		metrics["licensed_capacity_utilized_pct"] = licenseUtilPct
	}
	if c.cfg.InScopeAssets > 0 {
		metrics["in_scope_assets"] = float64(c.cfg.InScopeAssets)
		metrics["asset_coverage_pct"] = clampPct(float64(protectedCount) / float64(c.cfg.InScopeAssets) * 100.0)
	}
	return schema.NewEnvelope(tenantID, collectorVersion, c.Name(), c.domain, status, metrics), nil
}

func isImpervaGatewayUp(g impervaGatewayItem) bool {
	rawStatus := strings.TrimSpace(g.Status)
	if rawStatus == "" {
		rawStatus = strings.TrimSpace(g.GatewayStatus)
	}
	if rawStatus != "" {
		switch strings.ToLower(rawStatus) {
		case "running", "up", "active", "connected", "online":
			return true
		default:
			return false
		}
	}
	if g.Running != nil {
		return *g.Running
	}
	return false
}

func (c *ImpervaConnector) countProtectedServices(ctx context.Context, client *http.Client, baseURL, sessionCookie string) (int, error) {
	var sitesResp impervaSitesRawResp
	if err := c.getJSON(ctx, client, baseURL+"/conf/sites", sessionCookie, &sitesResp); err != nil {
		return 0, err
	}

	total := 0
	for _, rawSite := range sitesResp.Sites {
		// Official SecureSphere MX format: {"sites": ["SiteA", "SiteB"]}
		var siteName string
		if err := json.Unmarshal(rawSite, &siteName); err == nil && strings.TrimSpace(siteName) != "" {
			var sgResp impervaServerGroupsResp
			sgURL := baseURL + "/conf/serverGroups/" + url.PathEscape(siteName)
			if err := c.getJSON(ctx, client, sgURL, sessionCookie, &sgResp); err != nil {
				if isHTTPNotFound(err) {
					continue
				}
				return 0, err
			}
			groups := sgResp.ServerGroupsDash
			if len(groups) == 0 {
				groups = sgResp.ServerGroupsCamel
			}
			for _, sgName := range groups {
				if strings.TrimSpace(sgName) == "" {
					continue
				}
				if c.scope != impervaScopeDAM {
					var webResp impervaWebServicesResp
					webURL := baseURL + "/conf/webServices/" + url.PathEscape(siteName) + "/" + url.PathEscape(sgName)
					if err := c.getJSON(ctx, client, webURL, sessionCookie, &webResp); err == nil {
						total += len(webResp.WebServicesDash) + len(webResp.WebServicesCamel)
					} else if !isHTTPNotFound(err) {
						return 0, err
					}
				}

				if c.scope != impervaScopeWAF {
					var dbResp impervaDBServicesResp
					dbURL := baseURL + "/conf/dbServices/" + url.PathEscape(siteName) + "/" + url.PathEscape(sgName)
					if err := c.getJSON(ctx, client, dbURL, sessionCookie, &dbResp); err == nil {
						total += len(dbResp.DBServicesDash) + len(dbResp.DBServicesCamel)
					} else if !isHTTPNotFound(err) {
						return 0, err
					}
				}
			}
			continue
		}

		// Legacy nested-object fallback (used by older aggregator stubs)
		var legacy impervaLegacySiteObj
		if err := json.Unmarshal(rawSite, &legacy); err == nil {
			for _, sg := range legacy.ServerGroups {
				total += len(sg.Services)
			}
		}
	}
	return total, nil
}

func (c *ImpervaConnector) parseRawPolicies(ctx context.Context, client *http.Client, baseURL, relPath, sessionCookie string, rawList []json.RawMessage) ([]impervaPolicyItem, error) {
	var out []impervaPolicyItem
	const maxDetailFetches = 60
	detailFetches := 0

	for _, raw := range rawList {
		// Format A: Inline policy object {"enabled": true, "action": "block"}
		var obj impervaPolicyItem
		if err := json.Unmarshal(raw, &obj); err == nil && (obj.Action != "" || obj.Enabled) {
			out = append(out, obj)
			continue
		}
		// Format B: Official SecureSphere MX policy name string ["PolicyA", "PolicyB"] -> GET <relPath>/<policyName>
		var name string
		if err := json.Unmarshal(raw, &name); err == nil && strings.TrimSpace(name) != "" {
			if detailFetches >= maxDetailFetches {
				break
			}
			detailFetches++
			var detail impervaPolicyItem
			detailURL := baseURL + relPath + "/" + url.PathEscape(name)
			if err := c.getJSON(ctx, client, detailURL, sessionCookie, &detail); err == nil {
				out = append(out, detail)
			}
		}
	}
	return out, nil
}

func (c *ImpervaConnector) collectSecurityPolicies(ctx context.Context, client *http.Client, baseURL, sessionCookie string) ([]impervaPolicyItem, error) {
	var all []impervaPolicyItem

	for _, relPath := range c.policyPaths() {
		var resp impervaPoliciesResp
		err := c.getJSON(ctx, client, baseURL+relPath, sessionCookie, &resp)
		if err != nil {
			if isHTTPNotFound(err) {
				continue
			}
			return nil, err
		}
		if len(resp.Policies) > 0 {
			parsed, err := c.parseRawPolicies(ctx, client, baseURL, relPath, sessionCookie, resp.Policies)
			if err != nil {
				return nil, err
			}
			all = append(all, parsed...)
		}
	}

	if len(all) > 0 {
		return all, nil
	}

	// Fallback to /conf/policies/security if typed custom policy paths are absent or empty
	var fallback impervaPoliciesResp
	if err := c.getJSON(ctx, client, baseURL+"/conf/policies/security", sessionCookie, &fallback); err != nil {
		if isHTTPNotFound(err) {
			return all, nil
		}
		return nil, err
	}
	if fallback.Policies == nil {
		return nil, fmt.Errorf("missing required 'policies' array")
	}
	return c.parseRawPolicies(ctx, client, baseURL, "/conf/policies/security", sessionCookie, fallback.Policies)
}

func normalizeImpervaCookie(raw string) string {
	tok := strings.TrimSpace(raw)
	if tok == "" {
		return ""
	}
	if strings.Contains(tok, "=") {
		return tok
	}
	return "JSESSIONID=" + tok
}

func (c *ImpervaConnector) authenticate(ctx context.Context, client *http.Client, baseURL string) (string, bool, error) {
	if c.cfg.APIKeyEnv != "" {
		if tok := normalizeImpervaCookie(os.Getenv(c.cfg.APIKeyEnv)); tok != "" {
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
			rawBody, err := io.ReadAll(io.LimitReader(resp.Body, 8192))
			if err != nil {
				return "", false, err
			}
			var s impervaSessionResp
			_ = json.Unmarshal(rawBody, &s)
			if cookie := normalizeImpervaCookie(s.SessionID); cookie != "" {
				return cookie, true, nil
			}
			// Fallback to Set-Cookie header (e.g., JSESSIONID=...)
			for _, ck := range resp.Cookies() {
				if strings.EqualFold(ck.Name, "JSESSIONID") && ck.Value != "" {
					return ck.Name + "=" + ck.Value, true, nil
				}
			}
			if cookies := resp.Cookies(); len(cookies) > 0 && cookies[0].Value != "" {
				return cookies[0].Name + "=" + cookies[0].Value, true, nil
			}
			return "", false, fmt.Errorf("empty session-id and no session cookie from Imperva MX")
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
		return &errHTTPStatus{StatusCode: resp.StatusCode, Endpoint: endpoint}
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(out)
}
