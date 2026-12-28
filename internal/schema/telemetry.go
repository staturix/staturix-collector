package schema

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"regexp"
	"strings"
	"time"
)

const SchemaVersion = "1.3"

type HealthStatus string

const (
	HealthHealthy  HealthStatus = "HEALTHY"
	HealthDegraded HealthStatus = "DEGRADED"
	HealthOffline  HealthStatus = "OFFLINE"
	HealthUnknown  HealthStatus = "UNKNOWN"
)

type CollectionOutcome string

const (
	OutcomeSuccess     CollectionOutcome = "SUCCESS"
	OutcomeUnavailable CollectionOutcome = "UNAVAILABLE"
	OutcomeInvalid     CollectionOutcome = "INVALID"
)

// TelemetryEnvelope is the strict, zero-PII wire contract transmitted to Staturix.
// Any field not explicitly defined here is never serialized.

type TelemetryEnvelope struct {
	SchemaVersion     string             `json:"schema_version"`
	TenantID          string             `json:"tenant_id"`
	CollectorVersion  string             `json:"collector_version"`
	TimestampUTC      string             `json:"timestamp_utc"`
	Connector         string             `json:"connector"`
	Domain            string             `json:"domain"`
	Outcome           CollectionOutcome  `json:"outcome"`
	StatusReason      string             `json:"status_reason,omitempty"`
	HealthStatus      HealthStatus       `json:"health_status"`
	Metrics           map[string]float64 `json:"metrics"`
	PIIFieldsIncluded int                `json:"pii_fields_included"`
	RawEventsIncluded int                `json:"raw_events_included"`
}

var identifier = regexp.MustCompile(`^tnt_[a-z0-9_]{1,96}$`)
var version = regexp.MustCompile(`^[a-zA-Z0-9._-]{1,64}$`)
var reason = regexp.MustCompile(`^[a-z0-9_]{1,96}$`)
var domains = map[string]string{
	"cyberark_pvwa":      "Identity (PAM)",
	"imperva_waf":        "AppSec & Perimeter",
	"imperva_dam":        "Data & DB Security",
	"imperva_waf_dam":    "AppSec & Data",
	"tenable_exposure":   "Exposure Management",
	"forcepoint_dlp":     "Data Security (DLP)",
	"crowdstrike_falcon": "Endpoint / XDR",
	"entra_id_directory": "Asset & Identity Discovery",
	"active_directory":   "Asset & Identity Discovery",
}
var metricNames = map[string]string{
	"cyberark_pvwa":      "privileged_accounts_vaulted_pct safes_monitored licenses_utilized_pct cpm_rotation_success_pct psm_session_recording_uptime_pct accounts_failed_rotation_count accounts_compliant_policy_pct total_vaulted_accounts in_scope_assets asset_coverage_pct",
	"imperva_waf":        "apps_or_dbs_protected_count licensed_capacity_utilized_pct gateway_uptime_pct policies_blocking_vs_alert_pct gateways_total in_scope_assets asset_coverage_pct",
	"imperva_dam":        "apps_or_dbs_protected_count licensed_capacity_utilized_pct gateway_uptime_pct policies_blocking_vs_alert_pct gateways_total in_scope_assets asset_coverage_pct",
	"imperva_waf_dam":    "apps_or_dbs_protected_count licensed_capacity_utilized_pct gateway_uptime_pct policies_blocking_vs_alert_pct gateways_total in_scope_assets asset_coverage_pct",
	"tenable_exposure":   "assets_scanned_30d assets_licensed licenses_utilized_pct scanners_online_pct scan_completion_rate_pct assets_without_critical_vpr_pct in_scope_assets asset_coverage_pct",
	"forcepoint_dlp":     "endpoints_active_7d endpoints_stale_30d endpoints_licensed licenses_utilized_pct policy_engine_uptime_pct policies_blocking_vs_audit_pct agent_version_compliant_pct in_scope_assets asset_coverage_pct",
	"crowdstrike_falcon": "hosts_active_7d hosts_total_enrolled hosts_licensed licenses_utilized_pct sensors_healthy_pct prevention_policies_enforced_pct sensor_rfm_free_pct in_scope_assets asset_coverage_pct",
	"entra_id_directory": "endpoints_discovered_active_30d endpoints_discovered_total privileged_accounts_discovered directory_users_enabled",
	"active_directory":   "endpoints_discovered_active_30d endpoints_discovered_total servers_discovered_active_30d privileged_accounts_discovered",
}

// Decode rejects unknown envelope fields, trailing JSON and duplicate fields. It never
// reserializes unrecognized input as a substitute for validating the received bytes.
func Decode(r io.Reader) (*TelemetryEnvelope, error) {
	b, err := io.ReadAll(io.LimitReader(r, (1<<20)+1))
	if err != nil {
		return nil, err
	}
	if len(b) > 1<<20 {
		return nil, errors.New("payload too large")
	}
	// Check duplicates recursively, including metric names, before normal decoding.
	d := json.NewDecoder(strings.NewReader(string(b)))
	if err = uniqueJSON(d); err != nil {
		return nil, err
	}
	if _, err = d.Token(); err != io.EOF {
		return nil, errors.New("trailing JSON")
	}
	var env TelemetryEnvelope
	d = json.NewDecoder(strings.NewReader(string(b)))
	d.DisallowUnknownFields()
	if err = d.Decode(&env); err != nil {
		return nil, err
	}
	return &env, nil
}
func uniqueJSON(d *json.Decoder) error {
	tok, err := d.Token()
	if err != nil {
		return err
	}
	delim, ok := tok.(json.Delim)
	if !ok {
		return nil
	}
	switch delim {
	case '{':
		seen := map[string]bool{}
		for d.More() {
			k, e := d.Token()
			if e != nil {
				return e
			}
			key, ok := k.(string)
			if !ok || seen[key] {
				return errors.New("duplicate JSON field")
			}
			seen[key] = true
			if e = uniqueJSON(d); e != nil {
				return e
			}
		}
	case '[':
		for d.More() {
			if err = uniqueJSON(d); err != nil {
				return err
			}
		}
	default:
		return errors.New("invalid JSON delimiter")
	}
	_, err = d.Token()
	return err
}
func ValidTenantID(s string) bool            { return identifier.MatchString(s) }
func (e *TelemetryEnvelope) Validate() error { return e.ValidateAt(time.Now().UTC()) }
func (e *TelemetryEnvelope) ValidateAt(now time.Time) error {
	if e.SchemaVersion != "1.3" {
		return errors.New("schema_version must be 1.3")
	}
	if !ValidTenantID(e.TenantID) || !version.MatchString(e.CollectorVersion) {
		return errors.New("invalid tenant or collector version")
	}
	domain, ok := domains[e.Connector]
	if !ok || domain != e.Domain {
		return errors.New("unsupported connector or domain")
	}
	ts, err := time.Parse(time.RFC3339, e.TimestampUTC)
	if err != nil || ts.After(now.Add(5*time.Minute)) || ts.Before(now.Add(-7*24*time.Hour)) {
		return errors.New("timestamp must be RFC3339 within last 7 days and no more than 5 minutes ahead")
	}
	_, offset := ts.Zone()
	if offset != 0 {
		return errors.New("timestamp must use UTC")
	}
	if e.PIIFieldsIncluded != 0 || e.RawEventsIncluded != 0 {
		return errors.New("personal data and raw events are prohibited")
	}
	switch e.Outcome {
	case "SUCCESS", "UNAVAILABLE", "INVALID":
	default:
		return errors.New("invalid collection outcome")
	}
	switch e.HealthStatus {
	case "HEALTHY", "DEGRADED", "OFFLINE", "UNKNOWN":
	default:
		return errors.New("invalid health status")
	}
	if e.StatusReason != "" && !reason.MatchString(e.StatusReason) {
		return errors.New("status_reason must be a documented machine code")
	}
	if e.Outcome == "SUCCESS" {
		if len(e.Metrics) == 0 || e.HealthStatus == "UNKNOWN" {
			return errors.New("successful collection requires observed metrics and known health")
		}
	} else if e.StatusReason == "" || len(e.Metrics) != 0 || e.HealthStatus == "HEALTHY" {
		return errors.New("failed collection requires a reason, non-healthy status and empty metrics")
	}
	allowed := map[string]bool{}
	for _, k := range strings.Fields(metricNames[e.Connector]) {
		allowed[k] = true
	}
	for k, v := range e.Metrics {
		if !allowed[k] || math.IsNaN(v) || math.IsInf(v, 0) || v < 0 {
			return fmt.Errorf("invalid metric %q", k)
		}
		if strings.HasSuffix(k, "_pct") {
			if v > 100 {
				return fmt.Errorf("percentage out of range: %s", k)
			}
		} else if v != math.Trunc(v) || v > 1e12 {
			return fmt.Errorf("invalid count: %s", k)
		}
	}
	if e.Metrics == nil {
		e.Metrics = map[string]float64{}
	}
	return nil
}

// NewEnvelope constructs a compliant SUCCESS telemetry envelope with zero PII guarantees.
func NewEnvelope(tenantID, version, connector, domain string, status HealthStatus, metrics map[string]float64) *TelemetryEnvelope {
	return &TelemetryEnvelope{
		SchemaVersion:     SchemaVersion,
		TenantID:          tenantID,
		CollectorVersion:  version,
		TimestampUTC:      time.Now().UTC().Format(time.RFC3339),
		Connector:         connector,
		Domain:            domain,
		Outcome:           OutcomeSuccess,
		HealthStatus:      status,
		Metrics:           metrics,
		PIIFieldsIncluded: 0,
		RawEventsIncluded: 0,
	}
}

// NewFailureEnvelope constructs an honest UNAVAILABLE or INVALID envelope when collection fails
// or returns missing/zero-denominator OEM data, ensuring failures never mask as healthy.
func NewFailureEnvelope(tenantID, version, connector, domain string, outcome CollectionOutcome, status HealthStatus, reason string) *TelemetryEnvelope {
	return &TelemetryEnvelope{
		SchemaVersion:     SchemaVersion,
		TenantID:          tenantID,
		CollectorVersion:  version,
		TimestampUTC:      time.Now().UTC().Format(time.RFC3339),
		Connector:         connector,
		Domain:            domain,
		Outcome:           outcome,
		StatusReason:      reason,
		HealthStatus:      status,
		Metrics:           map[string]float64{},
		PIIFieldsIncluded: 0,
		RawEventsIncluded: 0,
	}
}
