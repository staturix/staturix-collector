package config

import (
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
)

type IngestionMode string

const (
	ModeEdgeCollector IngestionMode = "edge_collector"
	ModeCloudPull     IngestionMode = "cloud_pull"
	ModeAirGapExport  IngestionMode = "air_gap_export"
)

const (
	MinPollIntervalMins = 1
	MaxPollIntervalMins = 1440
)

type MTLSConfig struct {
	BearerTokenEnv string `json:"bearer_token_env,omitempty"`
	IngestURL      string `json:"ingest_url"`
	ConfigURL      string `json:"config_url,omitempty"`
	ClientCertPath string `json:"client_cert_path"`
	ClientKeyPath  string `json:"client_key_path"`
	CACertPath     string `json:"ca_cert_path"`
	TimeoutSeconds int    `json:"timeout_seconds"`
}

// EffectiveConfigURL returns the explicit config_url if configured, or derives
// /v1/config from ingest_url (e.g. https://ingest.staturix.io/v1/telemetry -> /v1/config).
func (m MTLSConfig) EffectiveConfigURL() string {
	if strings.TrimSpace(m.ConfigURL) != "" {
		return strings.TrimSpace(m.ConfigURL)
	}
	raw := strings.TrimSpace(m.IngestURL)
	if raw == "" {
		return ""
	}
	if strings.HasSuffix(raw, "/v1/telemetry") {
		return strings.TrimSuffix(raw, "/v1/telemetry") + "/v1/config"
	}
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	u.Path = "/v1/config"
	u.RawQuery = ""
	return u.String()
}

type ConnectorConfig struct {
	Enabled        bool          `json:"enabled"`
	IngestionMode  IngestionMode `json:"ingestion_mode"`
	BaseURL        string        `json:"base_url"`
	TokenURL       string        `json:"token_url,omitempty"` // Optional OAuth2 token URL (e.g., CyberArk Identity ISPSS /oauth2/platformtoken)
	AuthType       string        `json:"auth_type,omitempty"`
	APIKeyEnv      string        `json:"api_key_env,omitempty"`
	AccessKeyEnv   string        `json:"access_key_env,omitempty"` // Tenable access key env var
	SecretKeyEnv   string        `json:"secret_key_env,omitempty"` // Tenable secret key env var
	UsernameEnv    string        `json:"username_env,omitempty"`
	PasswordEnv    string        `json:"password_env,omitempty"`
	ClientIDEnv    string        `json:"client_id_env,omitempty"`
	SecretEnv      string        `json:"secret_env,omitempty"`
	BaseDN         string        `json:"base_dn,omitempty"`       // Active Directory LDAPS search base (e.g., DC=bank,DC=local)
	TenantDomain   string        `json:"tenant_domain,omitempty"` // Entra ID tenant GUID or domain (used when token_url is omitted)
	CACertPath     string        `json:"ca_cert_path,omitempty"`
	TimeoutSeconds int           `json:"timeout_seconds,omitempty"`
	LicensedQty    int           `json:"licensed_qty"`
	InScopeAssets  int           `json:"in_scope_assets,omitempty"`
}

// ConnectorOverride represents non-secret control-plane overrides pulled from GET /v1/config.
// Credentials, env var names, and internal management URLs can NEVER be overridden remotely.
type ConnectorOverride struct {
	Enabled       *bool `json:"enabled,omitempty"`
	LicensedQty   *int  `json:"licensed_qty,omitempty"`
	InScopeAssets *int  `json:"in_scope_assets,omitempty"`
}

// RemoteConfig mirrors the non-secret control-plane payload returned by GET /v1/config.
type RemoteConfig struct {
	TenantID            string                       `json:"tenant_id"`
	ConfigVersion       int                          `json:"config_version"`
	PollIntervalMinutes int                          `json:"poll_interval_minutes"`
	Paused              bool                         `json:"paused"`
	ConnectorOverrides  map[string]ConnectorOverride `json:"connector_overrides,omitempty"`
}

type Config struct {
	TenantID         string                     `json:"tenant_id"`
	PollIntervalMins int                        `json:"poll_interval_minutes"`
	Paused           bool                       `json:"paused"`
	KillSwitchFile   string                     `json:"kill_switch_file"`
	AuditLogPath     string                     `json:"audit_log_path"`
	SpoolDir         string                     `json:"spool_dir"`
	ExportDir        string                     `json:"export_dir"`
	MTLS             MTLSConfig                 `json:"mtls"`
	Connectors       map[string]ConnectorConfig `json:"connectors"`

	// Runtime state updated from outbound GET /v1/config heartbeats (never written over local secrets)
	RemotePaused        bool `json:"-"`
	RemoteConfigVersion int  `json:"-"`
}

func Load(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config %s: %w", path, err)
	}
	var cfg Config
	if err := json.Unmarshal(b, &cfg); err != nil {
		return nil, fmt.Errorf("parse config JSON: %w", err)
	}
	if cfg.PollIntervalMins <= 0 {
		cfg.PollIntervalMins = 240
	}
	if cfg.MTLS.TimeoutSeconds <= 0 {
		cfg.MTLS.TimeoutSeconds = 30
	}
	if cfg.SpoolDir == "" {
		cfg.SpoolDir = "/var/lib/staturix-collector/spool"
	}
	if cfg.AuditLogPath == "" {
		cfg.AuditLogPath = "/var/log/staturix-collector/outbound.jsonl"
	}
	return &cfg, nil
}

func Save(path string, cfg *Config) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return err
	}
	b, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(b, '\n'), 0o640)
}

// IsKillSwitchActive checks customer-local pause controls (highest precedence).
func (c *Config) IsKillSwitchActive() bool {
	if c.Paused {
		return true
	}
	if c.KillSwitchFile != "" {
		if _, err := os.Stat(c.KillSwitchFile); err == nil {
			return true
		}
	}
	return false
}

// IsEffectivelyPaused returns true if EITHER the local kill switch OR the remote portal Pause Sync is active.
func (c *Config) IsEffectivelyPaused() bool {
	return c.IsKillSwitchActive() || c.RemotePaused
}

// ApplyRemoteConfig reconciles non-secret control-plane updates pulled over mTLS.
// Returns (intervalChanged, oldIntervalMins, newIntervalMins).
func (c *Config) ApplyRemoteConfig(remote *RemoteConfig) (bool, int, int) {
	if remote == nil {
		return false, c.PollIntervalMins, c.PollIntervalMins
	}
	c.RemotePaused = remote.Paused
	c.RemoteConfigVersion = remote.ConfigVersion

	oldInterval := c.PollIntervalMins
	intervalChanged := false
	if remote.PollIntervalMinutes >= MinPollIntervalMins && remote.PollIntervalMinutes <= MaxPollIntervalMins {
		if remote.PollIntervalMinutes != c.PollIntervalMins {
			c.PollIntervalMins = remote.PollIntervalMinutes
			intervalChanged = true
		}
	}

	// Apply safe non-secret overrides (enabled / licensed_qty only)
	for connName, ov := range remote.ConnectorOverrides {
		existing, ok := c.Connectors[connName]
		if !ok {
			continue
		}
		if ov.Enabled != nil {
			existing.Enabled = *ov.Enabled
		}
		if ov.LicensedQty != nil && *ov.LicensedQty >= 0 {
			existing.LicensedQty = *ov.LicensedQty
		}
		if ov.InScopeAssets != nil && *ov.InScopeAssets >= 0 {
			existing.InScopeAssets = *ov.InScopeAssets
		}
		c.Connectors[connName] = existing
	}

	return intervalChanged, oldInterval, c.PollIntervalMins
}
