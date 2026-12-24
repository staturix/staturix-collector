package transport

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/staturix/staturix-collector/internal/config"
)

func TestEffectiveConfigURLDerivation(t *testing.T) {
	m1 := config.MTLSConfig{IngestURL: "https://ingest.staturix.io/v1/telemetry"}
	if got := m1.EffectiveConfigURL(); got != "https://ingest.staturix.io/v1/config" {
		t.Fatalf("expected derived config URL, got %q", got)
	}

	m2 := config.MTLSConfig{
		IngestURL: "https://ingest.staturix.io/v1/telemetry",
		ConfigURL: "https://custom.staturix.io/v1/config",
	}
	if got := m2.EffectiveConfigURL(); got != "https://custom.staturix.io/v1/config" {
		t.Fatalf("expected explicit config URL, got %q", got)
	}
}

func TestFetchConfigAndApplyRemoteUpdates(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/v1/config" {
			http.NotFound(w, r)
			return
		}
		if r.URL.Query().Get("tenant_id") != "tnt_savannah_bank_ke" {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{
			"tenant_id": "tnt_savannah_bank_ke",
			"config_version": 4,
			"poll_interval_minutes": 60,
			"paused": true,
			"connector_overrides": {
				"cyberark_pvwa": {"enabled": true, "licensed_qty": 750}
			}
		}`))
	}))
	defer srv.Close()

	client := NewClientWithHTTP(srv.URL+"/v1/telemetry", srv.URL+"/v1/config", srv.Client())
	remote, err := client.FetchConfig(context.Background(), "tnt_savannah_bank_ke", "1.2.0")
	if err != nil {
		t.Fatalf("FetchConfig failed: %v", err)
	}

	cfg := &config.Config{
		TenantID:         "tnt_savannah_bank_ke",
		PollIntervalMins: 240,
		Paused:           false,
		Connectors: map[string]config.ConnectorConfig{
			"cyberark_pvwa": {Enabled: true, LicensedQty: 500},
		},
	}

	changed, oldMins, newMins := cfg.ApplyRemoteConfig(remote)
	if !changed || oldMins != 240 || newMins != 60 {
		t.Fatalf("expected interval update 240->60, got changed=%t %d->%d", changed, oldMins, newMins)
	}
	if !cfg.IsEffectivelyPaused() || !cfg.RemotePaused {
		t.Fatalf("expected remote pause sync to be active")
	}
	if cfg.Connectors["cyberark_pvwa"].LicensedQty != 750 {
		t.Fatalf("expected licensed_qty override 750, got %d", cfg.Connectors["cyberark_pvwa"].LicensedQty)
	}

	// Local kill switch must ALWAYS override remote paused=false
	cfg.Paused = true
	cfg.ApplyRemoteConfig(&config.RemoteConfig{
		TenantID:            "tnt_savannah_bank_ke",
		ConfigVersion:       5,
		PollIntervalMinutes: 60,
		Paused:              false,
	})
	if !cfg.IsEffectivelyPaused() {
		t.Fatalf("expected local kill switch to take precedence over remote paused=false")
	}
}

func TestFetchConfigRejectsTenantMismatch(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"tenant_id":"tnt_other_bank","config_version":1,"poll_interval_minutes":120,"paused":false}`))
	}))
	defer srv.Close()

	client := NewClientWithHTTP(srv.URL+"/v1/telemetry", srv.URL+"/v1/config", srv.Client())
	if _, err := client.FetchConfig(context.Background(), "tnt_savannah_bank_ke", "1.2.0"); err == nil {
		t.Fatalf("expected tenant mismatch error, got nil")
	}
}
