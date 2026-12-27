package connectors

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/staturix/staturix-collector/internal/config"
	"github.com/staturix/staturix-collector/internal/schema"
)

func TestCrowdStrikeLiveRESTCollect(t *testing.T) {
	var revoked bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/oauth2/token" {
			_, _ = w.Write([]byte(`{"access_token": "cs-bearer-xyz", "token_type": "bearer", "expires_in": 1800}`))
			return
		}
		if r.URL.Path == "/oauth2/revoke" {
			u, p, ok := r.BasicAuth()
			if ok && u == "client-id" && p == "client-secret" {
				revoked = true
			}
			w.WriteHeader(http.StatusOK)
			return
		}
		if r.Header.Get("Authorization") != "Bearer cs-bearer-xyz" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		switch {
		case r.URL.Path == "/devices/queries/devices-scroll/v1" && strings.Contains(r.URL.RawQuery, "last_seen"):
			_, _ = w.Write([]byte(`{"meta": {"pagination": {"total": 3990}}}`))
		case r.URL.Path == "/devices/queries/devices-scroll/v1" && strings.Contains(r.URL.RawQuery, "reduced_functionality_mode"):
			_, _ = w.Write([]byte(`{"meta": {"pagination": {"total": 3960}}}`))
		case r.URL.Path == "/devices/queries/devices-scroll/v1":
			_, _ = w.Write([]byte(`{"meta": {"pagination": {"total": 4000}}}`))
		case r.URL.Path == "/policy/combined/prevention/v1":
			_, _ = w.Write([]byte(`{
				"resources": [
					{"enabled": true, "prevention_settings": [{"settings": [{"value": {"prevention": "MODERATE"}}]}]},
					{"enabled": true, "prevention_settings": [{"settings": [{"value": {"prevention": "DISABLED"}}]}]}
				]
			}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	t.Setenv("TEST_CS_ID", "client-id")
	t.Setenv("TEST_CS_SECRET", "client-secret")

	conn := NewCrowdStrikeConnector("Endpoint / XDR", config.ConnectorConfig{
		Enabled:       true,
		IngestionMode: config.ModeCloudPull,
		BaseURL:       srv.URL,
		ClientIDEnv:   "TEST_CS_ID",
		SecretEnv:     "TEST_CS_SECRET",
		LicensedQty:   4200,
	})
	conn.client = srv.Client()

	env, err := conn.Collect(context.Background(), "tnt_savannah_bank_ke", "1.3.0", false)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !revoked {
		t.Fatal("expected POST /oauth2/revoke token cleanup after collection")
	}
	if err := env.Validate(); err != nil {
		t.Fatalf("zero-PII validation failed: %v", err)
	}
	// 1 of 2 policies enforcing => 50% => DEGRADED
	if env.HealthStatus != schema.HealthDegraded {
		t.Fatalf("expected DEGRADED due to 50%% policy enforcement, got %s", env.HealthStatus)
	}
	if env.Metrics["hosts_active_7d"] != 3990 {
		t.Fatalf("expected 3990 active hosts, got %v", env.Metrics["hosts_active_7d"])
	}
	if env.Metrics["prevention_policies_enforced_pct"] != 50.0 {
		t.Fatalf("expected 50.0%% prevention enforcement, got %v", env.Metrics["prevention_policies_enforced_pct"])
	}
}

func TestCrowdStrikeZeroHostsReturnsInvalidNot100Pct(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/oauth2/token" {
			_, _ = w.Write([]byte(`{"access_token": "cs-bearer-zero"}`))
			return
		}
		if r.URL.Path == "/oauth2/revoke" {
			w.WriteHeader(http.StatusOK)
			return
		}
		_, _ = w.Write([]byte(`{"meta": {"pagination": {"total": 0}}}`))
	}))
	defer srv.Close()

	t.Setenv("TEST_CS_ID", "id")
	t.Setenv("TEST_CS_SECRET", "sec")
	conn := NewCrowdStrikeConnector("Endpoint / XDR", config.ConnectorConfig{
		Enabled:     true,
		BaseURL:     srv.URL,
		ClientIDEnv: "TEST_CS_ID",
		SecretEnv:   "TEST_CS_SECRET",
	})
	conn.client = srv.Client()

	env, err := conn.Collect(context.Background(), "tnt_test", "1.3.0", false)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if env.Outcome != schema.OutcomeInvalid || env.HealthStatus != schema.HealthUnknown {
		t.Fatalf("expected INVALID/UNKNOWN on zero hosts, got %s/%s", env.Outcome, env.HealthStatus)
	}
}

func TestCrowdStrikeDetectOnlySliderNotCountedAsEnforcing(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/oauth2/token":
			_, _ = w.Write([]byte(`{"access_token": "cs-bearer-detect"}`))
		case "/oauth2/revoke":
			w.WriteHeader(http.StatusOK)
		case "/devices/queries/devices-scroll/v1":
			_, _ = w.Write([]byte(`{"meta": {"pagination": {"total": 100}}}`))
		case "/policy/combined/prevention/v1":
			// Real Falcon Detect-Only policy: slider has enabled:true AND prevention:"DISABLED"
			_, _ = w.Write([]byte(`{
				"resources": [
					{
						"enabled": true,
						"prevention_settings": [
							{
								"settings": [
									{"value": {"enabled": true, "detection": "MODERATE", "prevention": "DISABLED"}}
								]
							}
						]
					}
				]
			}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	t.Setenv("TEST_CS_ID", "id")
	t.Setenv("TEST_CS_SECRET", "sec")
	conn := NewCrowdStrikeConnector("Endpoint / XDR", config.ConnectorConfig{
		Enabled: true, BaseURL: srv.URL, ClientIDEnv: "TEST_CS_ID", SecretEnv: "TEST_CS_SECRET", LicensedQty: 100,
	})
	conn.client = srv.Client()

	env, err := conn.Collect(context.Background(), "tnt_test", "1.3.0", false)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if env.Metrics["prevention_policies_enforced_pct"] != 0.0 {
		t.Fatalf("detect-only slider must NOT count as enforcing; got %v%%", env.Metrics["prevention_policies_enforced_pct"])
	}
	if env.HealthStatus != schema.HealthDegraded {
		t.Fatalf("expected DEGRADED for 0%% prevention enforcement, got %s", env.HealthStatus)
	}
}
