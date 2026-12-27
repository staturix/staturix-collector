package connectors

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/staturix/staturix-collector/internal/config"
	"github.com/staturix/staturix-collector/internal/schema"
)

func TestForcepointLiveRESTCollect(t *testing.T) {
	// Tests official Forcepoint DLP FSM /dlp/rest/v1 flow:
	//   POST /auth/access-token -> JWT
	//   GET /deploy/status -> component sync/health
	//   GET /policy/rules/severity-action -> blocking vs audit rules
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/auth/access-token" && r.Method == http.MethodPost {
			var creds map[string]string
			_ = json.NewDecoder(r.Body).Decode(&creds)
			if creds["username"] != "fp-app-admin" || creds["password"] != "fp-secret" {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			_, _ = w.Write([]byte(`{"access_token": "fp-jwt-token"}`))
			return
		}
		if r.Header.Get("Authorization") != "Bearer fp-jwt-token" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/deploy/status":
			_, _ = w.Write([]byte(`{"status": "DEPLOYED", "components": [{"status": "DEPLOYED"}, {"status": "SYNCED"}]}`))
		case "/policy/rules/severity-action":
			_, _ = w.Write([]byte(`{"rules": [
				{"enabled": true, "action": "Block"},
				{"enabled": true, "action": "Quarantine"},
				{"enabled": true, "action": "Audit Only"},
				{"enabled": false, "action": "Audit Only"}
			]}`))
		case "/endpoints/summary":
			// Stock FSM without custom summary proxy returns 404 here
			http.NotFound(w, r)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	t.Setenv("TEST_FP_USER", "fp-app-admin")
	t.Setenv("TEST_FP_PASS", "fp-secret")
	conn := NewForcepointConnector("Data Security (DLP)", config.ConnectorConfig{
		Enabled:       true,
		IngestionMode: config.ModeEdgeCollector,
		BaseURL:       srv.URL,
		UsernameEnv:   "TEST_FP_USER",
		PasswordEnv:   "TEST_FP_PASS",
		LicensedQty:   4200,
	})
	conn.client = srv.Client()

	env, err := conn.Collect(context.Background(), "tnt_savannah_bank_ke", "1.3.0", false)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if err := env.Validate(); err != nil {
		t.Fatalf("zero-PII validation failed: %v", err)
	}
	// 2 blocking out of 3 enabled = 66.7% (<80%) -> DEGRADED
	if env.HealthStatus != schema.HealthDegraded {
		t.Fatalf("expected DEGRADED due to 66.7%% blocking, got %s", env.HealthStatus)
	}
	if env.Metrics["policy_engine_uptime_pct"] != 100.0 {
		t.Fatalf("expected 100.0%% policy engine uptime, got %v", env.Metrics["policy_engine_uptime_pct"])
	}
	if env.Metrics["policies_blocking_vs_audit_pct"] != 66.7 {
		t.Fatalf("expected 66.7%% blocking, got %v", env.Metrics["policies_blocking_vs_audit_pct"])
	}
}

func TestForcepointSummaryProxyFallback(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer fp-test-token" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/system/health":
			_, _ = w.Write([]byte(`{"policy_engine_uptime_pct": 99.4, "status": "UP"}`))
		case "/endpoints/summary":
			_, _ = w.Write([]byte(`{"active_7d": 3570, "stale_30d": 410, "version_compliant": 2900}`))
		case "/policies/summary":
			_, _ = w.Write([]byte(`{"blocking_mode": 14, "audit_only_mode": 4}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	t.Setenv("TEST_FP_TOKEN", "fp-test-token")
	conn := NewForcepointConnector("Data Security (DLP)", config.ConnectorConfig{
		Enabled:       true,
		IngestionMode: config.ModeEdgeCollector,
		BaseURL:       srv.URL,
		APIKeyEnv:     "TEST_FP_TOKEN",
		LicensedQty:   4200,
	})
	conn.client = srv.Client()

	env, err := conn.Collect(context.Background(), "tnt_savannah_bank_ke", "1.3.0", false)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if err := env.Validate(); err != nil {
		t.Fatalf("zero-PII validation failed: %v", err)
	}
	if env.HealthStatus != schema.HealthDegraded {
		t.Fatalf("expected DEGRADED due to policy drift, got %s", env.HealthStatus)
	}
	if env.Metrics["policies_blocking_vs_audit_pct"] != 77.8 {
		t.Fatalf("expected 77.8%% blocking, got %v", env.Metrics["policies_blocking_vs_audit_pct"])
	}
}

func TestForcepointZeroPoliciesReturnsInvalidNot100Pct(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/deploy/status":
			_, _ = w.Write([]byte(`{"status": "DEPLOYED"}`))
		case "/policy/rules/severity-action":
			_, _ = w.Write([]byte(`{"rules": []}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	t.Setenv("TEST_FP_TOKEN", "fp-token")
	conn := NewForcepointConnector("Data Security (DLP)", config.ConnectorConfig{
		Enabled:   true,
		BaseURL:   srv.URL,
		APIKeyEnv: "TEST_FP_TOKEN",
	})
	conn.client = srv.Client()

	env, err := conn.Collect(context.Background(), "tnt_test", "1.3.0", false)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if env.Outcome != schema.OutcomeInvalid || env.HealthStatus != schema.HealthUnknown {
		t.Fatalf("expected INVALID/UNKNOWN for zero active policies, got %s/%s", env.Outcome, env.HealthStatus)
	}
}

func TestForcepointEnabledNamesDiscoveryAndNoPendingDeployment(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/deploy/status":
			_, _ = w.Write([]byte(`{"deployment_status": "NO_PENDING_DEPLOYMENT"}`))
		case "/policy/enabled-names":
			_, _ = w.Write([]byte(`{"policyNames": ["Kenya-DPA-PII", "SWIFT-PCI"]}`))
		case "/policy/rules/severity-action":
			switch r.URL.Query().Get("policyName") {
			case "Kenya-DPA-PII":
				_, _ = w.Write([]byte(`{"rules": [{"enabled": true, "action": "Block"}, {"enabled": true, "action": "Encrypt"}]}`))
			case "SWIFT-PCI":
				_, _ = w.Write([]byte(`{"rules": [{"enabled": true, "action": "Block"}]}`))
			default:
				http.Error(w, "missing policyName", http.StatusBadRequest)
			}
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	t.Setenv("TEST_FP_TOKEN", "fp-token")
	conn := NewForcepointConnector("Data Security (DLP)", config.ConnectorConfig{
		Enabled: true, BaseURL: srv.URL, APIKeyEnv: "TEST_FP_TOKEN", LicensedQty: 1000,
	})
	conn.client = srv.Client()

	env, err := conn.Collect(context.Background(), "tnt_test", "1.3.0", false)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if env.HealthStatus != schema.HealthHealthy {
		t.Fatalf("expected HEALTHY, got %s", env.HealthStatus)
	}
	if env.Metrics["policy_engine_uptime_pct"] != 100.0 || env.Metrics["policies_blocking_vs_audit_pct"] != 100.0 {
		t.Fatalf("unexpected metrics: %+v", env.Metrics)
	}
}
