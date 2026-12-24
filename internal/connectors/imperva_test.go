package connectors

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/staturix/staturix-collector/internal/config"
	"github.com/staturix/staturix-collector/internal/schema"
)

func TestImpervaLiveRESTCollect(t *testing.T) {
	// Tests the official Imperva SecureSphere MX hierarchical REST API v1 wire formats:
	//   POST /auth/session -> session-id cookie
	//   GET /conf/gateways -> status + running boolean
	//   GET /conf/sites -> ["Nairobi-DC1"] -> /conf/serverGroups/{site} -> /conf/webServices + /conf/dbServices
	//   GET /conf/policies/security/{webApplicationCustomPolicies,dbServiceCustomPolicies,firewallPolicies}
	var loggedOut bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/auth/session" && r.Method == http.MethodPost {
			u, p, ok := r.BasicAuth()
			if !ok || u != "mx-readonly" || p != "mx-secret" {
				http.Error(w, "unauthorized", http.StatusUnauthorized)
				return
			}
			_, _ = w.Write([]byte(`{"session-id": "JSESSIONID=mx-live-session-456"}`))
			return
		}
		if r.Header.Get("Cookie") != "JSESSIONID=mx-live-session-456" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if r.URL.Path == "/auth/session" && r.Method == http.MethodDelete {
			loggedOut = true
			w.WriteHeader(http.StatusOK)
			return
		}

		switch r.URL.Path {
		case "/conf/gateways":
			_, _ = w.Write([]byte(`{"gateways": [{"status": "Running"}, {"running": true}]}`))
		case "/conf/sites":
			_, _ = w.Write([]byte(`{"sites": ["Nairobi-DC1"]}`))
		case "/conf/serverGroups/Nairobi-DC1":
			_, _ = w.Write([]byte(`{"server-groups": ["Core-Banking"]}`))
		case "/conf/webServices/Nairobi-DC1/Core-Banking":
			_, _ = w.Write([]byte(`{"web-services": ["MobileBanking-API", "InternetBanking-Web"]}`))
		case "/conf/dbServices/Nairobi-DC1/Core-Banking":
			_, _ = w.Write([]byte(`{"db-services": ["Oracle-CBS-Prod"]}`))
		case "/conf/policies/security/webApplicationCustomPolicies":
			_, _ = w.Write([]byte(`{"policies": [{"enabled": true, "action": "block"}, {"enabled": true, "action": "none"}]}`))
		case "/conf/policies/security/dbServiceCustomPolicies":
			_, _ = w.Write([]byte(`{"policies": [{"enabled": true, "action": "block"}, {"enabled": false, "action": "none"}]}`))
		case "/conf/policies/security/firewallPolicies":
			// Simulate optional policy type not present on this MX
			http.NotFound(w, r)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	t.Setenv("TEST_IMPERVA_USER", "mx-readonly")
	t.Setenv("TEST_IMPERVA_PASS", "mx-secret")
	conn := NewImpervaConnector("AppSec & Data", config.ConnectorConfig{
		Enabled:       true,
		IngestionMode: config.ModeEdgeCollector,
		BaseURL:       srv.URL,
		UsernameEnv:   "TEST_IMPERVA_USER",
		PasswordEnv:   "TEST_IMPERVA_PASS",
		LicensedQty:   5,
	})
	conn.client = srv.Client()

	env, err := conn.Collect(context.Background(), "tnt_savannah_bank_ke", "1.3.0", false)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !loggedOut {
		t.Fatal("expected DELETE /auth/session logoff after collection")
	}
	if err := env.Validate(); err != nil {
		t.Fatalf("zero-PII validation failed: %v", err)
	}
	// 2 blocking out of 3 enabled = 66.7% (<75%) -> DEGRADED
	if env.HealthStatus != schema.HealthDegraded {
		t.Fatalf("expected DEGRADED due to 66.7%% blocking, got %s", env.HealthStatus)
	}
	if env.Metrics["apps_or_dbs_protected_count"] != 3 {
		t.Fatalf("expected 3 protected services (2 web + 1 db), got %v", env.Metrics["apps_or_dbs_protected_count"])
	}
	if env.Metrics["gateway_uptime_pct"] != 100.0 {
		t.Fatalf("expected 100.0%% gateway uptime, got %v", env.Metrics["gateway_uptime_pct"])
	}
	if env.Metrics["policies_blocking_vs_alert_pct"] != 66.7 {
		t.Fatalf("expected 66.7%% blocking policies, got %v", env.Metrics["policies_blocking_vs_alert_pct"])
	}
}

func TestImpervaRawTokenNormalizationAndLegacyFallback(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Cookie") != "JSESSIONID=raw-token-789" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/conf/gateways":
			_, _ = w.Write([]byte(`{"gateways": [{"gateway-status": "Connected"}]}`))
		case "/conf/sites":
			_, _ = w.Write([]byte(`{"sites": [{"server-groups": [{"services": [{"type": "HTTP"}, {"type": "Oracle"}]}]}]}`))
		case "/conf/policies/security":
			_, _ = w.Write([]byte(`{"policies": [{"enabled": true, "action": "block"}]}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	// Raw session value without "JSESSIONID=" prefix should be normalized automatically
	t.Setenv("TEST_IMPERVA_RAW_TOKEN", "raw-token-789")
	conn := NewImpervaConnector("AppSec & Data", config.ConnectorConfig{
		Enabled:       true,
		IngestionMode: config.ModeEdgeCollector,
		BaseURL:       srv.URL,
		APIKeyEnv:     "TEST_IMPERVA_RAW_TOKEN",
		LicensedQty:   4,
	})
	conn.client = srv.Client()

	env, err := conn.Collect(context.Background(), "tnt_savannah_bank_ke", "1.3.0", false)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if env.HealthStatus != schema.HealthHealthy {
		t.Fatalf("expected HEALTHY, got %s", env.HealthStatus)
	}
	if env.Metrics["apps_or_dbs_protected_count"] != 2 {
		t.Fatalf("expected 2 legacy services, got %v", env.Metrics["apps_or_dbs_protected_count"])
	}
}
