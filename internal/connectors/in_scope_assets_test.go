package connectors

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/staturix/staturix-collector/internal/config"
	"github.com/staturix/staturix-collector/internal/schema"
)

func TestImpervaDAMInScopeAssetsCoverage(t *testing.T) {
	// Scenario: Customer has 10 production databases (in_scope_assets = 10),
	// 15 contracted DAM licenses (licensed_qty = 15), and only 5 databases onboarded in DAM.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/auth/session":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"session-id":"tok-dam-test"}`))
		case "/conf/gateways":
			_, _ = w.Write([]byte(`{"gateways":[{"name":"gw1","status":"running"}]}`))
		case "/conf/sites":
			_, _ = w.Write([]byte(`{"sites":["CoreBanking"]}`))
		case "/conf/serverGroups/CoreBanking":
			_, _ = w.Write([]byte(`{"server-groups":["ProdDBs"]}`))
		case "/conf/dbServices/CoreBanking/ProdDBs":
			_, _ = w.Write([]byte(`{"db-services":["db1","db2","db3","db4","db5"]}`))
		case "/conf/policies/security/dbServiceCustomPolicies":
			_, _ = w.Write([]byte(`{"policies":[{"enabled":true,"action":"block"},{"enabled":true,"action":"block"},{"enabled":true,"action":"block"},{"enabled":true,"action":"block"},{"enabled":true,"action":"block"},{"enabled":true,"action":"block"},{"enabled":true,"action":"block"},{"enabled":true,"action":"block"},{"enabled":true,"action":"block"},{"enabled":true,"action":"alert"}]}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	t.Setenv("TEST_IMPERVA_USER", "auditor")
	t.Setenv("TEST_IMPERVA_PASS", "readonly")

	conn := NewImpervaDAMConnector("Data & DB Security", config.ConnectorConfig{
		Enabled:       true,
		IngestionMode: config.ModeEdgeCollector,
		BaseURL:       srv.URL,
		UsernameEnv:   "TEST_IMPERVA_USER",
		PasswordEnv:   "TEST_IMPERVA_PASS",
		LicensedQty:   15,
		InScopeAssets: 10,
	})
	conn.client = srv.Client()

	env, err := conn.Collect(context.Background(), "tnt_savannah_bank_ke", "1.3.0", false)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if err := env.Validate(); err != nil {
		t.Fatalf("envelope failed schema validation: %v", err)
	}
	if env.HealthStatus != schema.HealthHealthy {
		t.Fatalf("expected HEALTHY, got %s", env.HealthStatus)
	}
	if got := env.Metrics["apps_or_dbs_protected_count"]; got != 5 {
		t.Fatalf("expected 5 protected DBs, got %v", got)
	}
	if got := env.Metrics["in_scope_assets"]; got != 10 {
		t.Fatalf("expected in_scope_assets=10, got %v", got)
	}
	if got := env.Metrics["asset_coverage_pct"]; got != 50.0 {
		t.Fatalf("expected asset_coverage_pct=50.0, got %v", got)
	}
	if got := env.Metrics["licensed_capacity_utilized_pct"]; got < 33.2 || got > 33.4 {
		t.Fatalf("expected licensed_capacity_utilized_pct ~33.3, got %v", got)
	}
}
