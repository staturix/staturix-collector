package connectors

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/staturix/staturix-collector/internal/config"
	"github.com/staturix/staturix-collector/internal/schema"
)

func TestForcepointLiveRESTCollect(t *testing.T) {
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

	env, err := conn.Collect(context.Background(), "tnt_savannah_bank_ke", "1.1.0", false)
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
