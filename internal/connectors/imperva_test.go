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
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Cookie") != "JSESSIONID=mx-test-123" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/conf/gateways":
			_, _ = w.Write([]byte(`{"gateways": [{"status": "Running"}, {"status": "Running"}]}`))
		case "/conf/sites":
			_, _ = w.Write([]byte(`{"sites": [{"server-groups": [{"services": [{"type": "HTTP"}, {"type": "Oracle"}]}]}]}`))
		case "/conf/policies/security":
			_, _ = w.Write([]byte(`{"policies": [{"enabled": true, "action": "block"}, {"enabled": true, "action": "block"}, {"enabled": true, "action": "alert"}]}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	t.Setenv("TEST_IMPERVA_TOKEN", "JSESSIONID=mx-test-123")
	conn := NewImpervaConnector("AppSec & Data", config.ConnectorConfig{
		Enabled:       true,
		IngestionMode: config.ModeEdgeCollector,
		BaseURL:       srv.URL,
		APIKeyEnv:     "TEST_IMPERVA_TOKEN",
		LicensedQty:   4,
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
		t.Fatalf("expected DEGRADED due to 66.7%% blocking, got %s", env.HealthStatus)
	}
	if env.Metrics["apps_or_dbs_protected_count"] != 2 {
		t.Fatalf("expected 2 protected services, got %v", env.Metrics["apps_or_dbs_protected_count"])
	}
}
