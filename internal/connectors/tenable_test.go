package connectors

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/staturix/staturix-collector/internal/config"
	"github.com/staturix/staturix-collector/internal/schema"
)

func TestTenableSCLiveRESTCollect(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("x-apikey") != "accesskey=ak; secretkey=sk;" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/scanner":
			_, _ = w.Write([]byte(`{"response": [{"status": "1"}, {"status": "1"}]}`))
		case "/repository":
			_, _ = w.Write([]byte(`{"response": [{"ipCount": "2100"}, {"ipCount": "1680"}]}`))
		case "/scanResult":
			_, _ = w.Write([]byte(`{"response": {"usable": [{"status": "Completed"}, {"status": "Completed"}]}}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	t.Setenv("TEST_TENABLE_AK", "ak")
	t.Setenv("TEST_TENABLE_SK", "sk")

	conn := NewTenableConnector("Exposure Management", config.ConnectorConfig{
		Enabled:       true,
		IngestionMode: config.ModeEdgeCollector,
		BaseURL:       srv.URL,
		AccessKeyEnv:  "TEST_TENABLE_AK",
		SecretKeyEnv:  "TEST_TENABLE_SK",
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
	if env.HealthStatus != schema.HealthHealthy {
		t.Fatalf("expected HEALTHY, got %s", env.HealthStatus)
	}
	if env.Metrics["assets_scanned_30d"] != 3780 {
		t.Fatalf("expected 3780 scanned assets, got %v", env.Metrics["assets_scanned_30d"])
	}
}
