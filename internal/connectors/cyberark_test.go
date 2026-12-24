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

func TestCyberArkLiveRESTCollect(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "test-pvwa-token" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.HasPrefix(r.URL.Path, "/Safes"):
			_, _ = w.Write([]byte(`{"count": 142, "value": [{"safeName": "ignored"}]}`))
		case strings.HasPrefix(r.URL.Path, "/Accounts") && strings.Contains(r.URL.RawQuery, "Failure"):
			_, _ = w.Write([]byte(`{"count": 10}`))
		case strings.HasPrefix(r.URL.Path, "/Accounts"):
			_, _ = w.Write([]byte(`{"count": 450}`))
		case strings.HasPrefix(r.URL.Path, "/ComponentsMonitoringSummary"):
			_, _ = w.Write([]byte(`{"Components": [{"ComponentID": "CPM-01", "IsLoggedOn": true}, {"ComponentID": "PSM-01", "IsLoggedOn": true}]}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	t.Setenv("TEST_CYBERARK_TOKEN", "test-pvwa-token")
	conn := NewCyberArkConnector("Identity (PAM)", config.ConnectorConfig{
		Enabled:       true,
		IngestionMode: config.ModeEdgeCollector,
		BaseURL:       srv.URL,
		APIKeyEnv:     "TEST_CYBERARK_TOKEN",
		LicensedQty:   500,
	})
	conn.client = srv.Client()

	env, err := conn.Collect(context.Background(), "tnt_savannah_bank_ke", "1.0.2", false)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if err := env.Validate(); err != nil {
		t.Fatalf("zero-PII validation failed: %v", err)
	}
	if env.HealthStatus != schema.HealthHealthy {
		t.Fatalf("expected HEALTHY, got %s", env.HealthStatus)
	}
	if env.Metrics["safes_monitored"] != 142 {
		t.Fatalf("expected 142 safes, got %v", env.Metrics["safes_monitored"])
	}
	if env.Metrics["licenses_utilized_pct"] != 90.0 {
		t.Fatalf("expected 90.0%% license utilization, got %v", env.Metrics["licenses_utilized_pct"])
	}
	// (450 - 10) / 450 = 97.8%
	if env.Metrics["cpm_rotation_success_pct"] != 97.8 {
		t.Fatalf("expected 97.8%% CPM rotation success, got %v", env.Metrics["cpm_rotation_success_pct"])
	}
}
