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
			// Mixed string "1" and numeric bitmask 1 (Working)
			_, _ = w.Write([]byte(`{"response": [{"status": "1"}, {"status": 1}]}`))
		case "/repository":
			// Mixed string and integer ipCount across Tenable.sc versions
			_, _ = w.Write([]byte(`{"response": [{"ipCount": "2100"}, {"ipCount": 1680}]}`))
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

	env, err := conn.Collect(context.Background(), "tnt_savannah_bank_ke", "1.3.0", false)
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

func TestTenableIOLiveRESTCollect(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-ApiKeys") != "accessKey=ak; secretKey=sk" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/workbenches/assets":
			if r.URL.Query().Get("date_range") != "30" {
				http.Error(w, "missing date_range=30", http.StatusBadRequest)
				return
			}
			_, _ = w.Write([]byte(`{"total": 3150, "assets": []}`))
		case "/scanners":
			_, _ = w.Write([]byte(`{"scanners": [{"status": "on"}, {"status": "off"}]}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	t.Setenv("TEST_TIO_AK", "ak")
	t.Setenv("TEST_TIO_SK", "sk")

	conn := NewTenableConnector("Exposure Management", config.ConnectorConfig{
		Enabled:       true,
		IngestionMode: config.ModeCloudPull,
		BaseURL:       srv.URL,
		AccessKeyEnv:  "TEST_TIO_AK",
		SecretKeyEnv:  "TEST_TIO_SK",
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
		t.Fatalf("expected DEGRADED with 1/2 scanners on, got %s", env.HealthStatus)
	}
	if env.Metrics["scanners_online_pct"] != 50.0 {
		t.Fatalf("expected 50.0%% scanners online, got %v", env.Metrics["scanners_online_pct"])
	}
	if env.Metrics["assets_scanned_30d"] != 3150 {
		t.Fatalf("expected 3150 assets, got %v", env.Metrics["assets_scanned_30d"])
	}
}

func TestTenableZeroScannersReturnsInvalidNot100Pct(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/scanner":
			_, _ = w.Write([]byte(`{"response": []}`))
		case "/repository":
			_, _ = w.Write([]byte(`{"response": []}`))
		case "/scanResult":
			_, _ = w.Write([]byte(`{"response": {"usable": []}}`))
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
	})
	conn.client = srv.Client()

	env, err := conn.Collect(context.Background(), "tnt_test", "1.3.0", false)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if env.Outcome != schema.OutcomeInvalid || env.HealthStatus != schema.HealthUnknown {
		t.Fatalf("expected INVALID/UNKNOWN for zero scanners, got %s/%s", env.Outcome, env.HealthStatus)
	}
}

func TestTenableIOScansCompletionRateAndSCUpdatingPlugins(t *testing.T) {
	if !isTenableSCScannerWorking([]byte(`"16384"`)) {
		t.Fatal("Tenable.sc status 16384 (Updating Plugins) should count as online")
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/workbenches/assets":
			_, _ = w.Write([]byte(`{"total": 900}`))
		case "/scanners":
			_, _ = w.Write([]byte(`{"scanners": [{"status": "on"}]}`))
		case "/scans":
			_, _ = w.Write([]byte(`{"scans": [{"status": "completed"}, {"status": "completed"}, {"status": "completed"}, {"status": "aborted"}, {"status": "empty"}]}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	t.Setenv("TEST_TIO_AK", "ak")
	t.Setenv("TEST_TIO_SK", "sk")
	conn := NewTenableConnector("Exposure Management", config.ConnectorConfig{
		Enabled: true, IngestionMode: config.ModeCloudPull, BaseURL: srv.URL,
		AccessKeyEnv: "TEST_TIO_AK", SecretKeyEnv: "TEST_TIO_SK", LicensedQty: 1000,
	})
	conn.client = srv.Client()

	env, err := conn.Collect(context.Background(), "tnt_test", "1.3.0", false)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	// 3 completed / 4 non-empty scans = 75.0% -> DEGRADED (< 85%)
	if env.Metrics["scan_completion_rate_pct"] != 75.0 {
		t.Fatalf("expected 75.0%% scan_completion_rate_pct from Tenable.io /scans, got %v", env.Metrics["scan_completion_rate_pct"])
	}
	if env.HealthStatus != schema.HealthDegraded {
		t.Fatalf("expected DEGRADED when scan completion is 75%%, got %s", env.HealthStatus)
	}
}
