package connectors

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/staturix/staturix-collector/internal/config"
	"github.com/staturix/staturix-collector/internal/schema"
)

func TestCyberArkZeroAccountsReturnsInvalidNot100Pct(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/Safes", "/Accounts":
			_, _ = w.Write([]byte(`{"count":0}`))
		case "/ComponentsMonitoringSummary":
			_, _ = w.Write([]byte(`{"Components":[{"ComponentID":"PSM-1","IsLoggedOn":true}]}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	t.Setenv("TEST_CYBERARK_TOKEN", "dummy-token")
	c := NewCyberArkConnector("Identity (PAM)", config.ConnectorConfig{
		Enabled:     true,
		BaseURL:     srv.URL,
		APIKeyEnv:   "TEST_CYBERARK_TOKEN",
		LicensedQty: 500,
	})
	c.client = srv.Client()

	env, err := c.Collect(context.Background(), "tnt_test", "1.3.0", false)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if env.Outcome != schema.OutcomeInvalid || env.HealthStatus != schema.HealthUnknown {
		t.Fatalf("expected INVALID/UNKNOWN for zero accounts, got %s/%s", env.Outcome, env.HealthStatus)
	}
	if err := env.Validate(); err != nil {
		t.Fatalf("failure envelope should pass schema validation: %v", err)
	}
}

func TestCyberArkEmptyJSONReturnsError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{}`))
	}))
	defer srv.Close()

	t.Setenv("TEST_CYBERARK_TOKEN", "dummy-token")
	c := NewCyberArkConnector("Identity (PAM)", config.ConnectorConfig{
		Enabled:   true,
		BaseURL:   srv.URL,
		APIKeyEnv: "TEST_CYBERARK_TOKEN",
	})
	c.client = srv.Client()

	_, err := c.Collect(context.Background(), "tnt_test", "1.3.0", false)
	if err == nil {
		t.Fatal("expected error for empty JSON missing required count field, got nil")
	}
}

func TestCyberArkMissingComponentCountsDoesNotDefaultHealthy(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/Safes":
			_, _ = w.Write([]byte(`{"count":10}`))
		case "/Accounts":
			if r.URL.Query().Get("savedFilter") == "PolicyFailures" {
				_, _ = w.Write([]byte(`{"count":0}`))
				return
			}
			_, _ = w.Write([]byte(`{"count":100}`))
		case "/ComponentsMonitoringSummary":
			// Missing ConnectedComponentCount / ComponentTotalCount / IsLoggedOn
			_, _ = w.Write([]byte(`{"Components":[{"ComponentID":"SessionManagement"}]}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	t.Setenv("TEST_CYBERARK_TOKEN", "dummy-token")
	c := NewCyberArkConnector("Identity (PAM)", config.ConnectorConfig{
		Enabled:     true,
		BaseURL:     srv.URL,
		APIKeyEnv:   "TEST_CYBERARK_TOKEN",
		LicensedQty: 200,
	})
	c.client = srv.Client()

	env, err := c.Collect(context.Background(), "tnt_test", "1.3.0", false)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if env.Outcome != schema.OutcomeInvalid || env.HealthStatus != schema.HealthUnknown {
		t.Fatalf("expected INVALID/UNKNOWN when component counts missing, got %s/%s", env.Outcome, env.HealthStatus)
	}
}
