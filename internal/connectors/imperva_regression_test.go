package connectors

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/staturix/staturix-collector/internal/config"
	"github.com/staturix/staturix-collector/internal/schema"
)

func TestImpervaZeroGatewaysReturnsInvalidNot100Pct(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/conf/gateways":
			_, _ = w.Write([]byte(`{"gateways":[]}`))
		case "/conf/sites":
			_, _ = w.Write([]byte(`{"sites":[]}`))
		case "/conf/policies/security":
			_, _ = w.Write([]byte(`{"policies":[{"enabled":true,"action":"block"}]}`))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	t.Setenv("TEST_IMPERVA_TOKEN", "JSESSIONID=dummy")
	c := NewImpervaConnector("AppSec & Data", config.ConnectorConfig{
		Enabled:     true,
		BaseURL:     srv.URL,
		APIKeyEnv:   "TEST_IMPERVA_TOKEN",
		LicensedQty: 50,
	})
	c.client = srv.Client()

	env, err := c.Collect(context.Background(), "tnt_test", "1.3.0", false)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if env.Outcome != schema.OutcomeInvalid || env.HealthStatus != schema.HealthUnknown {
		t.Fatalf("expected INVALID/UNKNOWN for zero gateways, got %s/%s", env.Outcome, env.HealthStatus)
	}
	if err := env.Validate(); err != nil {
		t.Fatalf("failure envelope should pass schema validation: %v", err)
	}
}

func TestImpervaEmptyJSONReturnsError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{}`))
	}))
	defer srv.Close()

	t.Setenv("TEST_IMPERVA_TOKEN", "JSESSIONID=dummy")
	c := NewImpervaConnector("AppSec & Data", config.ConnectorConfig{
		Enabled:   true,
		BaseURL:   srv.URL,
		APIKeyEnv: "TEST_IMPERVA_TOKEN",
	})
	c.client = srv.Client()

	_, err := c.Collect(context.Background(), "tnt_test", "1.3.0", false)
	if err == nil {
		t.Fatal("expected error for empty JSON missing required gateways array, got nil")
	}
}
