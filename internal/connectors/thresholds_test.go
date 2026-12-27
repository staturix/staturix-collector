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

// TestConnectorDegradedThresholdsMatchAuditRoomTargets guarantees no connector can report
// HEALTHY in the Executive Overview while failing AT_RISK in the CBK/ODPC Audit Room.
func TestConnectorDegradedThresholdsMatchAuditRoomTargets(t *testing.T) {
	ctx := context.Background()

	t.Run("CyberArk 92% account compliance (<95% CBK-PAM-01) is DEGRADED", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch {
			case strings.HasPrefix(r.URL.Path, "/Safes"):
				_, _ = w.Write([]byte(`{"count": 20}`))
			case strings.HasPrefix(r.URL.Path, "/Accounts") && r.URL.Query().Get("savedFilter") == "PolicyFailures":
				_, _ = w.Write([]byte(`{"count": 8}`))
			case strings.HasPrefix(r.URL.Path, "/Accounts"):
				_, _ = w.Write([]byte(`{"count": 100}`))
			case strings.HasPrefix(r.URL.Path, "/ComponentsMonitoringSummary"):
				_, _ = w.Write([]byte(`{"Components":[{"ComponentID":"CPM","ConnectedComponentCount":2,"ComponentTotalCount":2},{"ComponentID":"SessionManagement","ConnectedComponentCount":2,"ComponentTotalCount":2}]}`))
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		t.Setenv("TEST_THRESH_CA", "tok")
		conn := NewCyberArkConnector("Identity (PAM)", config.ConnectorConfig{
			Enabled: true, BaseURL: srv.URL, APIKeyEnv: "TEST_THRESH_CA", LicensedQty: 100,
		})
		conn.client = srv.Client()
		env, err := conn.Collect(ctx, "tnt_test", "1.3.0", false)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if env.HealthStatus != schema.HealthDegraded {
			t.Fatalf("expected DEGRADED at 92%% (<95%% CBK-PAM-01 target), got %s (metrics=%v)", env.HealthStatus, env.Metrics)
		}
	})

	t.Run("Imperva WAF 80% blocking (<85% CBK-APP-01, >=75% red-line) is DEGRADED", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/conf/gateways":
				_, _ = w.Write([]byte(`{"gateways":[{"status":"Running"}]}`))
			case "/conf/sites":
				_, _ = w.Write([]byte(`{"sites":["DC1"]}`))
			case "/conf/serverGroups/DC1":
				_, _ = w.Write([]byte(`{"server-groups":["Web"]}`))
			case "/conf/webServices/DC1/Web":
				_, _ = w.Write([]byte(`{"web-services":["app1"]}`))
			case "/conf/policies/security/webApplicationCustomPolicies":
				// 4/5 = 80.0% blocking
				_, _ = w.Write([]byte(`{"policies":[{"enabled":true,"action":"block"},{"enabled":true,"action":"block"},{"enabled":true,"action":"block"},{"enabled":true,"action":"block"},{"enabled":true,"action":"alert"}]}`))
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		t.Setenv("TEST_THRESH_IMP", "tok")
		conn := NewImpervaWAFConnector("AppSec & Perimeter", config.ConnectorConfig{
			Enabled: true, BaseURL: srv.URL, APIKeyEnv: "TEST_THRESH_IMP", LicensedQty: 5,
		})
		conn.client = srv.Client()
		env, err := conn.Collect(ctx, "tnt_test", "1.3.0", false)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if env.HealthStatus != schema.HealthDegraded {
			t.Fatalf("expected DEGRADED at 80%% (<85%% CBK-APP-01 target), got %s", env.HealthStatus)
		}
	})

	t.Run("CrowdStrike 80% prevention (<90% CBK-EDR-01, >=75% red-line) is DEGRADED", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/oauth2/token":
				_, _ = w.Write([]byte(`{"access_token":"tok"}`))
			case "/oauth2/revoke":
				w.WriteHeader(http.StatusOK)
			case "/devices/queries/devices-scroll/v1":
				_, _ = w.Write([]byte(`{"meta":{"pagination":{"total":100}}}`))
			case "/policy/combined/prevention/v1":
				// 4/5 = 80.0% enforced
				_, _ = w.Write([]byte(`{"resources":[
					{"enabled":true,"prevention_settings":[{"settings":[{"value":{"prevention":"MODERATE"}}]}]},
					{"enabled":true,"prevention_settings":[{"settings":[{"value":{"prevention":"MODERATE"}}]}]},
					{"enabled":true,"prevention_settings":[{"settings":[{"value":{"prevention":"MODERATE"}}]}]},
					{"enabled":true,"prevention_settings":[{"settings":[{"value":{"prevention":"MODERATE"}}]}]},
					{"enabled":true,"prevention_settings":[{"settings":[{"value":{"prevention":"DISABLED"}}]}]}
				]}`))
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		t.Setenv("TEST_THRESH_CS_ID", "id")
		t.Setenv("TEST_THRESH_CS_SEC", "sec")
		conn := NewCrowdStrikeConnector("Endpoint / XDR", config.ConnectorConfig{
			Enabled: true, BaseURL: srv.URL, ClientIDEnv: "TEST_THRESH_CS_ID", SecretEnv: "TEST_THRESH_CS_SEC", LicensedQty: 100,
		})
		conn.client = srv.Client()
		env, err := conn.Collect(ctx, "tnt_test", "1.3.0", false)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if env.HealthStatus != schema.HealthDegraded {
			t.Fatalf("expected DEGRADED at 80%% (<90%% CBK-EDR-01 target), got %s", env.HealthStatus)
		}
	})

	t.Run("Tenable.sc 88% scan completion (<90% CBK-VUL-01) is DEGRADED", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/scanner":
				_, _ = w.Write([]byte(`{"response":[{"status":"1"}]}`))
			case "/repository":
				_, _ = w.Write([]byte(`{"response":[{"ipCount":"500"}]}`))
			case "/scanResult":
				// 7/8 = 87.5% completed
				_, _ = w.Write([]byte(`{"response":{"usable":[
					{"status":"Completed"},{"status":"Completed"},{"status":"Completed"},{"status":"Completed"},
					{"status":"Completed"},{"status":"Completed"},{"status":"Completed"},{"status":"Error"}
				]}}`))
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		t.Setenv("TEST_THRESH_TEN_AK", "ak")
		t.Setenv("TEST_THRESH_TEN_SK", "sk")
		conn := NewTenableConnector("Exposure Management", config.ConnectorConfig{
			Enabled: true, IngestionMode: config.ModeEdgeCollector, BaseURL: srv.URL,
			AccessKeyEnv: "TEST_THRESH_TEN_AK", SecretKeyEnv: "TEST_THRESH_TEN_SK", LicensedQty: 500,
		})
		conn.client = srv.Client()
		env, err := conn.Collect(ctx, "tnt_test", "1.3.0", false)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if env.HealthStatus != schema.HealthDegraded {
			t.Fatalf("expected DEGRADED at 87.5%% (<90%% CBK-VUL-01 target), got %s", env.HealthStatus)
		}
	})

	t.Run("Forcepoint DLP 80% blocking (<85% ODPC-S41-03, >=75% red-line) is DEGRADED", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/deploy/status":
				_, _ = w.Write([]byte(`{"status":"DEPLOYED"}`))
			case "/policy/rules/severity-action":
				// 4/5 = 80.0% blocking
				_, _ = w.Write([]byte(`{"rules":[
					{"enabled":true,"action":"Block"},{"enabled":true,"action":"Block"},
					{"enabled":true,"action":"Block"},{"enabled":true,"action":"Block"},
					{"enabled":true,"action":"Audit"}
				]}`))
			default:
				http.NotFound(w, r)
			}
		}))
		defer srv.Close()

		t.Setenv("TEST_THRESH_FP", "tok")
		conn := NewForcepointConnector("Data Security (DLP)", config.ConnectorConfig{
			Enabled: true, BaseURL: srv.URL, APIKeyEnv: "TEST_THRESH_FP", LicensedQty: 100,
		})
		conn.client = srv.Client()
		env, err := conn.Collect(ctx, "tnt_test", "1.3.0", false)
		if err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if env.HealthStatus != schema.HealthDegraded {
			t.Fatalf("expected DEGRADED at 80%% (<85%% ODPC-S41-03 target), got %s", env.HealthStatus)
		}
	})
}
