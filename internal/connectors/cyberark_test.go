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
		case strings.HasPrefix(r.URL.Path, "/Accounts") && r.URL.Query().Get("savedFilter") == "PolicyFailures":
			_, _ = w.Write([]byte(`{"count": 10}`))
		case strings.HasPrefix(r.URL.Path, "/Accounts"):
			_, _ = w.Write([]byte(`{"count": 450}`))
		case strings.HasPrefix(r.URL.Path, "/ComponentsMonitoringSummary"):
			// Official CyberArk System Summary wire format (zero IPs/usernames)
			_, _ = w.Write([]byte(`{
				"Components": [
					{"ComponentID": "PVWA", "ComponentName": "Privilege Cloud Portal", "ConnectedComponentCount": 2, "ComponentTotalCount": 2, "ComponentSpecificStat": 18},
					{"ComponentID": "CPM", "ComponentName": "Central Policy Manager", "ConnectedComponentCount": 2, "ComponentTotalCount": 2, "ComponentSpecificStat": 450},
					{"ComponentID": "SessionManagement", "ComponentName": "Privileged Session Manager", "ConnectedComponentCount": 2, "ComponentTotalCount": 2, "ComponentSpecificStat": 14}
				]
			}`))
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
	if env.Metrics["safes_monitored"] != 142 {
		t.Fatalf("expected 142 safes, got %v", env.Metrics["safes_monitored"])
	}
	if env.Metrics["licenses_utilized_pct"] != 90.0 {
		t.Fatalf("expected 90.0%% license utilization, got %v", env.Metrics["licenses_utilized_pct"])
	}
	// CPM component availability (2/2 = 100%) is separated from account compliance ((450-10)/450 = 97.8%)
	if env.Metrics["cpm_rotation_success_pct"] != 100.0 {
		t.Fatalf("expected 100.0%% CPM component availability, got %v", env.Metrics["cpm_rotation_success_pct"])
	}
	if env.Metrics["accounts_compliant_policy_pct"] != 97.8 {
		t.Fatalf("expected 97.8%% account policy compliance, got %v", env.Metrics["accounts_compliant_policy_pct"])
	}
	if env.Metrics["psm_session_recording_uptime_pct"] != 100.0 {
		t.Fatalf("expected 100.0%% PSM availability, got %v", env.Metrics["psm_session_recording_uptime_pct"])
	}
}

func TestCyberArkPrivilegeCloudISPSSOAuth2Collect(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if r.URL.Path == "/oauth2/platformtoken" {
			if r.Method != http.MethodPost {
				http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
				return
			}
			_ = r.ParseForm()
			if r.FormValue("grant_type") != "client_credentials" ||
				r.FormValue("client_id") != "svc-staturix" ||
				r.FormValue("client_secret") != "top-secret-ispss" {
				http.Error(w, "invalid client credentials", http.StatusUnauthorized)
				return
			}
			_, _ = w.Write([]byte(`{"access_token":"eyJ.ispss.jwt","token_type":"Bearer","expires_in":900}`))
			return
		}

		if r.Header.Get("Authorization") != "Bearer eyJ.ispss.jwt" {
			http.Error(w, "missing bearer token", http.StatusUnauthorized)
			return
		}
		switch {
		case strings.HasPrefix(r.URL.Path, "/PasswordVault/API/Safes"):
			_, _ = w.Write([]byte(`{"count": 60}`))
		case strings.HasPrefix(r.URL.Path, "/PasswordVault/API/Accounts") && r.URL.Query().Get("savedFilter") == "PolicyFailures":
			_, _ = w.Write([]byte(`{"count": 5}`))
		case strings.HasPrefix(r.URL.Path, "/PasswordVault/API/Accounts"):
			_, _ = w.Write([]byte(`{"count": 200}`))
		case strings.HasPrefix(r.URL.Path, "/PasswordVault/API/ComponentsMonitoringSummary"):
			// 1 of 2 SessionManagement instances connected -> DEGRADED (50%)
			_, _ = w.Write([]byte(`{
				"Components": [
					{"ComponentID": "CPM", "ConnectedComponentCount": 1, "ComponentTotalCount": 1},
					{"ComponentID": "SessionManagement", "ConnectedComponentCount": 1, "ComponentTotalCount": 2}
				]
			}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	t.Setenv("TEST_ISPSS_ID", "svc-staturix")
	t.Setenv("TEST_ISPSS_SECRET", "top-secret-ispss")
	conn := NewCyberArkConnector("Identity (PAM)", config.ConnectorConfig{
		Enabled:       true,
		IngestionMode: config.ModeCloudPull,
		BaseURL:       srv.URL + "/PasswordVault/API",
		TokenURL:      srv.URL + "/oauth2/platformtoken",
		ClientIDEnv:   "TEST_ISPSS_ID",
		SecretEnv:     "TEST_ISPSS_SECRET",
		LicensedQty:   250,
	})
	conn.client = srv.Client()

	env, err := conn.Collect(context.Background(), "tnt_savannah_bank_ke", "1.3.0", false)
	if err != nil {
		t.Fatalf("unexpected ISPSS collect error: %v", err)
	}
	if err := env.Validate(); err != nil {
		t.Fatalf("zero-PII validation failed: %v", err)
	}
	if env.HealthStatus != schema.HealthDegraded {
		t.Fatalf("expected DEGRADED when 1/2 PSM nodes connected, got %s", env.HealthStatus)
	}
	if env.Metrics["psm_session_recording_uptime_pct"] != 50.0 {
		t.Fatalf("expected 50.0%% PSM availability, got %v", env.Metrics["psm_session_recording_uptime_pct"])
	}
	if env.Metrics["cpm_rotation_success_pct"] != 100.0 {
		t.Fatalf("expected 100.0%% CPM component availability (1/1), got %v", env.Metrics["cpm_rotation_success_pct"])
	}
	if env.Metrics["accounts_compliant_policy_pct"] != 97.5 {
		t.Fatalf("expected 97.5%% account policy compliance, got %v", env.Metrics["accounts_compliant_policy_pct"])
	}
}

func TestCyberArkCPMOnlyDeploymentAndMissingISPSSURL(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case strings.HasPrefix(r.URL.Path, "/Safes"):
			_, _ = w.Write([]byte(`{"count": 30}`))
		case strings.HasPrefix(r.URL.Path, "/Accounts") && r.URL.Query().Get("savedFilter") == "PolicyFailures":
			_, _ = w.Write([]byte(`{"count": 4}`))
		case strings.HasPrefix(r.URL.Path, "/Accounts"):
			_, _ = w.Write([]byte(`{"count": 100}`))
		case strings.HasPrefix(r.URL.Path, "/ComponentsMonitoringSummary"):
			_, _ = w.Write([]byte(`{"Components":[{"ComponentID":"CPM","ConnectedComponentCount":1,"ComponentTotalCount":1}]}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	t.Setenv("TEST_CYBERARK_TOKEN", "tok")
	conn := NewCyberArkConnector("Identity (PAM)", config.ConnectorConfig{
		Enabled: true, BaseURL: srv.URL, APIKeyEnv: "TEST_CYBERARK_TOKEN", LicensedQty: 150,
	})
	conn.client = srv.Client()

	env, err := conn.Collect(context.Background(), "tnt_test", "1.3.0", false)
	if err != nil {
		t.Fatalf("CPM-only deployment should succeed, got error: %v", err)
	}
	if env.HealthStatus != schema.HealthHealthy {
		t.Fatalf("expected HEALTHY for CPM-only vault, got %s", env.HealthStatus)
	}
	if _, hasPSM := env.Metrics["psm_session_recording_uptime_pct"]; hasPSM {
		t.Fatalf("CPM-only deployment must not emit fake PSM uptime metric")
	}

	// ISPSS without token_url must fail fast
	badISPSS := NewCyberArkConnector("Identity (PAM)", config.ConnectorConfig{
		Enabled: true, BaseURL: srv.URL, AuthType: "ispss", ClientIDEnv: "TEST_ISPSS_ID", SecretEnv: "TEST_ISPSS_SECRET",
	})
	badISPSS.client = srv.Client()
	if _, err := badISPSS.Collect(context.Background(), "tnt_test", "1.3.0", false); err == nil {
		t.Fatal("expected error when auth_type=ispss has empty token_url")
	}
}
