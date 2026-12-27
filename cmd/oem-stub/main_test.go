package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/staturix/staturix-collector/internal/config"
	"github.com/staturix/staturix-collector/internal/connectors"
	"github.com/staturix/staturix-collector/internal/schema"
)

func TestAllFiveConnectorsHealthyAgainstStub(t *testing.T) {
	stub := NewStubServer("healthy")
	ts := httptest.NewServer(stub.Handler())
	defer ts.Close()

	t.Setenv("STUB_CA_USER", "svc_ca")
	t.Setenv("STUB_CA_PASS", "pass_ca")
	t.Setenv("STUB_CA_CID", "cid_ca")
	t.Setenv("STUB_CA_CSEC", "csec_ca")
	t.Setenv("STUB_IMP_USER", "svc_imp")
	t.Setenv("STUB_IMP_PASS", "pass_imp")
	t.Setenv("STUB_CS_CID", "cid_cs")
	t.Setenv("STUB_CS_CSEC", "csec_cs")
	t.Setenv("STUB_TEN_AK", "ak_ten")
	t.Setenv("STUB_TEN_SK", "sk_ten")
	t.Setenv("STUB_FP_USER", "svc_fp")
	t.Setenv("STUB_FP_PASS", "pass_fp")

	ctx := context.Background()

	cases := []struct {
		name string
		conn connectors.Connector
	}{
		{
			name: "cyberark_pvwa_self_hosted",
			conn: connectors.NewCyberArkConnector("Identity (PAM)", config.ConnectorConfig{
				Enabled:     true,
				BaseURL:     ts.URL + "/PasswordVault/API",
				AuthType:    "CyberArk",
				UsernameEnv: "STUB_CA_USER",
				PasswordEnv: "STUB_CA_PASS",
				LicensedQty: 500,
			}),
		},
		{
			name: "cyberark_privilege_cloud_ispss",
			conn: connectors.NewCyberArkConnector("Identity (PAM)", config.ConnectorConfig{
				Enabled:     true,
				BaseURL:     ts.URL + "/PasswordVault/API",
				TokenURL:    ts.URL + "/oauth2/platformtoken",
				ClientIDEnv: "STUB_CA_CID",
				SecretEnv:   "STUB_CA_CSEC",
				LicensedQty: 500,
			}),
		},
		{
			name: "imperva_waf_dam",
			conn: connectors.NewImpervaConnector("AppSec & Data", config.ConnectorConfig{
				Enabled:     true,
				BaseURL:     ts.URL + "/SecureSphere/api/v1",
				UsernameEnv: "STUB_IMP_USER",
				PasswordEnv: "STUB_IMP_PASS",
				LicensedQty: 55,
			}),
		},
		{
			name: "crowdstrike_falcon",
			conn: connectors.NewCrowdStrikeConnector("Endpoint / XDR", config.ConnectorConfig{
				Enabled:     true,
				BaseURL:     ts.URL + "/crowdstrike",
				ClientIDEnv: "STUB_CS_CID",
				SecretEnv:   "STUB_CS_CSEC",
				LicensedQty: 4200,
			}),
		},
		{
			name: "tenable_sc",
			conn: connectors.NewTenableConnector("Exposure Management", config.ConnectorConfig{
				Enabled:       true,
				IngestionMode: config.ModeEdgeCollector,
				BaseURL:       ts.URL + "/tenable-sc/rest",
				AccessKeyEnv:  "STUB_TEN_AK",
				SecretKeyEnv:  "STUB_TEN_SK",
				LicensedQty:   4200,
			}),
		},
		{
			name: "tenable_io",
			conn: connectors.NewTenableConnector("Exposure Management", config.ConnectorConfig{
				Enabled:       true,
				IngestionMode: config.ModeCloudPull,
				BaseURL:       ts.URL + "/tenable-io",
				AccessKeyEnv:  "STUB_TEN_AK",
				SecretKeyEnv:  "STUB_TEN_SK",
				LicensedQty:   4200,
			}),
		},
		{
			name: "forcepoint_dlp",
			conn: connectors.NewForcepointConnector("Data Security (DLP)", config.ConnectorConfig{
				Enabled:     true,
				BaseURL:     ts.URL + "/forcepoint/dlp/rest/v1",
				UsernameEnv: "STUB_FP_USER",
				PasswordEnv: "STUB_FP_PASS",
				LicensedQty: 4200,
			}),
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			env, err := tc.conn.Collect(ctx, "tnt_savannah_bank_ke", "1.3.0-test", false)
			if err != nil {
				t.Fatalf("Collect failed: %v", err)
			}
			if err := env.Validate(); err != nil {
				t.Fatalf("Zero-PII validation failed: %v", err)
			}
			if env.Outcome != schema.OutcomeSuccess {
				t.Fatalf("expected SUCCESS, got %s (reason=%s)", env.Outcome, env.StatusReason)
			}
			if env.HealthStatus != schema.HealthHealthy {
				t.Fatalf("expected HEALTHY, got %s (metrics=%v)", env.HealthStatus, env.Metrics)
			}
		})
	}
}

func TestStubScenarioSwitchingAndDrift(t *testing.T) {
	stub := NewStubServer("healthy")
	ts := httptest.NewServer(stub.Handler())
	defer ts.Close()

	t.Setenv("STUB_CA_USER", "svc_ca")
	t.Setenv("STUB_CA_PASS", "pass_ca")
	t.Setenv("STUB_IMP_USER", "svc_imp")
	t.Setenv("STUB_IMP_PASS", "pass_imp")
	t.Setenv("STUB_CS_CID", "cid_cs")
	t.Setenv("STUB_CS_CSEC", "csec_cs")
	t.Setenv("STUB_TEN_AK", "ak_ten")
	t.Setenv("STUB_TEN_SK", "sk_ten")
	t.Setenv("STUB_FP_USER", "svc_fp")
	t.Setenv("STUB_FP_PASS", "pass_fp")

	switchScenario := func(name string) {
		t.Helper()
		req, _ := http.NewRequest(http.MethodPost, ts.URL+"/_stub/scenario?name="+name, nil)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("switch scenario %s: %v", name, err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("switch scenario %s returned HTTP %d", name, resp.StatusCode)
		}
	}

	ctx := context.Background()

	// 1. Forcepoint DLP drift (78.6% blocking -> DEGRADED)
	switchScenario("dlp-drift")
	fp := connectors.NewForcepointConnector("Data Security (DLP)", config.ConnectorConfig{
		Enabled: true, BaseURL: ts.URL + "/forcepoint/dlp/rest/v1",
		UsernameEnv: "STUB_FP_USER", PasswordEnv: "STUB_FP_PASS", LicensedQty: 4200,
	})
	env, err := fp.Collect(ctx, "tnt_savannah_bank_ke", "1.3.0-test", false)
	if err != nil {
		t.Fatalf("forcepoint dlp-drift failed: %v", err)
	}
	if env.HealthStatus != schema.HealthDegraded {
		t.Fatalf("expected DEGRADED for dlp-drift, got %s", env.HealthStatus)
	}
	if got := env.Metrics["policies_blocking_vs_audit_pct"]; got != 78.6 {
		t.Fatalf("expected 78.6%% blocking in dlp-drift, got %.1f%%", got)
	}

	// 2. Imperva alert-only drift (<75% blocking -> DEGRADED, triggers 69-point ceiling)
	switchScenario("imperva-alert-only")
	imp := connectors.NewImpervaConnector("AppSec & Data", config.ConnectorConfig{
		Enabled: true, BaseURL: ts.URL + "/SecureSphere/api/v1",
		UsernameEnv: "STUB_IMP_USER", PasswordEnv: "STUB_IMP_PASS", LicensedQty: 55,
	})
	env, err = imp.Collect(ctx, "tnt_savannah_bank_ke", "1.3.0-test", false)
	if err != nil {
		t.Fatalf("imperva alert-only failed: %v", err)
	}
	if env.HealthStatus != schema.HealthDegraded {
		t.Fatalf("expected DEGRADED for imperva-alert-only, got %s", env.HealthStatus)
	}
	if got := env.Metrics["policies_blocking_vs_alert_pct"]; got >= 75.0 {
		t.Fatalf("expected <75%% blocking in imperva-alert-only, got %.1f%%", got)
	}

	// 3. CyberArk outage (CPM & PSM disconnected -> OFFLINE)
	switchScenario("cyberark-outage")
	ca := connectors.NewCyberArkConnector("Identity (PAM)", config.ConnectorConfig{
		Enabled: true, BaseURL: ts.URL + "/PasswordVault/API", AuthType: "CyberArk",
		UsernameEnv: "STUB_CA_USER", PasswordEnv: "STUB_CA_PASS", LicensedQty: 500,
	})
	env, err = ca.Collect(ctx, "tnt_savannah_bank_ke", "1.3.0-test", false)
	if err != nil {
		t.Fatalf("cyberark outage failed: %v", err)
	}
	if env.HealthStatus != schema.HealthOffline {
		t.Fatalf("expected OFFLINE for cyberark-outage, got %s", env.HealthStatus)
	}

	// 4. CrowdStrike RFM / low enforcement -> DEGRADED
	switchScenario("crowdstrike-rfm")
	cs := connectors.NewCrowdStrikeConnector("Endpoint / XDR", config.ConnectorConfig{
		Enabled: true, BaseURL: ts.URL + "/crowdstrike",
		ClientIDEnv: "STUB_CS_CID", SecretEnv: "STUB_CS_CSEC", LicensedQty: 4200,
	})
	env, err = cs.Collect(ctx, "tnt_savannah_bank_ke", "1.3.0-test", false)
	if err != nil {
		t.Fatalf("crowdstrike rfm failed: %v", err)
	}
	if env.HealthStatus != schema.HealthDegraded {
		t.Fatalf("expected DEGRADED for crowdstrike-rfm, got %s", env.HealthStatus)
	}

	// 5. Tenable scanners offline -> OFFLINE
	switchScenario("tenable-offline")
	ten := connectors.NewTenableConnector("Exposure Management", config.ConnectorConfig{
		Enabled: true, IngestionMode: config.ModeEdgeCollector,
		BaseURL: ts.URL + "/tenable-sc/rest", AccessKeyEnv: "STUB_TEN_AK", SecretKeyEnv: "STUB_TEN_SK", LicensedQty: 4200,
	})
	env, err = ten.Collect(ctx, "tnt_savannah_bank_ke", "1.3.0-test", false)
	if err != nil {
		t.Fatalf("tenable offline failed: %v", err)
	}
	if env.HealthStatus != schema.HealthOffline {
		t.Fatalf("expected OFFLINE for tenable-offline, got %s", env.HealthStatus)
	}
}

func TestMultiCollectorZoneIsolation(t *testing.T) {
	coreCfg, err := config.Load("../../configs/collector.stub-zone-core.json")
	if err != nil {
		t.Fatalf("load zone-core config: %v", err)
	}
	socCfg, err := config.Load("../../configs/collector.stub-zone-soc.json")
	if err != nil {
		t.Fatalf("load zone-soc config: %v", err)
	}

	tr := true
	remoteAllSix := &config.RemoteConfig{
		TenantID:            "tnt_savannah_bank_ke",
		ConfigVersion:       3,
		PollIntervalMinutes: 240,
		ConnectorOverrides: map[string]config.ConnectorOverride{
			"cyberark_pvwa":      {Enabled: &tr},
			"imperva_waf":        {Enabled: &tr},
			"imperva_dam":        {Enabled: &tr},
			"crowdstrike_falcon": {Enabled: &tr},
			"tenable_exposure":   {Enabled: &tr},
			"forcepoint_dlp":     {Enabled: &tr},
		},
	}

	coreCfg.ApplyRemoteConfig(remoteAllSix)
	socCfg.ApplyRemoteConfig(remoteAllSix)

	if len(coreCfg.Connectors) != 3 {
		t.Fatalf("expected zone-core to keep strictly 3 connectors (cyberark + imperva_waf + imperva_dam), got %d", len(coreCfg.Connectors))
	}
	if len(socCfg.Connectors) != 3 {
		t.Fatalf("expected zone-soc to keep strictly 3 connectors, got %d", len(socCfg.Connectors))
	}
}
