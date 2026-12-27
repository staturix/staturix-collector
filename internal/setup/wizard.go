package setup

import (
	"bufio"
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/staturix/staturix-collector/internal/config"
)

type pluginTemplate struct {
	Key          string
	Label        string
	DefaultMode  config.IngestionMode
	DefaultURL   string
	AuthType     string
	UsernameEnv  string
	PasswordEnv  string
	AccessKeyEnv string
	SecretKeyEnv string
	ClientIDEnv  string
	SecretEnv    string
	OnPremCA     bool
	DefaultQty   string
	Unit         string
}

var wave1Catalog = []pluginTemplate{
	{
		Key: "cyberark_pvwa", Label: "CyberArk PVWA / Privilege Cloud (PAM)",
		DefaultMode: config.ModeEdgeCollector, DefaultURL: "https://pvwa.internal.bank.local/PasswordVault/API",
		AuthType: "CyberArk", UsernameEnv: "STATURIX_CYBERARK_USER", PasswordEnv: "STATURIX_CYBERARK_PASS",
		OnPremCA: true, DefaultQty: "500", Unit: "accounts",
	},
	{
		Key: "imperva_waf", Label: "Imperva WAF (Web Apps)",
		DefaultMode: config.ModeEdgeCollector, DefaultURL: "https://mx.internal.bank.local:8083/SecureSphere/api/v1",
		UsernameEnv: "STATURIX_IMPERVA_USER", PasswordEnv: "STATURIX_IMPERVA_PASS",
		OnPremCA: true, DefaultQty: "35", Unit: "web apps",
	},
	{
		Key: "imperva_dam", Label: "Imperva DAM (Core Databases)",
		DefaultMode: config.ModeEdgeCollector, DefaultURL: "https://mx.internal.bank.local:8083/SecureSphere/api/v1",
		UsernameEnv: "STATURIX_IMPERVA_USER", PasswordEnv: "STATURIX_IMPERVA_PASS",
		OnPremCA: true, DefaultQty: "20", Unit: "databases",
	},
	{
		Key: "crowdstrike_falcon", Label: "CrowdStrike Falcon (Cloud API)",
		DefaultMode: config.ModeCloudPull, DefaultURL: "https://api.eu-1.crowdstrike.com",
		ClientIDEnv: "STATURIX_CROWDSTRIKE_CLIENT_ID", SecretEnv: "STATURIX_CROWDSTRIKE_SECRET",
		OnPremCA: false, DefaultQty: "4200", Unit: "hosts",
	},
	{
		Key: "tenable_exposure", Label: "Tenable (.sc On-Prem / .io Cloud)",
		DefaultMode: config.ModeEdgeCollector, DefaultURL: "https://tenable.internal.bank.local/rest",
		AccessKeyEnv: "STATURIX_TENABLE_ACCESS_KEY", SecretKeyEnv: "STATURIX_TENABLE_SECRET_KEY",
		OnPremCA: true, DefaultQty: "4200", Unit: "assets",
	},
	{
		Key: "forcepoint_dlp", Label: "Forcepoint DLP (FSM On-Prem)",
		DefaultMode: config.ModeEdgeCollector, DefaultURL: "https://fsm.internal.bank.local:9443/dlp/rest/v1",
		UsernameEnv: "STATURIX_FORCEPOINT_USER", PasswordEnv: "STATURIX_FORCEPOINT_PASS",
		OnPremCA: true, DefaultQty: "4200", Unit: "endpoints",
	},
}

func RunWizard(outputPath string) error {
	r := bufio.NewReader(os.Stdin)
	prompt := func(q, def string) string {
		if def != "" {
			fmt.Printf("%s [%s]: ", q, def)
		} else {
			fmt.Printf("%s: ", q)
		}
		line, _ := r.ReadString('\n')
		line = strings.TrimSpace(line)
		if line == "" {
			return def
		}
		return line
	}

	fmt.Println("=== Staturix Edge Collector — Guided Setup Wizard ===")
	fmt.Println("No manual JSON editing required. Credentials stay strictly in local env vars.")
	fmt.Println()

	tenantID := prompt("Tenant ID", "tnt_savannah_bank_ke")
	pollStr := prompt("Poll interval in minutes", "240")
	pollMins, err := strconv.Atoi(pollStr)
	if err != nil || pollMins <= 0 {
		pollMins = 240
	}

	cfg := &config.Config{
		TenantID:         tenantID,
		PollIntervalMins: pollMins,
		Paused:           false,
		KillSwitchFile:   "/etc/staturix-collector/PAUSE_SYNC",
		AuditLogPath:     "/var/log/staturix-collector/outbound.jsonl",
		SpoolDir:         "/var/lib/staturix-collector/spool",
		ExportDir:        "/var/lib/staturix-collector/exports",
		MTLS: config.MTLSConfig{
			IngestURL:      "https://ingest.staturix.com/v1/telemetry",
			ConfigURL:      "https://ingest.staturix.com/v1/config",
			ClientCertPath: "/etc/staturix-collector/certs/client.crt",
			ClientKeyPath:  "/etc/staturix-collector/certs/client.key",
			TimeoutSeconds: 30,
		},
		Connectors: make(map[string]config.ConnectorConfig),
	}

	fmt.Println("\nSelect Wave-1 security controls to monitor on this host:")
	for _, p := range wave1Catalog {
		ans := strings.ToLower(prompt(fmt.Sprintf("Enable %s? (y/n)", p.Label), "n"))
		if ans != "y" && ans != "yes" {
			continue
		}
		modeIn := prompt("  Ingestion mode (edge_collector / cloud_pull / air_gap_export)", string(p.DefaultMode))
		urlIn := prompt("  Management console / API Base URL", p.DefaultURL)
		caIn := ""
		if p.OnPremCA {
			caIn = prompt("  Internal Bank CA cert path (leave blank if public TLS)", "/etc/staturix-collector/certs/internal-ca.crt")
		}
		qtyStr := prompt(fmt.Sprintf("  Licensed %s count (0 to skip license tracking)", p.Unit), p.DefaultQty)
		qty, _ := strconv.Atoi(qtyStr)
		if qty < 0 {
			qty = 0
		}

		cfg.Connectors[p.Key] = config.ConnectorConfig{
			Enabled:       true,
			IngestionMode: config.IngestionMode(modeIn),
			BaseURL:       urlIn,
			AuthType:      p.AuthType,
			UsernameEnv:   p.UsernameEnv,
			PasswordEnv:   p.PasswordEnv,
			AccessKeyEnv:  p.AccessKeyEnv,
			SecretKeyEnv:  p.SecretKeyEnv,
			ClientIDEnv:   p.ClientIDEnv,
			SecretEnv:     p.SecretEnv,
			CACertPath:    caIn,
			LicensedQty:   qty,
		}
		switch {
		case p.UsernameEnv != "":
			fmt.Printf("  -> Export %s and %s in your local env file.\n", p.UsernameEnv, p.PasswordEnv)
		case p.AccessKeyEnv != "":
			fmt.Printf("  -> Export %s and %s in your local env file.\n", p.AccessKeyEnv, p.SecretKeyEnv)
		case p.ClientIDEnv != "":
			fmt.Printf("  -> Export %s and %s in your local env file.\n", p.ClientIDEnv, p.SecretEnv)
		}
	}

	if err := config.Save(outputPath, cfg); err != nil {
		return err
	}
	fmt.Printf("\n[OK] Saved validated zero-secret config to %s\n", outputPath)
	fmt.Printf("Next step: verify locally with:\n  staturix-collector --config %s --dry-run\n", outputPath)
	return nil
}
