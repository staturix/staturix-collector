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
	Key         string
	Label       string
	DefaultMode config.IngestionMode
	DefaultURL  string
	APIKeyEnv   string
	ClientIDEnv string
	SecretEnv   string
}

var wave1Catalog = []pluginTemplate{
	{"cyberark_pvwa", "CyberArk PVWA (PAM - Live REST Ready)", config.ModeEdgeCollector, "https://pvwa.internal.bank.local/PasswordVault/API", "STATURIX_CYBERARK_TOKEN", "", ""},
	{"crowdstrike_falcon", "CrowdStrike Falcon (Cloud API - Live REST Ready)", config.ModeCloudPull, "https://api.crowdstrike.com", "", "STATURIX_CS_CLIENT_ID", "STATURIX_CS_CLIENT_SECRET"},
	{"imperva_waf_dam", "Imperva SecureSphere MX / Cloud WAF", config.ModeEdgeCollector, "https://mx.internal.bank.local:8083/SecureSphere/api/v1", "STATURIX_IMPERVA_TOKEN", "", ""},
	{"tenable_exposure", "Tenable (.sc On-Prem / .io Cloud)", config.ModeEdgeCollector, "https://tenable.internal.bank.local/rest", "STATURIX_TENABLE_KEYS", "", ""},
	{"forcepoint_dlp", "Forcepoint DLP (FSM On-Prem)", config.ModeEdgeCollector, "https://fsm.internal.bank.local:9443/dlp/rest/v1", "STATURIX_FORCEPOINT_TOKEN", "", ""},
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
	fmt.Println("No manual JSON editing required. Secrets stay strictly in local env vars.")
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
		ExportDir:        "./exports",
		MTLS: config.MTLSConfig{
			IngestURL:      "https://ingest.staturix.io/v1/telemetry",
			ConfigURL:      "https://ingest.staturix.io/v1/config",
			ClientCertPath: "/etc/staturix-collector/certs/client.crt",
			ClientKeyPath:  "/etc/staturix-collector/certs/client.key",
			CACertPath:     "/etc/staturix-collector/certs/staturix-ca.crt",
			TimeoutSeconds: 30,
		},
		Connectors: make(map[string]config.ConnectorConfig),
	}

	fmt.Println("\nSelect Wave 1 security controls to monitor:")
	for _, p := range wave1Catalog {
		ans := strings.ToLower(prompt(fmt.Sprintf("Enable %s? (y/n)", p.Label), "n"))
		if ans != "y" && ans != "yes" {
			cfg.Connectors[p.Key] = config.ConnectorConfig{Enabled: false, IngestionMode: p.DefaultMode}
			continue
		}
		modeIn := prompt("  Ingestion mode (edge_collector / cloud_pull / air_gap_export)", string(p.DefaultMode))
		urlIn := prompt("  Management console / API Base URL", p.DefaultURL)
		qtyStr := prompt("  Licensed asset/seat count", "1000")
		qty, _ := strconv.Atoi(qtyStr)

		cfg.Connectors[p.Key] = config.ConnectorConfig{
			Enabled:       true,
			IngestionMode: config.IngestionMode(modeIn),
			BaseURL:       urlIn,
			APIKeyEnv:     p.APIKeyEnv,
			ClientIDEnv:   p.ClientIDEnv,
			SecretEnv:     p.SecretEnv,
			LicensedQty:   qty,
		}
		if p.APIKeyEnv != "" {
			fmt.Printf("  -> Reminder: export %s='<read-only-token>' locally before running.\n", p.APIKeyEnv)
		} else {
			fmt.Printf("  -> Reminder: export %s and %s locally before running.\n", p.ClientIDEnv, p.SecretEnv)
		}
	}

	if err := config.Save(outputPath, cfg); err != nil {
		return err
	}
	fmt.Printf("\n[OK] Saved validated config to %s\n", outputPath)
	fmt.Printf("Next step: test locally with:\n  staturix-collector --config %s --dry-run\n", outputPath)
	return nil
}
