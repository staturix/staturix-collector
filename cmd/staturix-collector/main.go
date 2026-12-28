package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"sort"
	"time"

	"github.com/staturix/staturix-collector/internal/audit"
	"github.com/staturix/staturix-collector/internal/config"
	"github.com/staturix/staturix-collector/internal/connectors"
	"github.com/staturix/staturix-collector/internal/schema"
	"github.com/staturix/staturix-collector/internal/setup"
	"github.com/staturix/staturix-collector/internal/transport"
)

const Version = "1.3.0-pilot-hardened"

var domainMap = map[string]string{
	"cyberark_pvwa":      "Identity (PAM)",
	"imperva_waf":        "AppSec & Perimeter",
	"imperva_dam":        "Data & DB Security",
	"imperva_waf_dam":    "AppSec & Data",
	"tenable_exposure":   "Exposure Management",
	"forcepoint_dlp":     "Data Security (DLP)",
	"crowdstrike_falcon": "Endpoint / XDR",
	"entra_id_directory": "Asset & Identity Discovery",
	"active_directory":   "Asset & Identity Discovery",
}

func pushWithRetry(ctx context.Context, client *transport.Client, env *schema.TelemetryEnvelope, maxAttempts int) error {
	backoff := time.Second
	var lastErr error
	for attempt := 1; attempt <= maxAttempts; attempt++ {
		if err := client.Push(ctx, env); err == nil {
			return nil
		} else {
			lastErr = err
			if transport.IsPermanentRejection(err) {
				return err
			}
			if attempt < maxAttempts {
				log.Printf("[WARN] push attempt %d/%d failed for %s (%v); retrying in %s", attempt, maxAttempts, env.Connector, err, backoff)
				select {
				case <-ctx.Done():
					return ctx.Err()
				case <-time.After(backoff):
					backoff *= 2
				}
			}
		}
	}
	return lastErr
}

func main() {
	cfgPath := flag.String("config", "configs/collector.example.json", "Path to collector JSON config")
	runSetup := flag.Bool("setup", false, "Run interactive CLI wizard to generate collector.json")
	dryRun := flag.Bool("dry-run", false, "Print validated JSON payloads locally without transmitting to Staturix")
	exportOnly := flag.Bool("export-only", false, "Suppress transmission to Staturix and write JSON export locally (enabled OEM connectors still query their configured APIs)")
	mockMode := flag.Bool("mock", false, "Use mock telemetry instead of live OEM REST API calls")
	once := flag.Bool("once", true, "Run a single collection cycle and exit (set --once=false for continuous service)")
	showVer := flag.Bool("version", false, "Print collector version")
	flag.Parse()

	if *showVer {
		fmt.Printf("staturix-collector %s (Zero-Inbound | Zero-PII | Outbound mTLS Control Plane)\n", Version)
		return
	}

	if *runSetup {
		if err := setup.RunWizard(*cfgPath); err != nil {
			log.Fatalf("setup wizard failed: %v", err)
		}
		return
	}

	cfg, err := config.Load(*cfgPath)
	if err != nil {
		log.Fatalf("config error: %v", err)
	}

	var mtlsClient *transport.Client
	if !*dryRun && !*exportOnly {
		mtlsClient, err = transport.NewMTLSClient(cfg.MTLS)
		if err != nil {
			log.Fatalf("mTLS client init failed: %v", err)
		}
	}

	runCycle := func() bool {
		// 1. Customer-local kill switch checked before collection
		if cfg.IsKillSwitchActive() {
			log.Println("[LOCAL KILL SWITCH ACTIVE] Collection paused by local customer control.")
			return false
		}

		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()

		// 2. Outbound Control-Plane Heartbeat (remembered RemotePaused survives fetch errors)
		intervalChanged := false
		if mtlsClient != nil {
			remoteCfg, err := mtlsClient.FetchConfig(ctx, cfg.TenantID, Version)
			if err != nil {
				log.Printf("[WARN] outbound control-plane config pull failed (retaining last known pause/interval state): %v", err)
			} else {
				var oldMins, newMins int
				intervalChanged, oldMins, newMins = cfg.ApplyRemoteConfig(remoteCfg)
				if intervalChanged {
					log.Printf("[CONTROL PLANE] Updated poll interval from %dm to %dm (config_version=%d)",
						oldMins, newMins, cfg.RemoteConfigVersion)
				}
			}
		}

		// Enforce pause state REGARDLESS of whether the latest FetchConfig succeeded
		if cfg.IsEffectivelyPaused() {
			log.Printf("[PAUSE SYNC ACTIVE] Collection paused (config_version=%d). Skipping telemetry push.", cfg.RemoteConfigVersion)
			return intervalChanged
		}

		// 3. Collect Zero-PII posture summaries from enabled connectors.
		// Phase 3A: Run directory discovery connectors (AD / Entra ID) FIRST to resolve live
		// in_scope_assets denominators for auto-mode security controls.
		// Phase 3B: Run security control connectors, applying reconciled in_scope_assets when 0.
		var dirNames, ctrlNames []string
		for name, ccfg := range cfg.Connectors {
			if !ccfg.Enabled {
				continue
			}
			if connectors.IsDirectoryConnector(name) {
				dirNames = append(dirNames, name)
			} else {
				ctrlNames = append(ctrlNames, name)
			}
		}
		sort.Strings(dirNames)
		sort.Strings(ctrlNames)

		var envelopes []*schema.TelemetryEnvelope
		var discovered connectors.DiscoveredEstate

		collectOne := func(name string, ccfg config.ConnectorConfig) *schema.TelemetryEnvelope {
			domain := domainMap[name]
			if domain == "" {
				domain = "Security Control"
			}
			conn := connectors.NewConnector(name, domain, ccfg)
			if conn == nil {
				log.Printf("[WARN] unknown connector %q skipped", name)
				return nil
			}
			connCtx, connCancel := context.WithTimeout(ctx, 45*time.Second)
			env, err := conn.Collect(connCtx, cfg.TenantID, Version, *mockMode)
			connCancel()
			if err != nil {
				log.Printf("[ERROR] connector %s collection failed (emitting UNAVAILABLE/OFFLINE): %v", name, err)
				env = schema.NewFailureEnvelope(
					cfg.TenantID, Version, name, domain,
					schema.OutcomeUnavailable, schema.HealthOffline, "collection_failed",
				)
			}
			if err := env.Validate(); err != nil {
				log.Printf("[BLOCKED] Zero-PII guard rejected %s (emitting INVALID/UNKNOWN): %v", name, err)
				env = schema.NewFailureEnvelope(
					cfg.TenantID, Version, name, domain,
					schema.OutcomeInvalid, schema.HealthUnknown, "schema_or_pii_guard_rejected",
				)
			}
			return env
		}

		for _, name := range dirNames {
			if env := collectOne(name, cfg.Connectors[name]); env != nil {
				discovered.MergeEnvelope(env)
				envelopes = append(envelopes, env)
			}
		}

		for _, name := range ctrlNames {
			effectiveCfg, autoPopulated := connectors.ReconcileInScopeAssets(name, cfg.Connectors[name], discovered)
			if autoPopulated {
				log.Printf("[AUTO-SCOPE] %s in_scope_assets=%d (from directory discovery)", name, effectiveCfg.InScopeAssets)
			}
			if env := collectOne(name, effectiveCfg); env != nil {
				envelopes = append(envelopes, env)
			}
		}

		if *dryRun {
			b, _ := json.MarshalIndent(envelopes, "", "  ")
			fmt.Println(string(b))
			return false
		}

		if *exportOnly {
			outFile, err := audit.WriteAirGapExport(cfg.ExportDir, envelopes)
			if err != nil {
				log.Fatalf("air-gap export failed: %v", err)
			}
			log.Printf("[EXPORT-ONLY] Wrote %d zero-PII payloads to %s", len(envelopes), outFile)
			return false
		}

		// Re-check local kill switch right before transmission
		if cfg.IsKillSwitchActive() {
			log.Println("[LOCAL KILL SWITCH ACTIVE] Transmission aborted before uplink.")
			return intervalChanged
		}

		// Persist before transmission so a crash or outage cannot silently lose telemetry.
		for _, env := range envelopes {
			if _, err := audit.Queue(cfg.SpoolDir, env); err != nil {
				log.Printf("[ERROR] durable telemetry queue: %v", err)
			}
		}
		queued, err := audit.Pending(cfg.SpoolDir)
		if err != nil {
			log.Printf("[ERROR] read telemetry queue: %v", err)
			return intervalChanged
		}
		for _, file := range queued {
			if cfg.IsEffectivelyPaused() {
				break
			}
			env, err := audit.ReadQueued(file)
			if err != nil {
				log.Printf("[ERROR] queued telemetry invalid: %s", filepath.Base(file))
				if err := audit.Quarantine(file); err != nil {
					log.Printf("[ERROR] preserve rejected telemetry: %v", err)
					break
				}
				continue
			}
			if err := pushWithRetry(ctx, mtlsClient, env, 3); err != nil {
				if transport.IsPayloadRejection(err) {
					if qerr := audit.Quarantine(file); qerr != nil {
						log.Printf("[ERROR] preserve rejected telemetry: %v", qerr)
						break
					}
					log.Printf("[WARN] rejected telemetry preserved for operator review: %s", filepath.Base(file))
					continue
				}
				log.Printf("[WARN] telemetry retained for next cycle: %v", err)
				break
			}
			if err := audit.AppendOutboundLog(cfg.AuditLogPath, env); err != nil {
				log.Printf("[WARN] delivered telemetry but local audit log write failed: %v", err)
			}
			if err := os.Remove(file); err != nil {
				log.Printf("[ERROR] acknowledge queued telemetry: %v", err)
				break
			}
			log.Printf("[OK] Pushed %s (%s | %s)", env.Connector, env.Outcome, env.HealthStatus)
		}

		return intervalChanged
	}

	runCycle()
	if !*once {
		ticker := time.NewTicker(time.Duration(cfg.PollIntervalMins) * time.Minute)
		defer ticker.Stop()
		for range ticker.C {
			if runCycle() {
				ticker.Reset(time.Duration(cfg.PollIntervalMins) * time.Minute)
			}
		}
	}
	os.Exit(0)
}
