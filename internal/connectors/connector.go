package connectors

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net/http"
	"os"
	"time"

	"github.com/staturix/staturix-collector/internal/config"
	"github.com/staturix/staturix-collector/internal/schema"
)

// Connector defines the read-only interface every OEM plugin must implement.
type Connector interface {
	Name() string
	Domain() string
	Collect(ctx context.Context, tenantID, collectorVersion string, mock bool) (*schema.TelemetryEnvelope, error)
}

// NewConnector routes all 5 FY27 Wave 1 Strategic OEMs to their live read-only REST implementations.
func NewConnector(name, domain string, cfg config.ConnectorConfig) Connector {
	switch name {
	case "cyberark_pvwa":
		return NewCyberArkConnector(domain, cfg)
	case "crowdstrike_falcon":
		return NewCrowdStrikeConnector(domain, cfg)
	case "imperva_waf":
		return NewImpervaWAFConnector(domain, cfg)
	case "imperva_dam":
		return NewImpervaDAMConnector(domain, cfg)
	case "imperva_waf_dam":
		return NewImpervaConnector(domain, cfg)
	case "tenable_exposure":
		return NewTenableConnector(domain, cfg)
	case "forcepoint_dlp":
		return NewForcepointConnector(domain, cfg)
	case "entra_id_directory":
		return NewEntraIDConnector(domain, cfg)
	case "active_directory":
		return NewActiveDirectoryConnector(domain, cfg)
	default:
		return nil
	}
}

func newVendorHTTPClient(cfg config.ConnectorConfig) (*http.Client, error) {
	timeout := cfg.TimeoutSeconds
	if timeout <= 0 {
		timeout = 30
	}

	tlsCfg := &tls.Config{
		MinVersion: tls.VersionTLS12,
	}
	if cfg.CACertPath != "" {
		caBytes, err := os.ReadFile(cfg.CACertPath)
		if err != nil {
			return nil, fmt.Errorf("read connector CA cert %s: %w", cfg.CACertPath, err)
		}
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(caBytes) {
			return nil, fmt.Errorf("invalid PEM in connector CA cert %s", cfg.CACertPath)
		}
		tlsCfg.RootCAs = pool
	}

	return &http.Client{
		Timeout: time.Duration(timeout) * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: tlsCfg,
			Proxy:           http.ProxyFromEnvironment,
		},
	}, nil
}

func round1(v float64) float64 {
	return float64(int(v*10+0.5)) / 10
}

func clampPct(v float64) float64 {
	if v < 0 {
		return 0
	}
	if v > 100 {
		return 100
	}
	return round1(v)
}
