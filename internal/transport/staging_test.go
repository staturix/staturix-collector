package transport

import (
	"context"
	"crypto/tls"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/staturix/staturix-collector/internal/config"
	"github.com/staturix/staturix-collector/internal/schema"
)

func TestStagingBearerUsesVerifiedHTTPSForConfigAndTelemetry(t *testing.T) {
	token := strings.Repeat("s", 32)
	t.Setenv("STATURIX_TEST_INGEST_TOKEN", token)
	calls := 0
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls++
		if r.Header.Get("Authorization") != "Bearer "+token {
			t.Error("missing staging bearer authentication")
			w.WriteHeader(403)
			return
		}
		if r.URL.Path == "/v1/config" {
			w.Header().Set("Content-Type", "application/json")
			w.Write([]byte(`{"tenant_id":"tnt_test","config_version":1,"poll_interval_minutes":5,"paused":false}`))
			return
		}
		w.WriteHeader(202)
	}))
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS13}
	srv.StartTLS()
	defer srv.Close()
	ca := filepath.Join(t.TempDir(), "server-ca.crt")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0600); err != nil {
		t.Fatal(err)
	}
	c, err := NewMTLSClient(config.MTLSConfig{IngestURL: srv.URL + "/v1/telemetry", CACertPath: ca, BearerTokenEnv: "STATURIX_TEST_INGEST_TOKEN"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err = c.FetchConfig(context.Background(), "tnt_test", "1.3.0"); err != nil {
		t.Fatal(err)
	}
	e := schema.NewEnvelope("tnt_test", "1.3.0", "imperva_waf_dam", "AppSec & Data", schema.HealthOffline, map[string]float64{"gateway_uptime_pct": 0})
	if err = c.Push(context.Background(), e); err != nil {
		t.Fatal(err)
	}
	if calls != 2 {
		t.Fatalf("got %d authenticated calls", calls)
	}
}
func TestStagingTransportRejectsInsecureAndIncompleteConfiguration(t *testing.T) {
	for _, cfg := range []config.MTLSConfig{
		{IngestURL: "http://example.test/v1/telemetry", BearerTokenEnv: "STATURIX_TEST_TOKEN"},
		{IngestURL: "https://example.test/v1/telemetry"},
		{IngestURL: "https://example.test/v1/telemetry", ClientCertPath: "only-cert.crt"},
		{IngestURL: "https://example.test/v1/telemetry", BearerTokenEnv: "token-value-not-an-env"},
		{IngestURL: "https://example.test/v1/telemetry", BearerTokenEnv: "STATURIX_TEST_TOKEN"},
	} {
		if _, err := NewMTLSClient(cfg); err == nil {
			t.Fatalf("accepted unsafe/incomplete transport %+v", cfg)
		}
	}
	t.Setenv("STATURIX_TEST_TOKEN", strings.Repeat("s", 32))
	if _, err := NewMTLSClient(config.MTLSConfig{IngestURL: "https://example.test/v1/telemetry", ConfigURL: "https://other.test/v1/config", BearerTokenEnv: "STATURIX_TEST_TOKEN"}); err == nil {
		t.Fatal("staging token could be forwarded to another host")
	}
}
func TestRejectionClassification(t *testing.T) {
	for _, status := range []int{400, 409, 410, 413, 415, 422} {
		err := &Rejection{status}
		if !IsPermanentRejection(err) || !IsPayloadRejection(err) {
			t.Fatal(status)
		}
	}
	for _, status := range []int{401, 403, 404} {
		err := &Rejection{status}
		if !IsPermanentRejection(err) || IsPayloadRejection(err) {
			t.Fatal("configuration/authentication failures must retain queued data", status)
		}
	}
	for _, status := range []int{408, 425, 429, 500, 503} {
		err := &Rejection{status}
		if IsPermanentRejection(err) || IsPayloadRejection(err) {
			t.Fatal("retryable failure rejected", status)
		}
	}
}

func TestFlyStagingConfigInitializesTransport(t *testing.T) {
	cfgPath := filepath.Join("..", "..", "configs", "collector.fly-staging.json")
	cfg, err := config.Load(cfgPath)
	if err != nil {
		t.Fatalf("load fly-staging config: %v", err)
	}
	if cfg.MTLS.BearerTokenEnv == "" {
		t.Fatal("collector.fly-staging.json must configure bearer_token_env")
	}
	t.Setenv(cfg.MTLS.BearerTokenEnv, strings.Repeat("s", 32))
	if _, err := NewMTLSClient(cfg.MTLS); err != nil {
		t.Fatalf("collector.fly-staging.json failed NewMTLSClient: %v", err)
	}
}
