package connectors

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/staturix/staturix-collector/internal/config"
	"github.com/staturix/staturix-collector/internal/schema"
)

func TestEntraIDDirectoryConnector(t *testing.T) {
	var sawConsistencyHeader bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/oauth2/v2.0/token":
			_, _ = w.Write([]byte(`{"access_token":"entra-test-token"}`))
		case r.Method == http.MethodGet && r.URL.Path == "/v1.0/devices":
			if r.Header.Get("ConsistencyLevel") == "eventual" {
				sawConsistencyHeader = true
			}
			if r.URL.Query().Get("$top") != "1" || r.URL.Query().Get("$count") != "true" {
				t.Errorf("expected $count=true&$top=1, got %s", r.URL.RawQuery)
			}
			if strings.Contains(r.URL.Query().Get("$filter"), "approximateLastSignInDateTime") {
				_, _ = w.Write([]byte(`{"@odata.count":4050,"value":[{"id":"dev-1"}]}`))
			} else {
				_, _ = w.Write([]byte(`{"@odata.count":4320,"value":[{"id":"dev-1"}]}`))
			}
		case r.Method == http.MethodGet && r.URL.Path == "/v1.0/users":
			_, _ = w.Write([]byte(`{"@odata.count":4600,"value":[{"id":"usr-1"}]}`))
		case r.Method == http.MethodGet && r.URL.Path == "/v1.0/roleManagement/directory/roleAssignments":
			_, _ = w.Write([]byte(`{"@odata.count":480,"value":[{"id":"ra-1"}]}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	t.Setenv("TEST_ENTRA_CLIENT_ID", "cid")
	t.Setenv("TEST_ENTRA_CLIENT_SECRET", "csec")

	conn := NewEntraIDConnector("Asset & Identity Discovery", config.ConnectorConfig{
		Enabled:       true,
		IngestionMode: config.ModeCloudPull,
		BaseURL:       srv.URL + "/v1.0",
		TokenURL:      srv.URL + "/oauth2/v2.0/token",
		ClientIDEnv:   "TEST_ENTRA_CLIENT_ID",
		SecretEnv:     "TEST_ENTRA_CLIENT_SECRET",
	})
	conn.client = srv.Client()

	env, err := conn.Collect(context.Background(), "tnt_savannah_bank_ke", "1.3.0", false)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if err := env.Validate(); err != nil {
		t.Fatalf("schema validation failed: %v", err)
	}
	if !sawConsistencyHeader {
		t.Fatalf("expected ConsistencyLevel: eventual header on Microsoft Graph $count queries")
	}
	if env.Metrics["endpoints_discovered_active_30d"] != 4050 ||
		env.Metrics["endpoints_discovered_total"] != 4320 ||
		env.Metrics["privileged_accounts_discovered"] != 480 ||
		env.Metrics["directory_users_enabled"] != 4600 {
		t.Fatalf("unexpected Entra ID metrics: %+v", env.Metrics)
	}
}

func generateSelfSignedTestCert(t *testing.T) (tls.Certificate, string) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("keygen: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatalf("marshal key: %v", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	tlsCert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatalf("keypair: %v", err)
	}
	caPath := filepath.Join(t.TempDir(), "test-ad-ca.crt")
	if err := os.WriteFile(caPath, certPEM, 0o600); err != nil {
		t.Fatalf("write ca: %v", err)
	}
	return tlsCert, caPath
}

func TestActiveDirectoryLDAPSConnector(t *testing.T) {
	// Reject plaintext ldap:// immediately
	t.Setenv("TEST_AD_USER", "CN=staturix,DC=bank,DC=local")
	t.Setenv("TEST_AD_PASS", "readonly-secret")
	plainConn := NewActiveDirectoryConnector("Asset & Identity Discovery", config.ConnectorConfig{
		Enabled:     true,
		BaseURL:     "ldap://dc.internal.bank.local:389",
		BaseDN:      "DC=bank,DC=local",
		UsernameEnv: "TEST_AD_USER",
		PasswordEnv: "TEST_AD_PASS",
	})
	if _, err := plainConn.Collect(context.Background(), "tnt_savannah_bank_ke", "1.3.0", false); err == nil {
		t.Fatalf("expected plaintext ldap:// to be rejected")
	}

	// Start in-process TLS 1.2+ mock LDAPS server speaking RFC 4511 BER + Paged Results Control
	tlsCert, caPath := generateSelfSignedTestCert(t)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{tlsCert},
	})
	if err != nil {
		t.Fatalf("tls listen: %v", err)
	}
	defer ln.Close()

	// Counts returned across the 4 queries:
	// 1. total computers = 5 (split across 2 pages: 3 + 2 to test RFC 2696 pagination!)
	// 2. active computers 30d = 4
	// 3. active servers 30d = 2
	// 4. privileged accounts (adminCount=1) = 3
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		r := bufio.NewReader(conn)
		searchIdx := 0
		for {
			tag, body, err := readBERElement(r)
			if err != nil || tag != 0x30 {
				return
			}
			_, idBytes, rest, err := decodeBERElement(body)
			if err != nil {
				return
			}
			msgID := decodeBERInt(idBytes)
			opTag, _, _, err := decodeBERElement(rest)
			if err != nil {
				return
			}

			switch opTag {
			case 0x60: // BindRequest -> BindResponse (success = 0)
				bindResp := berTag(0x61, concatBytes(berEnum(0), berOctetString(""), berOctetString("")))
				_, _ = conn.Write(berSequence(berInt(msgID), bindResp))
			case 0x63: // SearchRequest
				searchIdx++
				var entries int
				var nextCookie []byte
				switch searchIdx {
				case 1: // query 1, page 1 -> 3 entries + cookie
					entries = 3
					nextCookie = []byte("page2")
				case 2: // query 1, page 2 -> 2 entries + empty cookie (total = 5)
					entries = 2
				case 3: // query 2 (active 30d) -> 4 entries
					entries = 4
				case 4: // query 3 (servers 30d) -> 2 entries
					entries = 2
				case 5: // query 4 (privileged adminCount=1) -> 3 entries
					entries = 3
				}
				for i := 0; i < entries; i++ {
					entry := berTag(0x64, concatBytes(berOctetString("CN=obj,DC=bank,DC=local"), berSequence()))
					_, _ = conn.Write(berSequence(berInt(msgID), entry))
				}
				done := berTag(0x65, concatBytes(berEnum(0), berOctetString(""), berOctetString("")))
				ctrlVal := berSequence(berInt(0), berOctetStringBytes(nextCookie))
				ctrl := berSequence(berOctetString(ldapOIDPagedResults), berBool(false), berOctetStringBytes(ctrlVal))
				_, _ = conn.Write(berSequence(berInt(msgID), done, berTag(0xA0, ctrl)))
			case 0x42: // UnbindRequest
				return
			}
		}
	}()

	adConn := NewActiveDirectoryConnector("Asset & Identity Discovery", config.ConnectorConfig{
		Enabled:       true,
		IngestionMode: config.ModeEdgeCollector,
		BaseURL:       "ldaps://" + ln.Addr().String(),
		BaseDN:        "DC=bank,DC=local",
		UsernameEnv:   "TEST_AD_USER",
		PasswordEnv:   "TEST_AD_PASS",
		CACertPath:    caPath,
	})

	env, err := adConn.Collect(context.Background(), "tnt_savannah_bank_ke", "1.3.0", false)
	if err != nil {
		t.Fatalf("unexpected LDAPS error: %v", err)
	}
	if err := env.Validate(); err != nil {
		t.Fatalf("schema validation failed: %v", err)
	}
	if env.HealthStatus != schema.HealthHealthy {
		t.Fatalf("expected HEALTHY, got %s", env.HealthStatus)
	}
	if env.Metrics["endpoints_discovered_total"] != 5 ||
		env.Metrics["endpoints_discovered_active_30d"] != 4 ||
		env.Metrics["servers_discovered_active_30d"] != 2 ||
		env.Metrics["privileged_accounts_discovered"] != 3 {
		t.Fatalf("unexpected AD LDAPS metrics: %+v", env.Metrics)
	}
}

func TestReconcileInScopeAssetsAutoAndManualOverride(t *testing.T) {
	var estate DiscoveredEstate
	estate.MergeEnvelope(&schema.TelemetryEnvelope{
		Outcome: schema.OutcomeSuccess,
		Metrics: map[string]float64{
			"endpoints_discovered_active_30d": 3900,
			"endpoints_discovered_total":      4100,
			"privileged_accounts_discovered":  450,
		},
	})
	estate.MergeEnvelope(&schema.TelemetryEnvelope{
		Outcome: schema.OutcomeSuccess,
		Metrics: map[string]float64{
			"endpoints_discovered_active_30d": 4050,
			"privileged_accounts_discovered":  420,
		},
	})

	// Hybrid merge keeps max per dimension
	if estate.EndpointsActive30d != 4050 || estate.PrivilegedAccounts != 450 {
		t.Fatalf("unexpected merged estate: %+v", estate)
	}

	// Auto mode (in_scope_assets=0) populates CrowdStrike, Forcepoint, Tenable, CyberArk
	csCfg, auto := ReconcileInScopeAssets("crowdstrike_falcon", config.ConnectorConfig{InScopeAssets: 0}, estate)
	if !auto || csCfg.InScopeAssets != 4050 {
		t.Fatalf("expected crowdstrike auto in_scope_assets=4050, got %+v (auto=%v)", csCfg, auto)
	}
	caCfg, auto := ReconcileInScopeAssets("cyberark_pvwa", config.ConnectorConfig{InScopeAssets: 0}, estate)
	if !auto || caCfg.InScopeAssets != 450 {
		t.Fatalf("expected cyberark auto in_scope_assets=450, got %+v (auto=%v)", caCfg, auto)
	}

	// Explicit manual override (e.g. Imperva DAM = 10 prod DBs or manual CrowdStrike = 5000) is NEVER overwritten
	damCfg, auto := ReconcileInScopeAssets("imperva_dam", config.ConnectorConfig{InScopeAssets: 10}, estate)
	if auto || damCfg.InScopeAssets != 10 {
		t.Fatalf("expected manual imperva_dam in_scope_assets=10 preserved, got %+v", damCfg)
	}
	manualCS, auto := ReconcileInScopeAssets("crowdstrike_falcon", config.ConnectorConfig{InScopeAssets: 5000}, estate)
	if auto || manualCS.InScopeAssets != 5000 {
		t.Fatalf("expected manual crowdstrike in_scope_assets=5000 preserved, got %+v", manualCS)
	}
}
