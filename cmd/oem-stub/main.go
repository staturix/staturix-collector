package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net/http"
	"strings"
	"sync"
)

// StubServer simulates the real read-only REST APIs and authentication flows of all 5 Wave-1 OEMs
// (CyberArk PVWA/ISPSS, Imperva SecureSphere MX, CrowdStrike Falcon, Tenable.sc/io, Forcepoint DLP)
// so staturix-collector can be tested end-to-end WITHOUT --mock.
type StubServer struct {
	mu       sync.RWMutex
	scenario string
}

var validScenarios = map[string]string{
	"healthy":            "All 5 OEMs healthy and above CBK/ODPC thresholds",
	"dlp-drift":          "Forcepoint DLP drifts to 78.6% blocking (DEGRADED, ODPC finding, no 69-cap)",
	"imperva-alert-only": "Imperva WAF/DAM drifts to 60% blocking (DEGRADED, triggers 69-point ceiling)",
	"cyberark-outage":    "CyberArk CPM & PSM disconnected (OFFLINE, triggers 69-point ceiling)",
	"crowdstrike-rfm":    "CrowdStrike sensors degraded with low prevention enforcement",
	"tenable-offline":    "All Tenable scanners offline (OFFLINE, triggers 69-point ceiling)",
}

func NewStubServer(scenario string) *StubServer {
	if _, ok := validScenarios[scenario]; !ok {
		scenario = "healthy"
	}
	return &StubServer{scenario: scenario}
}

func (s *StubServer) Scenario() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.scenario
}

func (s *StubServer) SetScenario(name string) bool {
	if _, ok := validScenarios[name]; !ok {
		return false
	}
	s.mu.Lock()
	s.scenario = name
	s.mu.Unlock()
	return true
}

func (s *StubServer) Handler() http.Handler {
	mux := http.NewServeMux()

	// Stub control / health endpoints
	mux.HandleFunc("/_stub/status", s.handleStubStatus)
	mux.HandleFunc("/_stub/scenario", s.handleStubScenario)

	// 1. CyberArk PVWA & Privilege Cloud ISPSS
	mux.HandleFunc("/oauth2/platformtoken", s.handleCyberArkISPSSAuth)
	mux.HandleFunc("/PasswordVault/API/", s.handleCyberArk)

	// 2. Imperva SecureSphere MX
	mux.HandleFunc("/SecureSphere/api/v1/", s.handleImperva)

	// 3. CrowdStrike Falcon
	mux.HandleFunc("/crowdstrike/", s.handleCrowdStrike)

	// 4. Tenable.sc & Tenable.io
	mux.HandleFunc("/tenable-sc/rest/", s.handleTenableSC)
	mux.HandleFunc("/tenable-io/", s.handleTenableIO)

	// 5. Forcepoint DLP FSM
	mux.HandleFunc("/forcepoint/dlp/rest/v1/", s.handleForcepoint)

	return loggingMiddleware(mux)
}

func loggingMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		log.Printf("[OEM-STUB] %s %s", r.Method, r.URL.RequestURI())
		next.ServeHTTP(w, r)
	})
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func (s *StubServer) handleStubStatus(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"status":              "ok",
		"scenario":            s.Scenario(),
		"available_scenarios": validScenarios,
		"oems": []string{
			"cyberark_pvwa (/PasswordVault/API & /oauth2/platformtoken)",
			"imperva_waf & imperva_dam (/SecureSphere/api/v1)",
			"crowdstrike_falcon (/crowdstrike)",
			"tenable_exposure (/tenable-sc/rest & /tenable-io)",
			"forcepoint_dlp (/forcepoint/dlp/rest/v1)",
		},
	})
}

func (s *StubServer) handleStubScenario(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost && r.Method != http.MethodPut {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "use POST /_stub/scenario?name=<scenario>"})
		return
	}
	name := strings.TrimSpace(r.URL.Query().Get("name"))
	if !s.SetScenario(name) {
		writeJSON(w, http.StatusBadRequest, map[string]any{
			"error":               "unknown scenario",
			"available_scenarios": validScenarios,
		})
		return
	}
	log.Printf("[OEM-STUB] switched scenario -> %s", name)
	writeJSON(w, http.StatusOK, map[string]string{"scenario": name})
}

// ================= 1. CYBERARK PVWA & ISPSS =================

func (s *StubServer) handleCyberArkISPSSAuth(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	_ = r.ParseForm()
	if r.FormValue("client_id") == "" || r.FormValue("client_secret") == "" {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "missing client_id or client_secret"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"access_token": "stub-cyberark-ispss-token",
		"token_type":   "Bearer",
		"expires_in":   3600,
	})
}

func (s *StubServer) handleCyberArk(w http.ResponseWriter, r *http.Request) {
	rel := strings.TrimPrefix(r.URL.Path, "/PasswordVault/API")

	// Auth logon (Self-Hosted PVWA)
	if r.Method == http.MethodPost && strings.HasPrefix(rel, "/Auth/") && strings.HasSuffix(rel, "/Logon") {
		var body struct {
			Username string `json:"username"`
			Password string `json:"password"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.Username == "" || body.Password == "" {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"ErrorCode": "PASWS006E", "ErrorMessage": "Invalid credentials"})
			return
		}
		writeJSON(w, http.StatusOK, "stub-pvwa-session-token")
		return
	}

	if r.Method == http.MethodPost && rel == "/Auth/Logoff" {
		w.WriteHeader(http.StatusOK)
		return
	}

	if strings.TrimSpace(r.Header.Get("Authorization")) == "" {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"ErrorCode": "CAWS00001E", "ErrorMessage": "Missing Authorization header"})
		return
	}

	sc := s.Scenario()
	switch rel {
	case "/Safes":
		writeJSON(w, http.StatusOK, map[string]any{
			"value": []any{},
			"count": 142,
		})
	case "/Accounts":
		if strings.EqualFold(r.URL.Query().Get("savedFilter"), "PolicyFailures") {
			failed := 9
			if sc == "cyberark-outage" {
				failed = 140
			}
			writeJSON(w, http.StatusOK, map[string]any{
				"value": []any{},
				"count": failed,
			})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"value": []any{},
			"count": 465,
		})
	case "/ComponentsMonitoringSummary":
		psmUp, psmTotal := 3, 3
		cpmUp, cpmTotal := 2, 2
		if sc == "cyberark-outage" {
			psmUp = 0
			cpmUp = 0
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"Components": []map[string]any{
				{
					"ComponentID":             "SessionManagement",
					"ComponentName":           "Privileged Session Manager",
					"ConnectedComponentCount": psmUp,
					"ComponentTotalCount":     psmTotal,
				},
				{
					"ComponentID":             "CPM",
					"ComponentName":           "Central Policy Manager",
					"ConnectedComponentCount": cpmUp,
					"ComponentTotalCount":     cpmTotal,
				},
				{
					"ComponentID":             "PVWA",
					"ComponentName":           "Password Vault Web Access",
					"ConnectedComponentCount": 2,
					"ComponentTotalCount":     2,
				},
			},
		})
	default:
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "unsupported CyberArk stub path: " + rel})
	}
}

// ================= 2. IMPERVA SECURESPHERE MX =================

func (s *StubServer) handleImperva(w http.ResponseWriter, r *http.Request) {
	rel := strings.TrimPrefix(r.URL.Path, "/SecureSphere/api/v1")

	if rel == "/auth/session" {
		if r.Method == http.MethodPost {
			user, pass, ok := r.BasicAuth()
			if !ok || user == "" || pass == "" {
				writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "Basic auth required"})
				return
			}
			http.SetCookie(w, &http.Cookie{Name: "JSESSIONID", Value: "stub-mx-session-id", Path: "/"})
			writeJSON(w, http.StatusOK, map[string]string{"session-id": "JSESSIONID=stub-mx-session-id"})
			return
		}
		if r.Method == http.MethodDelete {
			w.WriteHeader(http.StatusOK)
			return
		}
	}

	if !strings.Contains(r.Header.Get("Cookie"), "JSESSIONID=") {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "Missing JSESSIONID cookie"})
		return
	}

	sc := s.Scenario()
	switch {
	case rel == "/conf/gateways":
		writeJSON(w, http.StatusOK, map[string]any{
			"gateways": []map[string]any{
				{"name": "gw-nbo-01", "status": "Running"},
				{"name": "gw-nbo-02", "status": "Running"},
				{"name": "gw-dr-01", "status": "Running"},
			},
		})
	case rel == "/conf/sites":
		writeJSON(w, http.StatusOK, map[string]any{
			"sites": []string{"CoreBanking-NBO", "DigitalChannels-NBO"},
		})
	case rel == "/conf/serverGroups/CoreBanking-NBO":
		writeJSON(w, http.StatusOK, map[string]any{
			"server-groups": []string{"T24-Core-DB", "RTGS-Switch"},
		})
	case rel == "/conf/serverGroups/DigitalChannels-NBO":
		writeJSON(w, http.StatusOK, map[string]any{
			"server-groups": []string{"InternetBanking", "MobileAPI"},
		})
	case strings.HasPrefix(rel, "/conf/webServices/"):
		if strings.Contains(rel, "DigitalChannels-NBO") {
			writeJSON(w, http.StatusOK, map[string]any{
				"web-services": []string{"retail-web", "corp-web", "open-banking-api", "ussd-gw", "mpesa-bridge", "card-portal", "kyc-api", "fx-portal", "onboarding-web", "agency-api", "payments-api", "swift-web"},
			})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"web-services": []string{"core-admin-web", "rtgs-web"}})
	case strings.HasPrefix(rel, "/conf/dbServices/"):
		if strings.Contains(rel, "CoreBanking-NBO") {
			writeJSON(w, http.StatusOK, map[string]any{
				"db-services": []string{"core-oracle-01", "core-oracle-02", "ledger-db", "cards-db", "aml-db", "kyc-db", "treasury-db", "loans-db", "swift-db", "audit-db"},
			})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"db-services": []string{"digital-pg-01", "digital-pg-02"}})
	case rel == "/conf/policies/security/webApplicationCustomPolicies":
		if sc == "imperva-alert-only" {
			writeJSON(w, http.StatusOK, map[string]any{
				"policies": []map[string]any{
					{"enabled": true, "action": "block"},
					{"enabled": true, "action": "block"},
					{"enabled": true, "action": "alert"},
					{"enabled": true, "action": "alert"},
					{"enabled": true, "action": "alert"},
				},
			})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"policies": []map[string]any{
				{"enabled": true, "action": "block"},
				{"enabled": true, "action": "block"},
				{"enabled": true, "action": "block"},
				{"enabled": true, "action": "block"},
				{"enabled": true, "action": "block"},
				{"enabled": true, "action": "block"},
				{"enabled": true, "action": "block"},
				{"enabled": true, "action": "block"},
				{"enabled": true, "action": "block"},
				{"enabled": true, "action": "alert"},
				{"enabled": false, "action": "alert"},
			},
		})
	case rel == "/conf/policies/security/dbServiceCustomPolicies":
		if sc == "imperva-alert-only" {
			writeJSON(w, http.StatusOK, map[string]any{
				"policies": []map[string]any{
					{"enabled": true, "action": "block"},
					{"enabled": true, "action": "block"},
					{"enabled": true, "action": "block"},
					{"enabled": true, "action": "alert"},
					{"enabled": true, "action": "alert"},
				},
			})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"policies": []map[string]any{
				{"enabled": true, "action": "block"},
				{"enabled": true, "action": "block"},
				{"enabled": true, "action": "block"},
				{"enabled": true, "action": "block"},
				{"enabled": true, "action": "block"},
			},
		})
	case rel == "/conf/policies/security/firewallPolicies":
		writeJSON(w, http.StatusOK, map[string]any{
			"policies": []map[string]any{
				{"enabled": true, "action": "block"},
				{"enabled": true, "action": "block"},
			},
		})
	default:
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "unsupported Imperva stub path: " + rel})
	}
}

// ================= 3. CROWDSTRIKE FALCON =================

func (s *StubServer) handleCrowdStrike(w http.ResponseWriter, r *http.Request) {
	rel := strings.TrimPrefix(r.URL.Path, "/crowdstrike")

	if rel == "/oauth2/token" && r.Method == http.MethodPost {
		_ = r.ParseForm()
		if r.FormValue("client_id") == "" || r.FormValue("client_secret") == "" {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "missing client_id or client_secret"})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"access_token": "stub-crowdstrike-oauth-token",
			"token_type":   "bearer",
			"expires_in":   1799,
		})
		return
	}

	if rel == "/oauth2/revoke" && r.Method == http.MethodPost {
		w.WriteHeader(http.StatusOK)
		return
	}

	if !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "missing Bearer token"})
		return
	}

	sc := s.Scenario()
	switch rel {
	case "/devices/queries/devices-scroll/v1":
		filter := r.URL.Query().Get("filter")
		total := 4150
		if strings.Contains(filter, "last_seen:") {
			total = 4095
			if sc == "crowdstrike-rfm" {
				total = 3100
			}
		} else if strings.Contains(filter, "reduced_functionality_mode:'no'") {
			total = 4118
			if sc == "crowdstrike-rfm" {
				total = 3200
			}
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"meta": map[string]any{
				"pagination": map[string]any{"total": total},
			},
			"resources": []string{"stub-device-id-ignored"},
		})
	case "/policy/combined/prevention/v1":
		enforcing := map[string]any{
			"enabled": true,
			"prevention_settings": []map[string]any{
				{"settings": []map[string]any{{"value": map[string]any{"prevention": "AGGRESSIVE"}}}},
			},
		}
		detectOnly := map[string]any{
			"enabled": true,
			"prevention_settings": []map[string]any{
				{"settings": []map[string]any{{"value": map[string]any{"prevention": "DISABLED"}}}},
			},
		}
		resources := []map[string]any{enforcing, enforcing, enforcing, enforcing, enforcing, enforcing, enforcing, enforcing, enforcing, enforcing}
		if sc == "crowdstrike-rfm" {
			resources = []map[string]any{enforcing, enforcing, enforcing, detectOnly, detectOnly}
		}
		writeJSON(w, http.StatusOK, map[string]any{"resources": resources})
	default:
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "unsupported CrowdStrike stub path: " + rel})
	}
}

// ================= 4. TENABLE.SC & TENABLE.IO =================

func (s *StubServer) handleTenableSC(w http.ResponseWriter, r *http.Request) {
	if strings.TrimSpace(r.Header.Get("x-apikey")) == "" {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "missing x-apikey header"})
		return
	}
	rel := strings.TrimPrefix(r.URL.Path, "/tenable-sc/rest")
	sc := s.Scenario()

	switch rel {
	case "/scanner":
		if sc == "tenable-offline" {
			writeJSON(w, http.StatusOK, map[string]any{
				"response": []map[string]any{{"status": "0"}, {"status": "0"}},
			})
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"response": []map[string]any{{"status": "1"}, {"status": "Working"}, {"status": "1"}},
		})
	case "/repository":
		writeJSON(w, http.StatusOK, map[string]any{
			"response": []map[string]any{
				{"ipCount": "2410"},
				{"ipCount": 1480},
			},
		})
	case "/scanResult":
		writeJSON(w, http.StatusOK, map[string]any{
			"response": map[string]any{
				"usable": []map[string]any{
					{"status": "Completed"},
					{"status": "Completed"},
					{"status": "Completed"},
					{"status": "Completed"},
					{"status": "Completed"},
					{"status": "Completed"},
					{"status": "Completed"},
					{"status": "Completed"},
					{"status": "Completed"},
					{"status": "Completed"},
					{"status": "Completed"},
					{"status": "Completed"},
					{"status": "Completed"},
					{"status": "Completed"},
					{"status": "Completed"},
					{"status": "Completed"},
					{"status": "Completed"},
					{"status": "Completed"},
					{"status": "Completed"},
					{"status": "Error"},
				},
			},
		})
	default:
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "unsupported Tenable.sc stub path: " + rel})
	}
}

func (s *StubServer) handleTenableIO(w http.ResponseWriter, r *http.Request) {
	if strings.TrimSpace(r.Header.Get("X-ApiKeys")) == "" {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "missing X-ApiKeys header"})
		return
	}
	rel := strings.TrimPrefix(r.URL.Path, "/tenable-io")
	sc := s.Scenario()

	switch rel {
	case "/workbenches/assets", "/assets":
		writeJSON(w, http.StatusOK, map[string]any{"total": 3890})
	case "/scanners":
		st := "on"
		if sc == "tenable-offline" {
			st = "off"
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"scanners": []map[string]any{{"status": st}, {"status": st}},
		})
	case "/scans":
		writeJSON(w, http.StatusOK, map[string]any{
			"scans": []map[string]any{
				{"status": "completed"},
				{"status": "completed"},
				{"status": "completed"},
				{"status": "completed"},
				{"status": "completed"},
				{"status": "completed"},
				{"status": "completed"},
				{"status": "completed"},
				{"status": "completed"},
				{"status": "aborted"},
			},
		})
	default:
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "unsupported Tenable.io stub path: " + rel})
	}
}

// ================= 5. FORCEPOINT DLP FSM =================

func (s *StubServer) handleForcepoint(w http.ResponseWriter, r *http.Request) {
	rel := strings.TrimPrefix(r.URL.Path, "/forcepoint/dlp/rest/v1")

	if rel == "/auth/access-token" && r.Method == http.MethodPost {
		var body struct {
			Username string `json:"username"`
			Password string `json:"password"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil || body.Username == "" || body.Password == "" {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "username and password required"})
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"access_token": "stub-forcepoint-fsm-jwt"})
		return
	}

	if !strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") {
		writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "missing Bearer JWT"})
		return
	}

	sc := s.Scenario()
	switch rel {
	case "/deploy/status":
		writeJSON(w, http.StatusOK, map[string]any{
			"status": "DEPLOYED",
			"components": []map[string]any{
				{"name": "policy-engine-01", "status": "UP"},
				{"name": "policy-engine-02", "status": "DEPLOYED"},
				{"name": "protector-01", "status": "RUNNING"},
			},
		})
	case "/policy/rules/severity-action":
		// 14 active rules: 13/14 (92.9%) blocking in healthy; 11/14 (78.6%) blocking in dlp-drift
		blockCount := 13
		if sc == "dlp-drift" {
			blockCount = 11
		}
		rules := make([]map[string]any, 0, 15)
		for i := 0; i < 14; i++ {
			action := "audit"
			if i < blockCount {
				action = "block"
			}
			rules = append(rules, map[string]any{"enabled": true, "action": action})
		}
		// Disabled rule should be ignored by connector
		rules = append(rules, map[string]any{"enabled": false, "action": "audit"})
		writeJSON(w, http.StatusOK, map[string]any{"rules": rules})
	case "/endpoints/summary":
		compliant := 3280
		if sc == "dlp-drift" {
			compliant = 2900
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"active_7d":         3570,
			"stale_30d":         112,
			"version_compliant": compliant,
		})
	default:
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "unsupported Forcepoint stub path: " + rel})
	}
}

func main() {
	addr := flag.String("addr", ":9090", "Listen address for the 5-OEM API stub server")
	scenario := flag.String("scenario", "healthy", "Initial scenario: healthy, dlp-drift, imperva-alert-only, cyberark-outage, crowdstrike-rfm, tenable-offline")
	flag.Parse()

	srv := NewStubServer(*scenario)
	log.Printf("[OEM-STUB] Staturix 5-OEM API Stub listening on %s (scenario=%s)", *addr, srv.Scenario())
	log.Printf("[OEM-STUB] Endpoints: /PasswordVault/API | /SecureSphere/api/v1 | /crowdstrike | /tenable-sc/rest | /tenable-io | /forcepoint/dlp/rest/v1")
	log.Printf("[OEM-STUB] Live scenario control: GET /_stub/status | POST /_stub/scenario?name=dlp-drift")
	if err := http.ListenAndServe(*addr, srv.Handler()); err != nil {
		fmt.Fprintf(flag.CommandLine.Output(), "stub server error: %v\n", err)
		log.Fatal(err)
	}
}
