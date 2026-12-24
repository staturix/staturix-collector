package schema

import (
	"strings"
	"testing"
	"time"
)

func TestStrictContract(t *testing.T) {
	e := NewEnvelope("tnt_test", "1.3.0", "imperva_waf_dam", "AppSec & Data", HealthHealthy, map[string]float64{"gateway_uptime_pct": 99})
	if err := e.Validate(); err != nil {
		t.Fatal(err)
	}
	e.Metrics["customer_ip"] = 123
	if e.Validate() == nil {
		t.Fatal("unknown metric accepted")
	}
	delete(e.Metrics, "customer_ip")
	e.Metrics["gateway_uptime_pct"] = 101
	if e.Validate() == nil {
		t.Fatal("out-of-range percentage")
	}
	e.Metrics["gateway_uptime_pct"] = 99
	e.TimestampUTC = time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
	if e.Validate() == nil {
		t.Fatal("future timestamp")
	}
	if _, err := Decode(strings.NewReader(`{"tenant_id":"tnt_test","raw_events":[]}`)); err == nil {
		t.Fatal("unknown envelope field")
	}
}

func TestObservedOfflineCollectionAccepted(t *testing.T) {
	e := NewEnvelope("tnt_test", "1.3.0", "imperva_waf_dam", "AppSec & Data", HealthOffline, map[string]float64{"gateway_uptime_pct": 0})
	if err := e.Validate(); err != nil {
		t.Fatal(err)
	}
}
