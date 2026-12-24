package audit

import (
	"github.com/staturix/staturix-collector/internal/schema"
	"os"
	"testing"
)

func TestSpoolSurvivesFailureAndDeduplicates(t *testing.T) {
	d := t.TempDir()
	e := schema.NewEnvelope("tnt_test", "1.3.0", "imperva_waf_dam", "AppSec & Data", schema.HealthHealthy, map[string]float64{"gateway_uptime_pct": 99})
	a, err := Queue(d, e)
	if err != nil {
		t.Fatal(err)
	}
	b, err := Queue(d, e)
	if err != nil || a != b {
		t.Fatal("duplicate envelope created")
	}
	pending, err := Pending(d)
	if err != nil || len(pending) != 1 {
		t.Fatal("queue not durable")
	}
	got, err := ReadQueued(pending[0])
	if err != nil || got.TenantID != e.TenantID {
		t.Fatal("cannot recover payload")
	}
	if err = os.Remove(a); err != nil {
		t.Fatal(err)
	}
	pending, _ = Pending(d)
	if len(pending) != 0 {
		t.Fatal("acknowledgment failed")
	}
}

func TestQuarantineRetainsRejectedPayloadOutsideSendQueue(t *testing.T) {
	d := t.TempDir()
	e := schema.NewEnvelope("tnt_test", "1.3.0", "imperva_waf_dam", "AppSec & Data", schema.HealthHealthy, map[string]float64{"gateway_uptime_pct": 99})
	file, err := Queue(d, e)
	if err != nil {
		t.Fatal(err)
	}
	if err = Quarantine(file); err != nil {
		t.Fatal(err)
	}
	pending, err := Pending(d)
	if err != nil || len(pending) != 0 {
		t.Fatal("rejected item still blocks send queue")
	}
	entries, err := os.ReadDir(d + "/rejected")
	if err != nil || len(entries) != 1 {
		t.Fatal("rejected payload was not preserved")
	}
}
