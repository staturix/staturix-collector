package main

import (
	"context"
	"github.com/staturix/staturix-collector/internal/schema"
	"github.com/staturix/staturix-collector/internal/transport"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestPermanentPayloadFailureDoesNotRetry(t *testing.T) {
	hits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { hits++; w.WriteHeader(422) }))
	defer srv.Close()
	c := transport.NewClientWithHTTP(srv.URL, srv.URL, srv.Client())
	e := schema.NewEnvelope("tnt_test", "1.3.0", "imperva_waf_dam", "AppSec & Data", schema.HealthHealthy, map[string]float64{"gateway_uptime_pct": 99})
	err := pushWithRetry(context.Background(), c, e, 3)
	if !transport.IsPayloadRejection(err) || hits != 1 {
		t.Fatalf("permanent failure retried: hits=%d err=%v", hits, err)
	}
}
