//go:build integration

// The daily expiry reminder against the real schema: ExpiringTenants (system
// scope) lists only tenants with live, non-SVID certificates in the horizon,
// and ClaimExpiryReminder grants a tenant's day exactly once, even to
// concurrent claimers.
//
// Run: go test -tags integration -run ReminderStore ./tests/integration/
// (needs Docker; skips cleanly without it).
package integration

import (
	"context"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/go-tangra/go-tangra-lcm/v4/internal/repo/repodb"
	"github.com/go-tangra/go-tangra-lcm/v4/internal/store"
)

func TestReminderStore_TenantsAndClaim(t *testing.T) {
	ctx := context.Background()
	dsn := startTimescale(t, ctx)
	if err := store.Migrate(ctx, dsn); err != nil {
		t.Fatalf("migrate: %v", err)
	}
	st, err := store.Open(ctx, dsn, 8)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(st.Close)
	db := repodb.New(st)

	const other = "33333333-3333-7333-8333-333333333333"
	const svidOnly = "44444444-4444-7444-8444-444444444444"
	now := time.Now().UTC().Truncate(time.Second)
	serial := 0
	for _, c := range []struct {
		tid, kind, status string
		notAfter          time.Time
	}{
		{tenant, "generic", "active", now.Add(24 * time.Hour)},
		{other, "generic", "revoked", now.Add(24 * time.Hour)},
		{other, "generic", "active", now.Add(-time.Hour)},
		{svidOnly, "svid", "active", now.Add(time.Hour)},
	} {
		issuer := store.NewID()
		if err := db.InsertIssuer(ctx, store.Issuer{ID: issuer, TenantID: c.tid, Name: fmt.Sprintf("root-%d", serial), Type: "self_signed", TrustDomain: "example.org", Enabled: true}); err != nil {
			t.Fatalf("issuer: %v", err)
		}
		serial++
		cert := store.IssuedCertificate{ID: store.NewID(), TenantID: c.tid, IssuerID: issuer, Kind: c.kind, Serial: fmt.Sprintf("%x", serial),
			Subject: "CN=host", SANs: []byte(`[]`), NotBefore: now.Add(-24 * time.Hour), NotAfter: c.notAfter,
			FingerprintSHA256: fmt.Sprintf("%064x", serial), Status: c.status, CertPEM: "pem", Owner: "u1"}
		if c.kind == "svid" {
			cert.SpiffeID = "spiffe://example.org/svc/x"
		}
		if err := db.InsertCertificate(ctx, cert); err != nil {
			t.Fatalf("insert certificate: %v", err)
		}
	}
	got, err := db.ExpiringTenants(ctx, now, now.Add(15*24*time.Hour), 100)
	if err != nil || len(got) != 1 || got[0] != tenant {
		t.Fatalf("tenants = %v, %v", got, err)
	}

	day := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC)
	var wins atomic.Int32
	var wg sync.WaitGroup
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ok, err := db.ClaimExpiryReminder(ctx, tenant, day)
			if err != nil {
				t.Errorf("claim: %v", err)
			}
			if ok {
				wins.Add(1)
			}
		}()
	}
	wg.Wait()
	if wins.Load() != 1 {
		t.Fatalf("%d concurrent claims won, want 1", wins.Load())
	}
	if ok, err := db.ClaimExpiryReminder(ctx, tenant, day.Add(-24*time.Hour)); ok || err != nil {
		t.Fatalf("earlier day claimed: %v %v", ok, err)
	}
	if ok, err := db.ClaimExpiryReminder(ctx, tenant, day.Add(24*time.Hour)); !ok || err != nil {
		t.Fatalf("next day: %v %v", ok, err)
	}
	if ok, err := db.ClaimExpiryReminder(ctx, other, day); !ok || err != nil {
		t.Fatalf("other tenant: %v %v", ok, err)
	}
}
