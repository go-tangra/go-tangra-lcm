package reminder

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	authv1 "github.com/go-tangra/go-tangra-auth/sdk/v4/api/proto/auth/v1"
	"github.com/go-tangra/go-tangra-notification/sdk/v4/pkg/notifyclient"

	"github.com/go-tangra/go-tangra-lcm/v4/internal/audit"
	"github.com/go-tangra/go-tangra-lcm/v4/internal/memstore"
	"github.com/go-tangra/go-tangra-lcm/v4/internal/store"
)

const (
	tenantA = "11111111-1111-7111-8111-111111111111"
	tenantB = "22222222-2222-7222-8222-222222222222"
	mesh    = "00000000-0000-0000-0000-000000000001"
)

type fakeProfiles struct {
	members  map[string][]*authv1.MemberDetail
	emails   map[string]string
	err      error
	contacts int
}

func (f *fakeProfiles) Members(_ context.Context, in *authv1.ListMemberDetailsRequest, _ ...grpc.CallOption) (*authv1.ListMemberDetailsResponse, error) {
	if f.err != nil {
		return nil, f.err
	}
	return &authv1.ListMemberDetailsResponse{Members: f.members[in.GetTenantId()]}, nil
}

func (f *fakeProfiles) Contacts(_ context.Context, in *authv1.LookupContactsRequest, _ ...grpc.CallOption) (*authv1.LookupContactsResponse, error) {
	f.contacts++
	var out []*authv1.Contact
	for _, id := range in.GetUserIds() {
		out = append(out, &authv1.Contact{UserId: id, Email: f.emails[id]})
	}
	return &authv1.LookupContactsResponse{Contacts: out}, nil
}

type sent struct {
	tenant, key, to, corr string
	vars                  map[string]string
}

type fakeSender struct {
	mu    sync.Mutex
	got   []sent
	reply func(n int, to string) (notifyclient.Result, error)
}

func (f *fakeSender) SendKey(_ context.Context, tenantID, key, recipient string, vars map[string]string, corr string) (notifyclient.Result, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.got = append(f.got, sent{tenantID, key, recipient, corr, vars})
	if f.reply != nil {
		return f.reply(len(f.got), recipient)
	}
	return notifyclient.Result{Sent: true}, nil
}

type fakeAudit struct{ events []audit.Event }

func (f *fakeAudit) Record(_ context.Context, e audit.Event) error {
	if err := audit.Validate(e); err != nil {
		return err
	}
	f.events = append(f.events, e)
	return nil
}

func member(id string, builtin []string, roles ...string) *authv1.MemberDetail {
	return &authv1.MemberDetail{UserId: id, BuiltinRoles: builtin, Roles: roles}
}

type kit struct {
	m   *memstore.Mem
	p   *fakeProfiles
	s   *fakeSender
	a   *fakeAudit
	r   *Reminder
	now time.Time
}

func newKit(t *testing.T, now time.Time) *kit {
	t.Helper()
	k := &kit{m: memstore.New(), s: &fakeSender{}, a: &fakeAudit{}, now: now}
	k.p = &fakeProfiles{
		members: map[string][]*authv1.MemberDetail{tenantA: {
			member("owner", []string{"owner"}), member("admin", []string{"admin"}), member("lcm-admin", nil, "administrator"),
			member("viewer", []string{"member"}, "viewer"), member("dup", []string{"admin"}),
		}},
		emails: map[string]string{"owner": "owner@example.org", "admin": "admin@example.org", "lcm-admin": "lcm@example.org",
			"viewer": "viewer@example.org", "dup": "Owner@Example.org"},
	}
	k.r = New(Config{Repo: k.m, Profiles: k.p, Sender: k.s, Auditor: k.a, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		PortalURL: "https://portal.example.org/", Hour: 8, Skip: []string{mesh}, Now: func() time.Time { return k.now }})
	k.r.sleep = func(context.Context, time.Duration) bool { return true }
	return k
}

func (k *kit) cert(tid, id, kind, status string, notAfter time.Time) {
	k.m.Certificates[id] = store.IssuedCertificate{ID: id, TenantID: tid, Kind: kind, Status: status, Serial: "0a" + id,
		Subject: "CN=" + id + ".example.org,O=Acme", NotAfter: notAfter}
}

// drain processes every queued digest.
func (k *kit) drain(ctx context.Context) {
	for {
		select {
		case j := <-k.r.queue:
			k.r.process(ctx, j)
		default:
			return
		}
	}
}

// TestCheckOncePerDay: nothing before the hour; from the hour on each tenant
// with expiring certificates is claimed once per UTC day (a second check, or
// another replica on the same store, finds it claimed); the next day claims
// again, and a missed day is caught up at the next check.
func TestCheckOncePerDay(t *testing.T) {
	ctx := context.Background()
	day := time.Date(2026, 12, 1, 7, 59, 0, 0, time.UTC)
	k := newKit(t, day)
	k.cert(tenantA, "a1", "generic", "active", day.Add(3*24*time.Hour))
	k.cert(tenantB, "b1", "generic", "expiring", day.Add(10*24*time.Hour))
	k.cert(mesh, "m1", "generic", "active", day.Add(24*time.Hour))

	if n := k.r.Check(ctx); n != 0 {
		t.Fatalf("before the hour queued %d", n)
	}
	k.now = day.Add(time.Minute) // 08:00
	if n := k.r.Check(ctx); n != 2 {
		t.Fatalf("first check queued %d, want 2 (mesh skipped)", n)
	}
	other := New(Config{Repo: k.m, Hour: 8, Skip: []string{mesh}, Now: func() time.Time { return k.now }, Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if n := k.r.Check(ctx) + other.Check(ctx); n != 0 {
		t.Fatalf("same day queued %d again", n)
	}
	k.now = day.Add(3 * 24 * time.Hour) // two days missed, 07:59
	if n := k.r.Check(ctx); n != 0 {
		t.Fatalf("before the hour queued %d", n)
	}
	k.now = k.now.Add(5 * time.Hour)
	if n := k.r.Check(ctx); n != 1 { // a1 expired meanwhile, b1 still due
		t.Fatalf("catch-up queued %d, want 1", n)
	}
}

// TestCheckSelectsLiveCertificates: revoked, superseded, expired, SVIDs and
// certificates beyond the horizon do not trigger a reminder.
func TestCheckSelectsLiveCertificates(t *testing.T) {
	now := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	k := newKit(t, now)
	k.cert(tenantA, "revoked", "generic", "revoked", now.Add(24*time.Hour))
	k.cert(tenantA, "expired", "generic", "active", now.Add(-time.Hour))
	k.cert(tenantA, "far", "generic", "active", now.Add(16*24*time.Hour))
	k.cert(tenantA, "svid", "svid", "active", now.Add(time.Hour))
	sup := "x"
	c := store.IssuedCertificate{ID: "old", TenantID: tenantA, Kind: "generic", Status: "active", NotAfter: now.Add(time.Hour), SupersededBy: &sup}
	k.m.Certificates["old"] = c
	if n := k.r.Check(context.Background()); n != 0 {
		t.Fatalf("queued %d", n)
	}
}

// TestDigest: one e-mail per administrator (owner, admin, lcm administrator;
// addresses deduplicated case-insensitively, viewers excluded) listing the
// expiring certificates with serial, expiry, days left and a portal link;
// SVIDs are left out; the audit event carries counts only.
func TestDigest(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	k := newKit(t, now)
	k.cert(tenantA, "a1", "generic", "active", now.Add(36*time.Hour))
	k.cert(tenantA, "a2", "generic", "active", now.Add(14*24*time.Hour))
	k.cert(tenantA, "sv", "svid", "active", now.Add(time.Hour))
	if n := k.r.Check(ctx); n != 1 {
		t.Fatalf("queued %d", n)
	}
	k.drain(ctx)
	if len(k.s.got) != 3 {
		t.Fatalf("sent %d e-mails, want 3: %+v", len(k.s.got), k.s.got)
	}
	tos := map[string]bool{}
	for _, g := range k.s.got {
		tos[g.to] = true
		if g.tenant != tenantA || g.key != TemplateKey || g.corr != "expiry-reminder:"+tenantA+":2026-12-01" {
			t.Fatalf("send %+v", g)
		}
	}
	if !tos["owner@example.org"] || !tos["admin@example.org"] || !tos["lcm@example.org"] {
		t.Fatalf("recipients %v", tos)
	}
	v := k.s.got[0].vars
	if v["days"] != "15" || v["count"] != "2" || v["link"] != "https://portal.example.org/lcm/certificates" {
		t.Fatalf("vars %v", v)
	}
	lines := strings.Split(v["certificates"], "\n")
	want := "- a1.example.org — serial 0aa1 — expires 2026-12-02T21:00:00Z (2 day(s) left) — https://portal.example.org/lcm/certificates?id=a1"
	if len(lines) != 2 || lines[0] != want || !strings.Contains(lines[1], "a2.example.org") || strings.Contains(v["certificates"], "sv.example.org") {
		t.Fatalf("certificates:\n%s", v["certificates"])
	}
	if len(k.a.events) != 1 {
		t.Fatalf("audit %+v", k.a.events)
	}
	e := k.a.events[0]
	if e.EventType != audit.ExpiryReminderSent || e.Outcome != audit.OutcomeOK || e.TenantID != tenantA ||
		e.Details["recipients"] != 3 || e.Details["sent"] != 3 || e.Details["certificates"] != 2 {
		t.Fatalf("audit %+v", e)
	}
	for _, d := range e.Details {
		if s, ok := d.(string); ok && strings.Contains(s, "@") {
			t.Fatalf("address in audit details: %v", e.Details)
		}
	}
}

// TestDigestRetriesAndRefusals: retryable outcomes are retried after the
// backoff; a recipient-independent refusal stops the rest; no administrators
// or unavailable auth is audited without sending.
func TestDigestRetriesAndRefusals(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	j := digestJob{tenantID: tenantA, day: "2026-12-01"}

	k := newKit(t, now)
	k.cert(tenantA, "a1", "generic", "active", now.Add(24*time.Hour))
	k.s.reply = func(n int, _ string) (notifyclient.Result, error) {
		if n == 1 {
			return notifyclient.Result{Retryable: true}, nil
		}
		return notifyclient.Result{Sent: true}, nil
	}
	k.r.process(ctx, j)
	if len(k.s.got) != 4 || k.a.events[0].Details["sent"] != 3 || k.a.events[0].Details["failed"] != 0 {
		t.Fatalf("retry: sends %d audit %+v", len(k.s.got), k.a.events)
	}

	k = newKit(t, now)
	k.cert(tenantA, "a1", "generic", "active", now.Add(24*time.Hour))
	k.s.reply = func(int, string) (notifyclient.Result, error) {
		return notifyclient.Result{}, status.Error(codes.NotFound, "no template")
	}
	k.r.process(ctx, j)
	if len(k.s.got) != 1 || k.a.events[0].Outcome != audit.OutcomeFailed || k.a.events[0].Details["failed"] != 3 {
		t.Fatalf("global refusal: sends %d audit %+v", len(k.s.got), k.a.events)
	}

	k = newKit(t, now)
	k.cert(tenantA, "a1", "generic", "active", now.Add(24*time.Hour))
	k.p.err = status.Error(codes.Unavailable, "down")
	k.r.process(ctx, j)
	if len(k.s.got) != 0 || k.a.events[0].Reason != "recipients unavailable" || k.a.events[0].Outcome != audit.OutcomeFailed {
		t.Fatalf("auth down: sends %d audit %+v", len(k.s.got), k.a.events)
	}

	k = newKit(t, now)
	k.cert(tenantB, "b1", "generic", "active", now.Add(24*time.Hour))
	k.r.process(ctx, digestJob{tenantID: tenantB, day: "2026-12-01"})
	if len(k.s.got) != 0 || k.a.events[0].Reason != "no recipients" || k.a.events[0].Outcome != audit.OutcomeOK {
		t.Fatalf("no recipients: sends %d audit %+v", len(k.s.got), k.a.events)
	}

	k = newKit(t, now) // renewed since the check: nothing is sent or audited
	k.r.process(ctx, j)
	if len(k.s.got) != 0 || len(k.a.events) != 0 {
		t.Fatalf("empty: sends %d audit %+v", len(k.s.got), k.a.events)
	}

	k = newKit(t, now)
	k.m.Fail = map[string]error{"ClaimExpiryReminder": errors.New("db down")}
	k.cert(tenantA, "a1", "generic", "active", now.Add(24*time.Hour))
	if n := k.r.Check(ctx); n != 0 {
		t.Fatalf("claim failure queued %d", n)
	}
}

// TestVariablesWithoutPortal: no links without a portal origin; control
// characters in a subject cannot add lines.
func TestVariablesWithoutPortal(t *testing.T) {
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	v := Variables([]store.IssuedCertificate{{ID: "c1", Subject: "CN=evil\nInjected", NotAfter: now.Add(time.Hour)}}, 15, now, "", true)
	if _, ok := v["link"]; ok || strings.Contains(v["certificates"], "http") {
		t.Fatalf("links without portal: %v", v)
	}
	lines := strings.Split(v["certificates"], "\n")
	if len(lines) != 2 || !strings.HasPrefix(lines[0], "- evil Injected — id c1 — expires") || !strings.Contains(lines[1], "limited") {
		t.Fatalf("certificates:\n%s", v["certificates"])
	}
}

// TestRun: Run checks on start and stops with its context.
func TestRun(t *testing.T) {
	now := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	k := newKit(t, now)
	k.cert(tenantA, "a1", "generic", "active", now.Add(24*time.Hour))
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { k.r.Run(ctx); close(done) }()
	deadline := time.After(5 * time.Second)
	for {
		k.s.mu.Lock()
		n := len(k.s.got)
		k.s.mu.Unlock()
		if n == 3 {
			break
		}
		select {
		case <-deadline:
			t.Fatalf("sent %d", n)
		case <-time.After(10 * time.Millisecond):
		}
	}
	cancel()
	<-done
}

// TestCheckLogsEveryCheck: each check from the hour on logs one line, also
// when nothing is due, so a quiet reminder is visibly running.
func TestCheckLogsEveryCheck(t *testing.T) {
	ctx := context.Background()
	now := time.Date(2026, 12, 1, 9, 0, 0, 0, time.UTC)
	k := newKit(t, now)
	var buf bytes.Buffer
	k.r.log = slog.New(slog.NewTextHandler(&buf, nil))
	k.r.Check(ctx)
	if s := buf.String(); !strings.Contains(s, `msg="lcm: expiry reminder checked"`) || !strings.Contains(s, "tenants_expiring=0 queued=0 already_sent_today=0") {
		t.Fatalf("idle check log: %s", s)
	}
	k.cert(tenantA, "a1", "generic", "active", now.Add(3*24*time.Hour))
	buf.Reset()
	k.r.Check(ctx)
	k.r.Check(ctx)
	if s := buf.String(); !strings.Contains(s, "tenants_expiring=1 queued=1 already_sent_today=0") || !strings.Contains(s, "tenants_expiring=1 queued=0 already_sent_today=1") {
		t.Fatalf("due check log: %s", s)
	}
}
