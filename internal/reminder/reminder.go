// Package reminder e-mails each tenant's administrators a daily digest of the
// certificates expiring soon: live (active or expiring, not superseded, not
// revoked), not SVIDs, not yet expired and expiring within Days. Recipients
// are the members holding the built-in role owner or admin, or the lcm module
// role administrator.
//
// The check runs on start and every Interval. From the first check at or
// after Hour (UTC) each day, it lists the tenants with expiring certificates
// and claims each tenant's day in the database (expiry_reminders: an upsert
// that succeeds only while the stored day is older), so the digest goes out
// at most once per tenant and day across replicas and restarts, and a day
// missed while lcm was down is sent at the next check. Claimed tenants go
// through a bounded queue to one worker, which resolves the recipients
// through auth (Profiles.Members, then Profiles.Contacts) and sends one keyed
// notification per recipient through the notification module, retrying
// retryable failures with a short backoff. Logs and audit details carry
// counts only, never e-mail addresses.
package reminder

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"strconv"
	"strings"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	authv1 "github.com/go-tangra/go-tangra-auth/sdk/v4/api/proto/auth/v1"
	"github.com/go-tangra/go-tangra-notification/sdk/v4/pkg/notifyclient"

	"github.com/go-tangra/go-tangra-lcm/v4/internal/audit"
	"github.com/go-tangra/go-tangra-lcm/v4/internal/store"
)

// TemplateKey is the notification module's system template of the digest.
const TemplateKey = "lcm.certificates_expiring"

// Defaults and bounds.
const (
	DefaultDays     = 15
	DefaultHour     = 8
	DefaultInterval = time.Hour
	DefaultQueue    = 64
	// MaxRecipients caps the addresses one digest is sent to.
	MaxRecipients = 200
	// MaxCertificates bounds the certificates listed in one digest.
	MaxCertificates = 1000
	maxTenants      = 10000
	membersPage     = 1000
	contactsChunk   = 100
	maxPages        = 100 // 100k members
	callTimeout     = 10 * time.Second
	maxRecipient    = 512 // the notification module's recipient bound
)

// DefaultBackoff is the wait before each retry of retryable failures.
var DefaultBackoff = []time.Duration{5 * time.Second, 30 * time.Second, 2 * time.Minute}

// Roles that receive the digest.
var (
	builtinRoles = map[string]bool{"owner": true, "admin": true}
	moduleRoles  = map[string]bool{"administrator": true}
)

// Repo is the persistence the reminder uses (repo.Store satisfies it).
type Repo interface {
	ExpiringTenants(ctx context.Context, now, before time.Time, limit int) ([]string, error)
	ClaimExpiryReminder(ctx context.Context, tenantID string, day time.Time) (bool, error)
	ExpiringCertificates(ctx context.Context, tenantID string, now, before time.Time, limit int) ([]store.IssuedCertificate, error)
}

// Profiles is the part of auth's Profiles service the reminder uses
// (authv1.ProfilesClient satisfies it).
type Profiles interface {
	Members(ctx context.Context, in *authv1.ListMemberDetailsRequest, opts ...grpc.CallOption) (*authv1.ListMemberDetailsResponse, error)
	Contacts(ctx context.Context, in *authv1.LookupContactsRequest, opts ...grpc.CallOption) (*authv1.LookupContactsResponse, error)
}

// Sender sends one keyed notification (notifyclient.Client satisfies it).
// Retryable outcomes come back as Result{Retryable: true} with a nil error;
// a returned error is a permanent refusal.
type Sender interface {
	SendKey(ctx context.Context, tenantID, key, recipient string, vars map[string]string, correlationID string) (notifyclient.Result, error)
}

// Auditor records audit events (audit.Writer satisfies it; nil disables).
type Auditor interface {
	Record(ctx context.Context, e audit.Event) error
}

// Config builds a Reminder.
type Config struct {
	Repo     Repo
	Profiles Profiles
	Sender   Sender
	Auditor  Auditor
	Log      *slog.Logger
	// PortalURL is the portal's https origin; empty: no links in the e-mail.
	PortalURL string
	Days      int           // default DefaultDays
	Hour      int           // UTC hour from which the day's digest is sent (0..23)
	Interval  time.Duration // default DefaultInterval
	Queue     int           // default DefaultQueue
	Backoff   []time.Duration
	// Skip lists tenants never reminded (the mesh tenant).
	Skip []string
	Now  func() time.Time // default time.Now
}

// Reminder runs the daily check and sends the digests from one worker.
type Reminder struct {
	repo     Repo
	profiles Profiles
	sender   Sender
	aud      Auditor
	log      *slog.Logger
	portal   string
	days     int
	hour     int
	interval time.Duration
	backoff  []time.Duration
	skip     map[string]bool
	now      func() time.Time
	queue    chan digestJob
	// sleep waits d or until ctx ends (false); replaced in tests.
	sleep func(ctx context.Context, d time.Duration) bool
}

// digestJob is a claimed tenant day.
type digestJob struct {
	tenantID string
	day      string // YYYY-MM-DD (UTC)
}

// New builds the reminder; Run starts it.
func New(c Config) *Reminder {
	if c.Days <= 0 {
		c.Days = DefaultDays
	}
	if c.Hour < 0 || c.Hour > 23 {
		c.Hour = DefaultHour
	}
	if c.Interval <= 0 {
		c.Interval = DefaultInterval
	}
	if c.Queue <= 0 {
		c.Queue = DefaultQueue
	}
	if c.Backoff == nil {
		c.Backoff = DefaultBackoff
	}
	if c.Log == nil {
		c.Log = slog.Default()
	}
	if c.Now == nil {
		c.Now = time.Now
	}
	skip := map[string]bool{}
	for _, t := range c.Skip {
		skip[t] = true
	}
	return &Reminder{
		repo: c.Repo, profiles: c.Profiles, sender: c.Sender, aud: c.Auditor, log: c.Log,
		portal: strings.TrimRight(c.PortalURL, "/"), days: c.Days, hour: c.Hour, interval: c.Interval,
		backoff: c.Backoff, skip: skip, now: c.Now, queue: make(chan digestJob, c.Queue), sleep: sleepCtx,
	}
}

func sleepCtx(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// Run checks on start and every interval, and sends the claimed digests,
// until ctx ends.
func (r *Reminder) Run(ctx context.Context) {
	done := make(chan struct{})
	go func() {
		defer close(done)
		r.Work(ctx)
	}()
	t := time.NewTicker(r.interval)
	defer t.Stop()
	r.log.Info("lcm: expiry reminder started", "days", r.days, "hour_utc", r.hour, "interval", r.interval.String())
	for {
		r.Check(ctx)
		select {
		case <-ctx.Done():
			<-done
			return
		case <-t.C:
		}
	}
}

// Work sends queued digests until ctx ends.
func (r *Reminder) Work(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case j := <-r.queue:
			r.process(ctx, j)
		}
	}
}

// Check claims today's digest of every tenant with expiring certificates
// (from Hour UTC on) and queues the claimed ones; it waits for room in the
// queue rather than dropping a claimed tenant. It returns the number queued.
func (r *Reminder) Check(ctx context.Context) int {
	now := r.now().UTC()
	if now.Hour() < r.hour {
		r.log.Debug("lcm: expiry reminder checked: before the daily hour", "hour_utc", r.hour)
		return 0
	}
	day := time.Date(now.Year(), now.Month(), now.Day(), 0, 0, 0, 0, time.UTC)
	tenants, err := r.repo.ExpiringTenants(ctx, now, r.before(now), maxTenants)
	if err != nil {
		r.log.Warn("lcm: expiry reminder: listing tenants failed", "err", err)
		return 0
	}
	queued, sentToday := 0, 0
	defer func() {
		// One line per check, so a quiet reminder is visibly alive.
		r.log.Info("lcm: expiry reminder checked", "day", day.Format(time.DateOnly), "days", r.days,
			"tenants_expiring", len(tenants), "queued", queued, "already_sent_today", sentToday)
	}()
	for _, tid := range tenants {
		if r.skip[tid] {
			continue
		}
		ok, err := r.repo.ClaimExpiryReminder(ctx, tid, day)
		if err != nil {
			r.log.Warn("lcm: expiry reminder: claim failed", "tenant_id", tid, "err", err)
			continue
		}
		if !ok {
			sentToday++
			continue // already sent today (this or another replica)
		}
		select {
		case r.queue <- digestJob{tenantID: tid, day: day.Format(time.DateOnly)}:
			queued++
		case <-ctx.Done():
			return queued
		}
	}
	return queued
}

func (r *Reminder) before(now time.Time) time.Time {
	return now.Add(time.Duration(r.days) * 24 * time.Hour)
}

// process lists the tenant's expiring certificates, resolves the recipients
// once, then sends to each, retrying the retryable failures after each
// backoff step.
func (r *Reminder) process(ctx context.Context, j digestJob) {
	now := r.now().UTC()
	all, err := r.repo.ExpiringCertificates(ctx, j.tenantID, now, r.before(now), MaxCertificates)
	if err != nil {
		r.log.Warn("lcm: expiry reminder not sent: listing certificates failed", "tenant_id", j.tenantID, "err", err)
		r.record(ctx, j, 0, 0, 0, 0, "listing certificates failed")
		return
	}
	certs := all[:0:0]
	for _, c := range all {
		if c.Kind != "svid" {
			certs = append(certs, c)
		}
	}
	if len(certs) == 0 {
		return // renewed or revoked since the check: nothing to remind of
	}
	var recipients []string
	for attempt := 0; ; attempt++ {
		recipients, err = r.recipients(ctx, j.tenantID)
		if err == nil || !retryable(err) || attempt >= len(r.backoff) || !r.sleep(ctx, r.backoff[attempt]) {
			break
		}
	}
	if err != nil {
		r.log.Warn("lcm: expiry reminder not sent: recipients unavailable", "tenant_id", j.tenantID, "code", status.Code(err).String())
		r.record(ctx, j, len(certs), 0, 0, 0, "recipients unavailable")
		return
	}
	if len(recipients) == 0 {
		r.log.Info("lcm: expiry reminder has no recipients", "tenant_id", j.tenantID)
		r.record(ctx, j, len(certs), 0, 0, 0, "no recipients")
		return
	}
	vars := Variables(certs, r.days, now, r.portal, len(all) >= MaxCertificates)
	correlation := "expiry-reminder:" + j.tenantID + ":" + j.day
	pending := recipients
	sent, failed := 0, 0
	for attempt := 0; ; attempt++ {
		var retry []string
		stop := false
		for i, rc := range pending {
			if ctx.Err() != nil {
				retry = append(retry, pending[i:]...)
				break
			}
			res, serr := r.sender.SendKey(ctx, j.tenantID, TemplateKey, rc, vars, correlation)
			switch {
			case serr != nil:
				failed++
				r.log.Warn("lcm: expiry reminder refused", "tenant_id", j.tenantID, "code", status.Code(serr).String())
				// The same refusal for everyone: the rest fails too.
				stop = global(serr)
			case res.Sent:
				sent++
			case res.Retryable:
				retry = append(retry, rc)
			default:
				failed++
			}
			if stop {
				failed += len(pending) - i - 1 + len(retry)
				retry = nil
				break
			}
		}
		if len(retry) == 0 {
			break
		}
		if attempt >= len(r.backoff) || !r.sleep(ctx, r.backoff[attempt]) {
			failed += len(retry) // gave up
			break
		}
		pending = retry
	}
	lvl := slog.LevelInfo
	if failed > 0 {
		lvl = slog.LevelWarn
	}
	r.log.Log(ctx, lvl, "lcm: expiry reminder sent", "tenant_id", j.tenantID, "day", j.day,
		"certificates", len(certs), "recipients", len(recipients), "sent", sent, "failed", failed)
	r.record(ctx, j, len(certs), len(recipients), sent, failed, "")
}

// Variables are the template variables of a digest: days, count,
// certificates (one plain-text line per certificate; the template escapes it)
// and link (the portal's certificate list; omitted without a portal).
func Variables(certs []store.IssuedCertificate, days int, now time.Time, portal string, limited bool) map[string]string {
	lines := make([]string, 0, len(certs)+1)
	for _, c := range certs {
		left := int(math.Ceil(c.NotAfter.Sub(now).Hours() / 24))
		var b strings.Builder
		b.WriteString("- ")
		b.WriteString(oneLine(certName(c)))
		if c.Serial != "" {
			b.WriteString(" — serial " + oneLine(c.Serial))
		} else {
			b.WriteString(" — id " + c.ID)
		}
		fmt.Fprintf(&b, " — expires %s (%d day(s) left)", c.NotAfter.UTC().Format(time.RFC3339), left)
		if portal != "" {
			b.WriteString(" — " + portal + "/lcm/certificates?id=" + c.ID)
		}
		lines = append(lines, b.String())
	}
	if limited {
		lines = append(lines, fmt.Sprintf("(list limited to the first %d certificates)", len(certs)))
	}
	vars := map[string]string{
		"days":         strconv.Itoa(days),
		"count":        strconv.Itoa(len(certs)),
		"certificates": strings.Join(lines, "\n"),
	}
	if portal != "" {
		vars["link"] = portal + "/lcm/certificates"
	}
	return vars
}

// certName is the subject CN (or the subject), else the first SAN, else the id.
func certName(c store.IssuedCertificate) string {
	for _, part := range strings.Split(c.Subject, ",") {
		if cn, ok := strings.CutPrefix(strings.TrimSpace(part), "CN="); ok && cn != "" {
			return cn
		}
	}
	if c.Subject != "" {
		return c.Subject
	}
	return c.ID
}

// oneLine flattens control characters so a crafted subject cannot add lines.
func oneLine(s string) string {
	return strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, s)
}

// global reports refusals that do not depend on the recipient (unknown
// template, foreign namespace, e-mail not configured, policy).
func global(err error) bool {
	switch status.Code(err) {
	case codes.NotFound, codes.FailedPrecondition, codes.PermissionDenied, codes.Unauthenticated, codes.Unimplemented:
		return true
	}
	return false
}

func retryable(err error) bool {
	switch status.Code(err) {
	case codes.Unavailable, codes.DeadlineExceeded, codes.ResourceExhausted, codes.Aborted:
		return true
	}
	return errors.Is(err, context.DeadlineExceeded)
}

// record writes the expiry_reminder_sent audit event (counts only).
func (r *Reminder) record(ctx context.Context, j digestJob, certs, recipients, sent, failed int, reason string) {
	if r.aud == nil {
		return
	}
	outcome := audit.OutcomeOK
	if failed > 0 || (reason != "" && reason != "no recipients") {
		outcome = audit.OutcomeFailed
	}
	_ = r.aud.Record(ctx, audit.Event{
		TenantID: j.tenantID, EventType: audit.ExpiryReminderSent, ActorKind: audit.ActorSystem, ActorID: "expiry_reminder",
		SubjectKind: audit.SubjectSystem, SubjectID: j.day, SubjectName: "expiry reminder",
		Outcome: outcome, Reason: reason, CorrelationID: "expiry-reminder:" + j.tenantID + ":" + j.day,
		Details: map[string]any{"day": j.day, "days": r.days, "certificates": certs, "recipients": recipients, "sent": sent, "failed": failed},
	})
}

// Admin reports whether a member receives the digest: built-in owner or
// admin, or the lcm module role administrator.
func Admin(m *authv1.MemberDetail) bool {
	for _, x := range m.GetBuiltinRoles() {
		if builtinRoles[x] {
			return true
		}
	}
	for _, x := range m.GetRoles() {
		if moduleRoles[x] {
			return true
		}
	}
	return false
}

// recipients pages the tenant's members, keeps the administrators and looks
// their e-mail addresses up (deduplicated case-insensitively, at most
// MaxRecipients).
func (r *Reminder) recipients(ctx context.Context, tenantID string) ([]string, error) {
	if r.profiles == nil {
		return nil, status.Error(codes.Unavailable, "auth unavailable")
	}
	var ids []string
	cursor := ""
	for page := 0; page < maxPages; page++ {
		cctx, cancel := context.WithTimeout(ctx, callTimeout)
		res, err := r.profiles.Members(cctx, &authv1.ListMemberDetailsRequest{TenantId: tenantID, Cursor: cursor, Limit: membersPage})
		cancel()
		if err != nil {
			return nil, err
		}
		for _, m := range res.GetMembers() {
			if Admin(m) {
				ids = append(ids, m.GetUserId())
			}
		}
		if res.GetNextCursor() == "" || len(res.GetMembers()) == 0 {
			break
		}
		cursor = res.GetNextCursor()
	}
	seen := map[string]bool{}
	var out []string
	capped := false
	for i := 0; i < len(ids) && !capped; i += contactsChunk {
		if len(out) >= MaxRecipients {
			capped = true
			break
		}
		cctx, cancel := context.WithTimeout(ctx, callTimeout)
		res, err := r.profiles.Contacts(cctx, &authv1.LookupContactsRequest{TenantId: tenantID, UserIds: ids[i:min(i+contactsChunk, len(ids))]})
		cancel()
		if err != nil {
			return nil, err
		}
		for _, c := range res.GetContacts() {
			e := strings.TrimSpace(c.GetEmail())
			k := strings.ToLower(e)
			if e == "" || len(e) > maxRecipient || seen[k] {
				continue
			}
			if len(out) >= MaxRecipients {
				capped = true
				break
			}
			seen[k] = true
			out = append(out, e)
		}
	}
	if capped {
		r.log.Warn("lcm: expiry reminder recipients capped", "tenant_id", tenantID, "administrators", len(ids), "cap", MaxRecipients)
	}
	return out, nil
}
