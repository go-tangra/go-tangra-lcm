package app

import (
	"context"
	"sync"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	authv1 "github.com/go-tangra/go-tangra-auth/sdk/v4/api/proto/auth/v1"

	"github.com/go-tangra/go-tangra-lcm/v4/internal/reminder"
)

// lazyProfiles is auth's Profiles client, dialled over SPIFFE mTLS on first
// use (pooled by Freya) so lcm starts while auth is down; a failed dial is
// retried on the next use.
type lazyProfiles struct {
	app     *App
	service string
	mu      sync.Mutex
	conn    grpc.ClientConnInterface
}

func (l *lazyProfiles) client(ctx context.Context) (authv1.ProfilesClient, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.conn == nil {
		c, err := l.app.Freya.Client(ctx, l.service)
		if err != nil {
			l.app.Log.WarnContext(ctx, "lcm: mesh client unavailable", "service", l.service, "err", err)
			return nil, status.Error(codes.Unavailable, l.service+" unreachable")
		}
		l.conn = c
	}
	return authv1.NewProfilesClient(l.conn), nil
}

func (l *lazyProfiles) Members(ctx context.Context, in *authv1.ListMemberDetailsRequest, opts ...grpc.CallOption) (*authv1.ListMemberDetailsResponse, error) {
	c, err := l.client(ctx)
	if err != nil {
		return nil, err
	}
	return c.Members(ctx, in, opts...)
}

func (l *lazyProfiles) Contacts(ctx context.Context, in *authv1.LookupContactsRequest, opts ...grpc.CallOption) (*authv1.LookupContactsResponse, error) {
	c, err := l.client(ctx)
	if err != nil {
		return nil, err
	}
	return c.Contacts(ctx, in, opts...)
}

// wireReminder adds the daily expiring-certificates digest worker (when
// expiry_reminder.enabled): recipients from auth, delivery through the
// notification module.
func (a *App) wireReminder() {
	cfg := a.Cfg
	if !cfg.ExpiryReminder.Enabled {
		return
	}
	r := reminder.New(reminder.Config{
		Repo:      a.Repo,
		Profiles:  &lazyProfiles{app: a, service: cfg.Auth.Service},
		Sender:    &lazyNotify{app: a, service: cfg.Notification.Service},
		Auditor:   a.Audit,
		Log:       a.Log,
		PortalURL: cfg.Notification.PortalURL,
		Days:      cfg.ExpiryReminder.Days,
		Hour:      cfg.ExpiryReminder.Hour,
		Interval:  time.Duration(cfg.ExpiryReminder.IntervalMinutes) * time.Minute,
		Skip:      []string{MeshTenantID},
	})
	a.workers = append(a.workers, r.Run)
}
