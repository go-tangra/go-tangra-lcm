-- +goose Up
-- Daily "certificates expiring soon" reminder: one row per tenant holding the
-- UTC day the last digest was claimed. A replica claims a tenant's day with
-- an upsert that only succeeds while last_date is older than that day, so the
-- digest goes out at most once per tenant and day across replicas and
-- restarts.
CREATE TABLE IF NOT EXISTS expiry_reminders (
  tenant_id  uuid PRIMARY KEY,
  last_date  date NOT NULL,
  claimed_at timestamptz NOT NULL DEFAULT now()
);
ALTER TABLE expiry_reminders ENABLE ROW LEVEL SECURITY;
ALTER TABLE expiry_reminders FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON expiry_reminders USING (app_tenant_matches(tenant_id)) WITH CHECK (app_tenant_matches(tenant_id));
-- +goose StatementBegin
DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'lcm_app') THEN
    GRANT SELECT, INSERT, UPDATE ON expiry_reminders TO lcm_app;
  END IF;
END $$;
-- +goose StatementEnd

-- +goose Down
DROP TABLE IF EXISTS expiry_reminders;
