-- Pricing v2: Free / Basic $19 / Startup $79 / Scale $349.
--
-- * Limits are per minute, with a token-bucket burst: a sustained rate and a
--   bucket of requests for spikes. In Flex mode (the default) an account runs
--   up to its tier's higher Flex ceiling and next month's tier follows its
--   traffic; in Hard Cap mode it is held to the sustained rate and burst.
-- * Each standard plan (free, basic, startup, scale, trial) has its numbers in
--   `Plan::limits` and copied into the per-minute columns below when the plan
--   changes. Custom (`paid`) accounts and test accounts keep the old
--   per-second, hourly and monthly columns and leave these NULL.
-- * Billing-cycle state for the 10-hour upgrade rule, downgrade prompts and
--   the trial's frozen quote, and an outbox of owner emails.

-- Plan names: starter -> basic, pro -> startup.
ALTER TABLE accounts DROP CONSTRAINT accounts_plan_check;
UPDATE accounts SET plan = 'basic' WHERE plan = 'starter';
UPDATE accounts SET plan = 'startup' WHERE plan = 'pro';
ALTER TABLE accounts ADD CONSTRAINT accounts_plan_check
    CHECK (plan IN ('free', 'basic', 'startup', 'scale', 'trial', 'paid'));

ALTER TABLE account_billing DROP CONSTRAINT account_billing_billed_plan_check;
UPDATE account_billing SET billed_plan = 'basic' WHERE billed_plan = 'starter';
UPDATE account_billing SET billed_plan = 'startup' WHERE billed_plan = 'pro';
ALTER TABLE account_billing ADD CONSTRAINT account_billing_billed_plan_check
    CHECK (billed_plan IN ('basic', 'startup', 'scale'));

ALTER TABLE accounts
    -- Hard Cap: refills at sustained_per_min, holds burst_size.
    ADD COLUMN sustained_per_min INTEGER CHECK (sustained_per_min IS NULL OR sustained_per_min > 0),
    ADD COLUMN burst_size        INTEGER CHECK (burst_size IS NULL OR burst_size > 0),
    -- Flex (and free's grace period): refills at flex_per_min, holds flex_burst_size.
    ADD COLUMN flex_per_min      INTEGER CHECK (flex_per_min IS NULL OR flex_per_min > 0),
    ADD COLUMN flex_burst_size   INTEGER CHECK (flex_burst_size IS NULL OR flex_burst_size > 0),
    -- Actions per clock hour that count as staying within the tier.
    ADD COLUMN hourly_line       INTEGER CHECK (hourly_line IS NULL OR hourly_line > 0),
    ADD COLUMN mode              TEXT NOT NULL DEFAULT 'flex' CHECK (mode IN ('flex', 'hard_cap')),
    -- Who to email about the account (a free account's; once a card is
    -- given, account_billing.email from Checkout is used first).
    ADD COLUMN owner_email       TEXT,
    -- A tier change waiting for its date: the trial's frozen quote (applied
    -- when the trial ends), or a downgrade that applies at the renewal.
    ADD COLUMN pending_plan      TEXT CHECK (pending_plan IS NULL OR pending_plan IN ('basic', 'startup', 'scale')),
    ADD COLUMN pending_plan_at   TIMESTAMPTZ,
    -- The 10-hour rule: when the upgrade email went out this period, whether
    -- the owner declined it, and the period an upgrade was applied in (one
    -- step per period).
    ADD COLUMN upgrade_notice_at      TIMESTAMPTZ,
    ADD COLUMN upgrade_declined       BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN upgrade_applied_period TIMESTAMPTZ,
    ADD COLUMN downgrade_muted_until  TIMESTAMPTZ,
    -- A declined upgrade: Hard Cap from this renewal on.
    ADD COLUMN hard_cap_from          TIMESTAMPTZ;

-- Existing standard-plan accounts get their tier's numbers, and lose the old
-- per-second and hourly limits that no longer apply to them. Test accounts
-- (live_account_id set) and custom accounts are left as they are.
UPDATE accounts SET
    sustained_per_min = v.sustained, burst_size = v.burst,
    flex_per_min = v.flex, flex_burst_size = v.flex_burst, hourly_line = v.line,
    read_rate_limit_per_sec = v.reads,
    rate_limit_per_sec = NULL, burst_per_sec = NULL,
    hourly_request_limit = NULL, grace_hourly_request_limit = NULL, monthly_request_limit = NULL
FROM (VALUES
    ('free',    5,    20,   60,   60,   300,    10),
    ('basic',   60,   150,  300,  750,  3600,   50),
    ('startup', 300,  750,  1800, 4000, 18000,  250),
    ('scale',   1800, 4000, 3600, 7500, 108000, 1000),
    ('trial',   1800, 4000, 3600, 7500, 108000, 1000)
) AS v (plan, sustained, burst, flex, flex_burst, line, reads)
WHERE accounts.plan = v.plan AND accounts.live_account_id IS NULL;

ALTER TABLE account_billing
    -- The subscription's one item, so a price change replaces it in place.
    ADD COLUMN subscription_item_id TEXT,
    -- The billing period being paid for, from Stripe.
    ADD COLUMN period_start TIMESTAMPTZ,
    ADD COLUMN period_end   TIMESTAMPTZ;

-- The plan picker no longer runs each plan's per-second limiter over the
-- traffic (the trial is matched on its hourly P95 instead).
ALTER TABLE account_traffic_hourly
    DROP COLUMN held_back_starter,
    DROP COLUMN held_back_pro,
    DROP COLUMN held_back_scale;

-- Emails to account owners (and the operator), written in the same
-- transaction as the decision they announce and sent by a background loop.
-- `dedupe_key` makes each announcement go out once.
CREATE TABLE outbox_emails (
    id              BIGSERIAL   PRIMARY KEY,
    account_id      TEXT        REFERENCES accounts (id),
    kind            TEXT        NOT NULL,
    dedupe_key      TEXT        NOT NULL UNIQUE,
    to_address      TEXT        NOT NULL,
    subject         TEXT        NOT NULL,
    text_body       TEXT        NOT NULL,
    html_body       TEXT        NOT NULL,
    created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    next_attempt_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    attempts        INTEGER     NOT NULL DEFAULT 0,
    sent_at         TIMESTAMPTZ,
    last_error      TEXT
);
CREATE INDEX outbox_emails_unsent_idx ON outbox_emails (next_attempt_at) WHERE sent_at IS NULL;

-- Keep the new table away from the Supabase Data API, as 0008 does.
DO $$
BEGIN
    ALTER TABLE public.outbox_emails ENABLE ROW LEVEL SECURITY;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'anon') THEN
        REVOKE ALL ON public.outbox_emails FROM anon;
        REVOKE ALL ON SEQUENCE public.outbox_emails_id_seq FROM anon;
    END IF;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'authenticated') THEN
        REVOKE ALL ON public.outbox_emails FROM authenticated;
        REVOKE ALL ON SEQUENCE public.outbox_emails_id_seq FROM authenticated;
    END IF;
END
$$;
