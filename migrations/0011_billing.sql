-- The account lifecycle (see billing.rs): an account that outgrows the free
-- plan gives a card during its grace period, which starts a 7-day trial on
-- Scale's limits; when the trial ends the account moves to the plan its
-- traffic fits (Starter, Pro or Scale) and billing starts through Stripe.

-- The card link (`/billing/card/<card_token>`) is opened in a browser, so it
-- cannot carry the API key. 122 random bits, made for every account.
ALTER TABLE accounts
    ADD COLUMN card_token TEXT NOT NULL DEFAULT replace(gen_random_uuid()::text, '-', ''),
    -- When the trial started; the plan is picked from the traffic since then.
    ADD COLUMN trial_started_at TIMESTAMPTZ;
CREATE UNIQUE INDEX accounts_card_token_key ON accounts (card_token);

UPDATE accounts SET trial_started_at = trial_ends_at - INTERVAL '7 days'
WHERE plan = 'trial' AND trial_ends_at IS NOT NULL;

-- One row per account that has opened its card link.
CREATE TABLE account_billing (
    account_id          TEXT        PRIMARY KEY REFERENCES accounts (id),
    stripe_customer_id  TEXT        UNIQUE,
    -- The card on file (a Stripe PaymentMethod) and when it was given.
    payment_method_id   TEXT,
    card_added_at       TIMESTAMPTZ,
    -- The email the owner gave on the Checkout page (Checkout also saves it
    -- on the Stripe customer, so Stripe can email receipts and failed
    -- payments): who to contact about the account's billing.
    email               TEXT,
    -- The plan being billed, and its Stripe subscription once a charge went
    -- through.
    billed_plan         TEXT        CHECK (billed_plan IN ('starter', 'pro', 'scale')),
    subscription_id     TEXT        UNIQUE,
    billing_started_at  TIMESTAMPTZ,
    -- Set while a charge has failed: the account keeps its plan until then,
    -- and moves to free if no working card has been given by then.
    payment_due_by      TIMESTAMPTZ,
    -- A renewal that failed, paid with the next card given.
    unpaid_invoice_id   TEXT,
    -- The last Checkout Session made for the card link, reused while it lasts.
    checkout_url        TEXT,
    checkout_expires_at TIMESTAMPTZ,
    created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX account_billing_payment_due_by_idx ON account_billing (payment_due_by)
    WHERE payment_due_by IS NOT NULL;

-- Stripe webhook events already handled (Stripe may send one more than once,
-- and in any order). object_id is the event's object (an invoice, say), so a
-- late payment failure can see that its invoice was paid. Pruned after
-- 35 days; Stripe retries for 3.
CREATE TABLE stripe_events (
    id          TEXT        PRIMARY KEY,
    event_type  TEXT        NOT NULL,
    object_id   TEXT,
    received_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX stripe_events_object_idx ON stripe_events (object_id, event_type);
CREATE INDEX stripe_events_received_at_idx ON stripe_events (received_at);

-- Per account and clock hour (UTC), flushed from memory like
-- account_hourly_usage. Actions are counted as the per-second limits count
-- them (auth::Usage): a grant 1, a reserve ½, its commit or release ½, a
-- settings write 1. Kept for 35 days.
CREATE TABLE account_traffic_hourly (
    account_id           TEXT             NOT NULL REFERENCES accounts (id),
    hour_start           TIMESTAMPTZ      NOT NULL,
    actions              DOUBLE PRECISION NOT NULL DEFAULT 0 CHECK (actions >= 0),
    -- The most actions in any one second of the hour.
    peak_actions_per_sec DOUBLE PRECISION NOT NULL DEFAULT 0 CHECK (peak_actions_per_sec >= 0),
    -- Actions each paid plan's per-second limits (its burst and its burst
    -- budget, as the limiter runs them) would have held back.
    held_back_starter    DOUBLE PRECISION NOT NULL DEFAULT 0 CHECK (held_back_starter >= 0),
    held_back_pro        DOUBLE PRECISION NOT NULL DEFAULT 0 CHECK (held_back_pro >= 0),
    held_back_scale      DOUBLE PRECISION NOT NULL DEFAULT 0 CHECK (held_back_scale >= 0),
    PRIMARY KEY (account_id, hour_start)
);
CREATE INDEX account_traffic_hourly_hour_start_idx ON account_traffic_hourly (hour_start);

-- Keep the new tables away from the Supabase Data API, as 0008 does.
DO $$
DECLARE
    t TEXT;
BEGIN
    FOREACH t IN ARRAY ARRAY['account_billing', 'stripe_events', 'account_traffic_hourly'] LOOP
        EXECUTE format('ALTER TABLE public.%I ENABLE ROW LEVEL SECURITY', t);
        IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'anon') THEN
            EXECUTE format('REVOKE ALL ON public.%I FROM anon', t);
        END IF;
        IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'authenticated') THEN
            EXECUTE format('REVOKE ALL ON public.%I FROM authenticated', t);
        END IF;
    END LOOP;
END
$$;
