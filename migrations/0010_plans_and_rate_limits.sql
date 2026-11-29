-- Plans Starter, Pro and Scale, and per-second limits in actions with a
-- burst, plus a separate per-second limit for reads (see auth::Usage).
--
-- rate_limit_per_sec is now the normal rate of actions (writes) per second;
-- burst_per_sec is the most actions in any one second. An account may run
-- above its normal rate, up to its burst, for a small share of the time
-- (auth::BURST_SHARE). Existing accounts keep their behaviour: a burst equal
-- to their rate, and reads at the same rate.
ALTER TABLE accounts DROP CONSTRAINT accounts_plan_check;
ALTER TABLE accounts ADD CONSTRAINT accounts_plan_check
    CHECK (plan IN ('free', 'starter', 'pro', 'scale', 'trial', 'paid'));

ALTER TABLE accounts
    ADD COLUMN burst_per_sec INTEGER
        CHECK (burst_per_sec IS NULL OR burst_per_sec > 0),
    ADD COLUMN read_rate_limit_per_sec INTEGER
        CHECK (read_rate_limit_per_sec IS NULL OR read_rate_limit_per_sec > 0);

UPDATE accounts SET burst_per_sec = rate_limit_per_sec, read_rate_limit_per_sec = rate_limit_per_sec;

COMMENT ON COLUMN accounts.rate_limit_per_sec IS
    'Normal rate of actions (writes) per second. NULL: no normal rate (the hourly limit sets the pace), or unlimited.';
COMMENT ON COLUMN accounts.burst_per_sec IS
    'Most actions (writes) in any one second. NULL: the normal rate, or unlimited.';
COMMENT ON COLUMN accounts.read_rate_limit_per_sec IS
    'Reads (wallet, settings) per second. NULL: unlimited.';
