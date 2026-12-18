-- Self-serve sign-up: an email address asks for API keys, confirms it from a
-- link, and gets a free account with a live key and a sandbox key.
--
-- One row per email sent from the sign-up form. `kind` 'verify' carries a
-- confirmation link (only the SHA-256 of its token is stored); 'exists' is
-- the note sent instead when the address already has an account. Rows also
-- count recent sign-ups per address and per client IP, for the limits.
CREATE TABLE signups (
    id            BIGSERIAL PRIMARY KEY,
    email         TEXT NOT NULL,
    kind          TEXT NOT NULL CHECK (kind IN ('verify', 'exists')),
    ip            TEXT NOT NULL,
    token_hash    TEXT UNIQUE,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    expires_at    TIMESTAMPTZ,
    -- The account the confirmation created (or found), once confirmed.
    account_id    TEXT REFERENCES accounts (id) ON DELETE SET NULL,
    -- Set once the keys email went out (or the address turned out to have
    -- an account already): the link has done its job.
    verified_at   TIMESTAMPTZ,
    -- What confirming did: emailed new keys, or found the address already
    -- had an account (two links raced).
    outcome       TEXT CHECK (outcome IN ('keys_sent', 'account_exists')),
    -- A confirmation is emailing the keys until then, so a second click
    -- at the same moment doesn't issue and send a second pair.
    sending_until TIMESTAMPTZ,
    CHECK ((kind = 'verify') = (token_hash IS NOT NULL AND expires_at IS NOT NULL)),
    CHECK ((verified_at IS NULL) = (outcome IS NULL))
);

CREATE INDEX signups_email_recent ON signups (email, created_at DESC);
CREATE INDEX signups_ip_recent ON signups (ip, created_at DESC);
CREATE INDEX signups_recent ON signups (created_at DESC);

-- Finding an address's account, case-insensitively.
CREATE INDEX accounts_owner_email_lower ON accounts (lower(owner_email)) WHERE owner_email IS NOT NULL;

-- Keep it out of Supabase's Data API, like every other table (0008, 0013).
DO $$
BEGIN
    ALTER TABLE public.signups ENABLE ROW LEVEL SECURITY;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'anon') THEN
        REVOKE ALL ON public.signups FROM anon;
        REVOKE ALL ON SEQUENCE public.signups_id_seq FROM anon;
    END IF;
    IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'authenticated') THEN
        REVOKE ALL ON public.signups FROM authenticated;
        REVOKE ALL ON SEQUENCE public.signups_id_seq FROM authenticated;
    END IF;
END
$$;
