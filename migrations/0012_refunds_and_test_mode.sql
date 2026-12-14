-- Refunds of committed charges, and test-mode accounts.
--
-- Refunds: a committed reservation (a charge) can be refunded in whole or in
-- part, never beyond what it charged. Each refund is a REFUND ledger entry
-- linked to the reservation, and `refunded_credits` keeps the running total
-- so the limit is checked under the wallet lock without summing the ledger.
-- Adding a column with a constant default rewrites no rows, and nothing here
-- updates ledger_entries, so its append-only triggers are untouched.

ALTER TABLE reservations
    ADD COLUMN refunded_credits BIGINT NOT NULL DEFAULT 0;
-- NOT VALID: enforced for every new and updated row, without scanning the
-- existing ones under an exclusive lock. Every existing row satisfies both
-- by construction: refunded_credits is 0 everywhere, and the old entry types
-- are a subset of the new list.
ALTER TABLE reservations
    ADD CONSTRAINT reservations_refund_within_charge
    CHECK (refunded_credits >= 0 AND refunded_credits <= COALESCE(committed_amount, 0)) NOT VALID;

ALTER TABLE ledger_entries DROP CONSTRAINT ledger_entries_entry_type_check;
ALTER TABLE ledger_entries ADD CONSTRAINT ledger_entries_entry_type_check CHECK (entry_type IN (
    'GRANT', 'RESERVE', 'COMMIT', 'REFUND_UNUSED',
    'OVERAGE_DEDUCT', 'RELEASE', 'EXPIRE', 'CREDIT_EXPIRE', 'REFUND')) NOT VALID;

-- Test mode: every account can have one test account, created the first
-- time a test key is issued for it. A test key (`tl_test_…`) belongs to the
-- test account, so its customers, balances and ledger are separate from the
-- real ones by the account id every table is already keyed on. Test
-- accounts are never billed, never get a grace period or upgrade prompts,
-- and have fixed limits of their own.
ALTER TABLE accounts
    ADD COLUMN live_account_id TEXT UNIQUE REFERENCES accounts (id);
ALTER TABLE accounts
    ADD CONSTRAINT accounts_test_not_own_live CHECK (live_account_id IS NULL OR live_account_id <> id);
