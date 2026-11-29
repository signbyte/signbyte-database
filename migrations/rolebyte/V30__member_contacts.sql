-- V30: a member's contacts for the papers they prepare.
--
-- A person who prepares a document for a client may have their position, work phone and work
-- e-mail printed on it. They belong to the membership, not to the person: one person who works
-- in two workspaces has two employers' contacts, so they are columns of the member row, read and
-- written within one workspace only.
--
-- They are personal data written by a person (or by an administrator for them), so they are
-- kept short (100 characters each), checked for their shape, and live only here: the history
-- records that they changed, never what they say, because the history cannot be rewritten and a
-- phone number in it could never be erased. A revoked member keeps none.
--
--   * contact_position — a title as the person wants it printed. No control or
--                        direction-changing characters.
--   * contact_phone    — empty, or digits and spaces with at most one leading `+`.
--   * contact_email    — empty, or one `@` with something before it and a dot in what follows.
--
-- Idempotent: each column and each check is added only where missing. A column with a constant
-- default rewrites nothing.
ALTER TABLE rolebyte.user_account ADD COLUMN IF NOT EXISTS contact_position text NOT NULL DEFAULT '';
ALTER TABLE rolebyte.user_account ADD COLUMN IF NOT EXISTS contact_phone    text NOT NULL DEFAULT '';
ALTER TABLE rolebyte.user_account ADD COLUMN IF NOT EXISTS contact_email    text NOT NULL DEFAULT '';

DO $$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_constraint
                    WHERE conrelid = 'rolebyte.user_account'::regclass AND conname = 'user_account_contact_position_check') THEN
        ALTER TABLE rolebyte.user_account ADD CONSTRAINT user_account_contact_position_check
            CHECK (char_length(contact_position) <= 100
                   AND contact_position !~ E'[\\x01-\\x1F\\x7F-\\x9F\\u061C\\u200E\\u200F\\u200B-\\u200D\\u2028-\\u202E\\u2060\\u2066-\\u2069\\uFEFF]');
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint
                    WHERE conrelid = 'rolebyte.user_account'::regclass AND conname = 'user_account_contact_phone_check') THEN
        ALTER TABLE rolebyte.user_account ADD CONSTRAINT user_account_contact_phone_check
            CHECK (char_length(contact_phone) <= 100
                   AND (contact_phone = '' OR contact_phone ~ '^\+?[0-9 ]*[0-9][0-9 ]*$'));
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_constraint
                    WHERE conrelid = 'rolebyte.user_account'::regclass AND conname = 'user_account_contact_email_check') THEN
        ALTER TABLE rolebyte.user_account ADD CONSTRAINT user_account_contact_email_check
            CHECK (char_length(contact_email) <= 100
                   AND (contact_email = ''
                        OR contact_email ~ '^[^@[:space:][:cntrl:]]+@[^@[:space:][:cntrl:].]+(\.[^@[:space:][:cntrl:].]+)+$')
                   AND contact_email !~ E'[\\u200B-\\u200D\\u2060\\uFEFF]');
    END IF;
END $$;
