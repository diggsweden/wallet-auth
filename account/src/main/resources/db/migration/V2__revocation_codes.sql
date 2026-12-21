-- SPDX-FileCopyrightText: 2026 Digg - Agency for Digital Government
--
-- SPDX-License-Identifier: EUPL-1.2

-- The revocation code blocks the account, one per account. The code is 256 random bits and only
-- its SHA-256 hash is stored: a random code needs no salt, and the hash cannot be turned back into
-- it.
CREATE TABLE revocation_codes (
    account_id uuid        PRIMARY KEY REFERENCES accounts (id),
    code_hash  bytea       NOT NULL UNIQUE CHECK (octet_length(code_hash) = 32),
    created_at timestamptz NOT NULL
);
