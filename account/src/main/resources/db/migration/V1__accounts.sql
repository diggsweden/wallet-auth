-- SPDX-FileCopyrightText: 2026 Digg - Agency for Digital Government
--
-- SPDX-License-Identifier: EUPL-1.2

-- Timestamps come from the application's clock, so they have no default.
CREATE TABLE accounts (
    id                uuid        PRIMARY KEY,
    status            varchar(16) NOT NULL CHECK (status IN ('ACTIVE', 'SUSPENDED')),
    created_at        timestamptz NOT NULL,
    status_changed_at timestamptz NOT NULL
);
