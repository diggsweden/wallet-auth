// SPDX-FileCopyrightText: 2026 Digg - Agency for Digital Government
//
// SPDX-License-Identifier: EUPL-1.2

package se.digg.wallet.authorizationserver.infrastructure;

import java.time.Clock;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.Optional;
import java.util.UUID;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;
import se.digg.wallet.authorizationserver.domain.RevocationCodes;

/** Revocation codes database repository. */
@Repository
public class JdbcRevocationCodes implements RevocationCodes {

  private final JdbcClient jdbc;
  private final Clock clock;

  public JdbcRevocationCodes(JdbcClient jdbc, Clock clock) {
    this.jdbc = jdbc;
    this.clock = clock;
  }

  @Override
  public boolean replaceForActiveAccount(UUID accountId, byte[] hash) {
    // Lock the account until the write completes so suspension cannot race issuance.
    return jdbc.sql("""
        INSERT INTO revocation_codes (account_id, code_hash, created_at)
        SELECT id, :hash, :now FROM accounts
        WHERE id = :accountId AND status = 'ACTIVE'
        FOR UPDATE
        ON CONFLICT (account_id) DO UPDATE
        SET code_hash = EXCLUDED.code_hash, created_at = EXCLUDED.created_at""")
        .param("accountId", accountId)
        .param("hash", hash)
        .param("now", OffsetDateTime.ofInstant(clock.instant(), ZoneOffset.UTC))
        .update() == 1;
  }

  @Override
  public Optional<UUID> findAccountId(byte[] hash) {
    // Lock in the same order as issuance so the code stays current through suspension.
    return jdbc.sql("""
        SELECT a.id FROM accounts a
        JOIN revocation_codes c ON c.account_id = a.id
        WHERE c.code_hash = :hash
        FOR UPDATE OF a, c""")
        .param("hash", hash)
        .query(UUID.class)
        .optional();
  }
}
