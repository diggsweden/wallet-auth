// SPDX-FileCopyrightText: 2026 Digg - Agency for Digital Government
//
// SPDX-License-Identifier: EUPL-1.2

package se.digg.wallet.authorizationserver.infrastructure;

import java.time.Clock;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.Optional;
import java.util.UUID;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Repository;
import se.digg.wallet.authorizationserver.domain.Account;
import se.digg.wallet.authorizationserver.domain.Accounts;

/** Accounts database repository. */
@Repository
public class JdbcAccounts implements Accounts {

  private static final RowMapper<Account> ACCOUNT = (rs, rowNum) -> new Account(
      rs.getObject("id", UUID.class), Account.Status.valueOf(rs.getString("status")));

  private final JdbcClient jdbc;
  private final Clock clock;

  public JdbcAccounts(JdbcClient jdbc, Clock clock) {
    this.jdbc = jdbc;
    this.clock = clock;
  }

  /**
   * Adds an account, keeping it if it is already stored. Until registration exists, only tests and
   * configured dev keys add accounts.
   */
  public void add(Account account) {
    var now = OffsetDateTime.ofInstant(clock.instant(), ZoneOffset.UTC);
    jdbc.sql("""
        INSERT INTO accounts (id, status, created_at, status_changed_at)
        VALUES (:id, :status, :now, :now)
        ON CONFLICT DO NOTHING""")
        .param("id", account.id())
        .param("status", account.status().name())
        .param("now", now)
        .update();
  }

  @Override
  public boolean revoke(UUID id) {
    return jdbc.sql("""
        UPDATE accounts
        SET status = 'SUSPENDED', status_changed_at = :now
        WHERE id = :id AND status = 'ACTIVE'""")
        .param("id", id)
        .param("now", OffsetDateTime.ofInstant(clock.instant(), ZoneOffset.UTC))
        .update() == 1;
  }

  @Override
  public Optional<Account> findById(UUID id) {
    return jdbc.sql("SELECT id, status FROM accounts WHERE id = :id")
        .param("id", id)
        .query(ACCOUNT)
        .optional();
  }
}
