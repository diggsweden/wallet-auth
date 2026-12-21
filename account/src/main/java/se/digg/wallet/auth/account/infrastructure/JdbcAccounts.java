// SPDX-FileCopyrightText: 2026 Digg - Agency for Digital Government
//
// SPDX-License-Identifier: EUPL-1.2

package se.digg.wallet.auth.account.infrastructure;

import java.time.Clock;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.Optional;
import java.util.UUID;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Component;
import se.digg.wallet.auth.account.domain.Account;
import se.digg.wallet.auth.account.domain.Accounts;

/** Accounts in the database. */
@Component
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

  /**
   * Find an account by id.
   *
   * @param id The account identity
   * @return Optional Account
   */
  @Override
  public Optional<Account> findById(UUID id) {
    return jdbc.sql("SELECT id, status FROM accounts WHERE id = :id")
        .param("id", id)
        .query(ACCOUNT)
        .optional();
  }
}
