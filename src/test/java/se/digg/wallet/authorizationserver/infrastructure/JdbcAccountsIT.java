// SPDX-FileCopyrightText: 2026 Digg - Agency for Digital Government
//
// SPDX-License-Identifier: EUPL-1.2

package se.digg.wallet.authorizationserver.infrastructure;

import static org.assertj.core.api.Assertions.assertThat;

import java.time.Clock;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.jdbc.test.autoconfigure.JdbcTest;
import org.springframework.context.annotation.Import;
import org.springframework.jdbc.core.simple.JdbcClient;
import se.digg.wallet.authorizationserver.TestcontainersConfiguration;
import se.digg.wallet.authorizationserver.domain.Account;
import se.digg.wallet.authorizationserver.domain.Account.Status;

@JdbcTest
@Import(TestcontainersConfiguration.class)
class JdbcAccountsIT {

  private static final Instant NOW = Instant.parse("2026-12-07T10:15:30Z");

  @Autowired
  JdbcClient jdbc;

  JdbcAccounts accounts;

  @BeforeEach
  void setUp() {
    accounts = new JdbcAccounts(jdbc, Clock.fixed(NOW, ZoneOffset.UTC));
  }

  @Test
  void finds_a_stored_account_with_its_status() {
    var account = new Account(UUID.randomUUID(), Status.SUSPENDED);
    accounts.add(account);

    assertThat(accounts.findById(account.id())).contains(account);
  }

  @Test
  void finds_nothing_for_an_unknown_id() {
    assertThat(accounts.findById(UUID.randomUUID())).isEmpty();
  }

  @Test
  void adding_a_stored_account_again_keeps_the_stored_one() {
    var stored = new Account(UUID.randomUUID(), Status.SUSPENDED);
    accounts.add(stored);

    accounts.add(new Account(stored.id(), Status.ACTIVE));

    assertThat(accounts.findById(stored.id())).contains(stored);
  }

  @Test
  void an_added_account_is_created_and_gets_its_status_at_the_clock_time() {
    var account = new Account(UUID.randomUUID(), Status.ACTIVE);

    accounts.add(account);

    assertThat(timestamp("created_at", account)).isEqualTo(NOW);
    assertThat(timestamp("status_changed_at", account)).isEqualTo(NOW);
  }

  @Test
  void revoking_again_preserves_the_original_suspension_time() {
    var account = new Account(UUID.randomUUID(), Status.ACTIVE);
    accounts.add(account);
    var suspendedAt = NOW.plusSeconds(60);

    var first = new JdbcAccounts(jdbc, Clock.fixed(suspendedAt, ZoneOffset.UTC));
    var later = new JdbcAccounts(jdbc, Clock.fixed(NOW.plusSeconds(120), ZoneOffset.UTC));

    assertThat(first.revoke(account.id())).isTrue();
    assertThat(later.revoke(account.id())).isFalse();

    assertThat(timestamp("created_at", account)).isEqualTo(NOW);
    assertThat(timestamp("status_changed_at", account)).isEqualTo(suspendedAt);
  }

  private Instant timestamp(String column, Account account) {
    return jdbc.sql("SELECT " + column + " FROM accounts WHERE id = :id")
        .param("id", account.id())
        .query(OffsetDateTime.class)
        .single()
        .toInstant();
  }
}
