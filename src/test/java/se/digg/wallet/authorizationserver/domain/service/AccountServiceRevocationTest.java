// SPDX-FileCopyrightText: 2026 Digg - Agency for Digital Government
//
// SPDX-License-Identifier: EUPL-1.2

package se.digg.wallet.authorizationserver.domain.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Clock;
import java.time.Instant;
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
import se.digg.wallet.authorizationserver.domain.service.AccountService.RevocationResult;
import se.digg.wallet.authorizationserver.infrastructure.JdbcAccounts;
import se.digg.wallet.authorizationserver.infrastructure.JdbcRevocationCodes;
import se.digg.wallet.authorizationserver.infrastructure.identity.RevocationCodeGenerator;

@JdbcTest
@Import(TestcontainersConfiguration.class)
class AccountServiceRevocationTest {

  private static final Clock CLOCK =
      Clock.fixed(Instant.parse("2026-12-07T10:15:30Z"), ZoneOffset.UTC);

  @Autowired
  JdbcClient jdbc;

  private JdbcAccounts accounts;
  private AccountService service;
  private final Account account = new Account(UUID.randomUUID(), Account.Status.ACTIVE);

  @BeforeEach
  void setUp() {
    accounts = new JdbcAccounts(jdbc, CLOCK);
    accounts.add(account);
    service = new AccountService(accounts, new JdbcRevocationCodes(jdbc, CLOCK),
        new RevocationCodeGenerator());
  }

  @Test
  void revocation_suspends_only_the_requested_account() {
    var other = new Account(UUID.randomUUID(), Account.Status.ACTIVE);
    accounts.add(other);

    var code = service.createRevocationCode(account.id());
    assertThat(service.revokeAccount(code)).isEqualTo(RevocationResult.REVOKED);
    assertThat(service.revokeAccount(code)).isEqualTo(RevocationResult.ALREADY_REVOKED);

    assertThat(accounts.findById(account.id()))
        .contains(new Account(account.id(), Account.Status.SUSPENDED));
    assertThat(accounts.findById(other.id())).contains(other);
    assertThatThrownBy(() -> service.createRevocationCode(account.id()))
        .isInstanceOf(GenerateRevocationCodeDeniedException.class);
  }

  @Test
  void returns_the_revocation_code_once_and_stores_its_hash_and_creation_time() throws Exception {
    var code = service.createRevocationCode(account.id());

    var hash = MessageDigest.getInstance("SHA-256")
        .digest(code.replace("-", "").getBytes(StandardCharsets.US_ASCII));
    var row = jdbc.sql("SELECT code_hash, created_at FROM revocation_codes WHERE account_id = ?")
        .param(account.id()).query().singleRow();
    assertThat(row.get("code_hash")).isEqualTo(hash);
    assertThat(((java.sql.Timestamp) row.get("created_at")).toInstant()).isEqualTo(CLOCK.instant());
  }

  @Test
  void replacing_a_revocation_code_only_invalidates_that_accounts_previous_code() {
    var other = new Account(UUID.randomUUID(), Account.Status.ACTIVE);
    accounts.add(other);
    var original = service.createRevocationCode(account.id());
    var unaffected = service.createRevocationCode(other.id());
    var replacement = service.createRevocationCode(account.id());

    assertThat(service.revokeAccount(original)).isEqualTo(RevocationResult.NOT_FOUND);
    assertThat(service.revokeAccount(replacement)).isEqualTo(RevocationResult.REVOKED);
    assertThat(service.revokeAccount(unaffected)).isEqualTo(RevocationResult.REVOKED);
  }

  @Test
  void rejects_missing_or_suspended_accounts() {
    var suspended = new Account(UUID.randomUUID(), Account.Status.SUSPENDED);
    accounts.add(suspended);
    assertThatThrownBy(() -> service.createRevocationCode(suspended.id()))
        .isInstanceOf(GenerateRevocationCodeDeniedException.class);
    assertThatThrownBy(() -> service.createRevocationCode(UUID.randomUUID()))
        .isInstanceOf(GenerateRevocationCodeDeniedException.class);
  }

  @Test
  void malformed_and_unknown_codes_do_not_match() {
    assertThat(service.revokeAccount(null)).isEqualTo(RevocationResult.NOT_FOUND);
    assertThat(service.revokeAccount("invalid")).isEqualTo(RevocationResult.NOT_FOUND);
    assertThat(service.revokeAccount("!".repeat(36))).isEqualTo(RevocationResult.NOT_FOUND);
    var unknownCode = new RevocationCodeGenerator().generate().code();
    assertThat(service.revokeAccount(unknownCode)).isEqualTo(RevocationResult.NOT_FOUND);
    assertThat(accounts.findById(account.id())).contains(account);
  }
}
