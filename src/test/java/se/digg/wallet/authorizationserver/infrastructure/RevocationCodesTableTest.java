// SPDX-FileCopyrightText: 2026 Digg - Agency for Digital Government
//
// SPDX-License-Identifier: EUPL-1.2

package se.digg.wallet.authorizationserver.infrastructure;

import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.security.SecureRandom;
import java.util.UUID;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.jdbc.test.autoconfigure.JdbcTest;
import org.springframework.context.annotation.Import;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.jdbc.core.simple.JdbcClient;
import se.digg.wallet.authorizationserver.TestcontainersConfiguration;

/** The constraints of the revocation_codes table, until code exists that writes it. */
@JdbcTest
@Import(TestcontainersConfiguration.class)
class RevocationCodesTableTest {

  private static final SecureRandom RANDOM = new SecureRandom();

  @Autowired
  JdbcClient jdbc;

  @Test
  void an_account_has_at_most_one_code() {
    var accountId = newAccount();
    insertCode(accountId, sha256Sized());

    assertThatThrownBy(() -> insertCode(accountId, sha256Sized()))
        .isInstanceOf(DataIntegrityViolationException.class);
  }

  @Test
  void a_code_hash_belongs_to_one_account_only() {
    var hash = sha256Sized();
    insertCode(newAccount(), hash);

    assertThatThrownBy(() -> insertCode(newAccount(), hash))
        .isInstanceOf(DataIntegrityViolationException.class);
  }

  @Test
  void a_code_hash_must_be_a_sha256_hash() {
    assertThatThrownBy(() -> insertCode(newAccount(), new byte[16]))
        .isInstanceOf(DataIntegrityViolationException.class);
  }

  @Test
  void a_code_needs_an_existing_account() {
    assertThatThrownBy(() -> insertCode(UUID.randomUUID(), sha256Sized()))
        .isInstanceOf(DataIntegrityViolationException.class);
  }

  private UUID newAccount() {
    var id = UUID.randomUUID();
    jdbc.sql("""
        INSERT INTO accounts (id, status, created_at, status_changed_at)
        VALUES (:id, 'ACTIVE', now(), now())""")
        .param("id", id)
        .update();
    return id;
  }

  private void insertCode(UUID accountId, byte[] hash) {
    jdbc.sql("""
        INSERT INTO revocation_codes (account_id, code_hash, created_at)
        VALUES (:accountId, :hash, now())""")
        .param("accountId", accountId)
        .param("hash", hash)
        .update();
  }

  private static byte[] sha256Sized() {
    var hash = new byte[32];
    RANDOM.nextBytes(hash);
    return hash;
  }
}
