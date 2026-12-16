// SPDX-FileCopyrightText: 2026 Digg - Agency for Digital Government
//
// SPDX-License-Identifier: EUPL-1.2

package se.digg.wallet.authorizationserver.application;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Arrays;
import java.util.Base64;
import org.junit.jupiter.api.Test;

class DpopNoncesTest {

  private static final Instant NOW = Instant.parse("2026-12-15T12:00:00Z");
  private static final Duration LIFETIME = Duration.ofMinutes(5);
  private static final byte[] SECRET = secret(1);

  private final DpopNonces nonces = noncesAt(NOW, SECRET);

  @Test
  void a_nonce_just_issued_is_valid() {
    var nonce = nonces.issue();

    assertThat(nonces.isValid(nonce)).isTrue();
  }

  @Test
  void a_nonce_is_valid_on_another_instance_with_the_same_secret() {
    var nonce = noncesAt(NOW, SECRET).issue();

    assertThat(nonces.isValid(nonce)).isTrue();
  }

  @Test
  void a_nonce_is_valid_until_the_end_of_its_lifetime() {
    var nonce = noncesAt(NOW.minus(LIFETIME), SECRET).issue();

    assertThat(nonces.isValid(nonce)).isTrue();
  }

  @Test
  void a_nonce_older_than_its_lifetime_is_invalid() {
    var nonce = noncesAt(NOW.minus(LIFETIME).minusSeconds(1), SECRET).issue();

    assertThat(nonces.isValid(nonce)).isFalse();
  }

  @Test
  void a_nonce_from_an_instance_whose_clock_is_slightly_ahead_is_valid() {
    var nonce = noncesAt(NOW.plusSeconds(30), SECRET).issue();

    assertThat(nonces.isValid(nonce)).isTrue();
  }

  @Test
  void a_nonce_issued_in_the_future_is_invalid() {
    var nonce = noncesAt(NOW.plusSeconds(31), SECRET).issue();

    assertThat(nonces.isValid(nonce)).isFalse();
  }

  @Test
  void a_nonce_issued_with_another_secret_is_invalid() {
    var nonce = noncesAt(NOW, secret(2)).issue();

    assertThat(nonces.isValid(nonce)).isFalse();
  }

  @Test
  void a_nonce_with_a_changed_time_is_invalid() {
    String[] issued = nonces.issue().split("\\.");
    String[] later = noncesAt(NOW.plusSeconds(10), SECRET).issue().split("\\.");

    var nonce = issued[0] + "." + later[1] + "." + issued[2];

    assertThat(nonces.isValid(nonce)).isFalse();
  }

  @Test
  void a_missing_nonce_is_invalid() {
    assertThat(nonces.isValid(null)).isFalse();
  }

  @Test
  void a_malformed_nonce_is_invalid() {
    assertThat(nonces.isValid("not a nonce!")).isFalse();
  }

  @Test
  void an_unsigned_nonce_is_invalid() {
    String payload = nonces.issue().split("\\.")[1];
    String header = Base64.getUrlEncoder().withoutPadding()
        .encodeToString("{\"alg\":\"none\"}".getBytes(StandardCharsets.UTF_8));

    assertThat(nonces.isValid(header + "." + payload + ".")).isFalse();
  }

  @Test
  void a_secret_shorter_than_32_bytes_is_refused() {
    assertThatThrownBy(() -> new DpopNonces(new byte[31], LIFETIME, Clock.systemUTC()))
        .isInstanceOf(IllegalArgumentException.class);
  }

  private static DpopNonces noncesAt(Instant now, byte[] secret) {
    return new DpopNonces(secret, LIFETIME, Clock.fixed(now, ZoneOffset.UTC));
  }

  private static byte[] secret(int fill) {
    byte[] secret = new byte[DpopNonces.MIN_SECRET_BYTES];
    Arrays.fill(secret, (byte) fill);
    return secret;
  }
}
