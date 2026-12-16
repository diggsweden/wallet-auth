// SPDX-FileCopyrightText: 2026 Digg - Agency for Digital Government
//
// SPDX-License-Identifier: EUPL-1.2

package se.digg.wallet.authorizationserver.application.config;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.time.Clock;
import java.time.Duration;
import java.util.Base64;
import org.junit.jupiter.api.Test;

class DpopNonceSecretTest {

  private final AuthorizationServerConfig config = new AuthorizationServerConfig();

  @Test
  void the_server_refuses_to_start_without_a_dpop_nonce_secret() {
    assertThatThrownBy(() -> config.dpopNonces("", Duration.ofMinutes(5), Clock.systemUTC()))
        .isInstanceOf(IllegalStateException.class)
        .hasMessageContaining("DPOP_NONCE_SECRET");
  }

  @Test
  void a_configured_secret_makes_nonces_that_the_server_accepts() {
    String secret = Base64.getEncoder().encodeToString(new byte[32]);

    var nonces = config.dpopNonces(secret, Duration.ofMinutes(5), Clock.systemUTC());

    assertThat(nonces.isValid(nonces.issue())).isTrue();
  }
}
