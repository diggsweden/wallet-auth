// SPDX-FileCopyrightText: 2026 Digg - Agency for Digital Government
//
// SPDX-License-Identifier: EUPL-1.2

package se.digg.wallet.auth;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.resttestclient.autoconfigure.AutoConfigureRestTestClient;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.client.RestTestClient;

@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@AutoConfigureRestTestClient
@Import(TestcontainersConfiguration.class)
class PublicPathsComponentIT {

  private static final String API_INFO = "/identity/api-info";
  private static final String API_SPEC = "/wallet-identity-openapi-v0.yaml";
  private static final String REVOCATION_CODES =
      "/identity/v0/accounts/me/revocation-codes";

  @Autowired
  RestTestClient restClient;

  @Nested
  class By_default {

    @Test
    void every_path_requires_login() {
      assertThat(statusOf(API_INFO)).isEqualTo(401);
      assertThat(statusOf(API_SPEC)).isEqualTo(401);
      assertThat(statusOf("/swagger-ui/index.html")).isEqualTo(401);
      assertThat(statusOf("/v3/api-docs/swagger-config")).isEqualTo(401);
      assertThat(statusOf(REVOCATION_CODES)).isEqualTo(401);
    }

    @Test
    void the_token_signing_keys_are_still_public() {
      assertThat(statusOf("/oauth2/jwks")).isEqualTo(200);
    }
  }

  @Nested
  @ActiveProfiles("local")
  class In_the_local_profile {

    @Test
    void the_api_documentation_is_public() {
      assertThat(statusOf(API_SPEC)).isEqualTo(200);
      assertThat(statusOf("/swagger-ui/index.html")).isEqualTo(200);
      assertThat(statusOf("/v3/api-docs/swagger-config")).isEqualTo(200);
    }

    @Test
    void api_info_is_public() {
      assertThat(statusOf(API_INFO)).isEqualTo(200);
    }
  }

  @Nested
  @TestPropertySource(properties = "wallet.authorization-server.public-paths=/**")
  class With_every_path_configured_as_public {

    @Test
    void a_configured_path_is_public() {
      assertThat(statusOf(API_SPEC)).isEqualTo(200);
    }

    @Test
    void account_operations_still_require_login() {
      assertThat(statusOf(REVOCATION_CODES)).isEqualTo(401);
    }
  }

  private int statusOf(String path) {
    return restClient.get().uri(path).exchange().returnResult(String.class).getStatus().value();
  }
}
