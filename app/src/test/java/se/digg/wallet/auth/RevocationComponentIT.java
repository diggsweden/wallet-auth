// SPDX-FileCopyrightText: 2026 Digg - Agency for Digital Government
//
// SPDX-License-Identifier: EUPL-1.2

package se.digg.wallet.auth;

import static org.assertj.core.api.Assertions.assertThat;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.jwk.ECKey;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.resttestclient.autoconfigure.AutoConfigureRestTestClient;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.context.annotation.Import;
import org.springframework.core.ParameterizedTypeReference;
import org.springframework.http.MediaType;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.client.EntityExchangeResult;
import org.springframework.test.web.servlet.client.RestTestClient;
import org.springframework.util.LinkedMultiValueMap;
import org.springframework.util.MultiValueMap;

@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@AutoConfigureRestTestClient
@Import(TestcontainersConfiguration.class)
class RevocationComponentIT {

  private static final String CODES = "/identity/v0/accounts/me/revocation-codes";
  private static final String REVOCATIONS = "/identity/v0/revocations";
  private static final String UNKNOWN_CODE = "011ABC-011ABC-011ABC-011ABC-011ABC-011ABC";

  private static final ECKey DEVICE_KEY = newDeviceKey();
  private static final ECKey LOST_DEVICE_KEY = newDeviceKey();

  @LocalServerPort
  int port;

  @Autowired
  RestTestClient restClient;

  @DynamicPropertySource
  static void registeredDeviceKeys(DynamicPropertyRegistry registry) {
    registry.add("wallet.authorization-server.dev.device-key-thumbprints",
        () -> thumbprint(DEVICE_KEY) + "," + thumbprint(LOST_DEVICE_KEY));
  }

  @Test
  void a_signed_in_device_gets_a_revocation_code() throws Exception {
    String token = signIn(DEVICE_KEY);

    var result = generateCode("DPoP " + token, proof(DEVICE_KEY, token));

    assertThat(result.getStatus().value()).isEqualTo(201);
    assertThat(result.getResponseBody()).containsKey("revocationCode");
  }

  @Test
  void generating_a_code_requires_a_token() {
    assertThat(generateCode(null, null).getStatus().value()).isEqualTo(401);
  }

  @Test
  void a_token_without_a_dpop_proof_is_rejected() throws Exception {
    String token = signIn(DEVICE_KEY);

    assertThat(generateCode("DPoP " + token, null).getStatus().value()).isEqualTo(401);
  }

  @Test
  void a_token_used_with_another_device_key_is_rejected() throws Exception {
    String token = signIn(DEVICE_KEY);

    var result = generateCode("DPoP " + token, proof(LOST_DEVICE_KEY, token));

    assertThat(result.getStatus().value()).isEqualTo(401);
  }

  @Test
  void a_token_sent_as_a_plain_bearer_token_is_rejected() throws Exception {
    String token = signIn(DEVICE_KEY);

    assertThat(generateCode("Bearer " + token, null).getStatus().value()).isEqualTo(401);
  }

  @Test
  void revoking_with_the_code_needs_no_login_and_stops_sign_in() throws Exception {
    String token = signIn(LOST_DEVICE_KEY);
    var code = (String) generateCode("DPoP " + token, proof(LOST_DEVICE_KEY, token))
        .getResponseBody().get("revocationCode");

    assertThat(revoke(code)).isEqualTo(200);

    var rejected = requestToken(LOST_DEVICE_KEY);
    assertThat(rejected.getStatus().value()).isEqualTo(400);
    assertThat(rejected.getResponseBody()).containsEntry("error", "invalid_grant");
  }

  @Test
  void revoking_with_an_unknown_code_is_not_found() {
    assertThat(revoke(UNKNOWN_CODE)).isEqualTo(404);
  }

  private String signIn(ECKey deviceKey) throws JOSEException {
    return (String) requestToken(deviceKey).getResponseBody().get("access_token");
  }

  private EntityExchangeResult<Map<String, Object>> requestToken(ECKey deviceKey)
      throws JOSEException {
    MultiValueMap<String, String> form = new LinkedMultiValueMap<>();
    form.add("grant_type", "urn:ietf:params:oauth:grant-type:jwt-bearer");
    form.add("client_id", TestTokens.CLIENT_ID);
    form.add("assertion", TestTokens.assertion(deviceKey, server()));
    return restClient.post().uri("/oauth2/token")
        .contentType(MediaType.APPLICATION_FORM_URLENCODED)
        .header("DPoP", TestTokens.dpopProof(deviceKey, server() + "/oauth2/token"))
        .body(form)
        .exchange()
        .returnResult(new ParameterizedTypeReference<>() {});
  }

  private EntityExchangeResult<Map<String, Object>> generateCode(String authorization,
      String dpopProof) {
    return restClient.post().uri(CODES)
        .headers(headers -> {
          if (authorization != null) {
            headers.add("Authorization", authorization);
          }
          if (dpopProof != null) {
            headers.add("DPoP", dpopProof);
          }
        })
        .exchange()
        .returnResult(new ParameterizedTypeReference<>() {});
  }

  private int revoke(String code) {
    return restClient.post().uri(REVOCATIONS)
        .contentType(MediaType.APPLICATION_JSON)
        .body(Map.of("revocationCode", code))
        .exchange()
        .returnResult(String.class)
        .getStatus()
        .value();
  }

  private String proof(ECKey key, String accessToken) throws JOSEException {
    return TestTokens.dpopProof(key, server() + CODES, accessToken);
  }

  private String server() {
    return "http://localhost:" + port;
  }

  private static ECKey newDeviceKey() {
    try {
      return TestTokens.newDeviceKey();
    } catch (JOSEException ex) {
      throw new IllegalStateException(ex);
    }
  }

  private static String thumbprint(ECKey key) {
    try {
      return key.computeThumbprint().toString();
    } catch (JOSEException ex) {
      throw new IllegalStateException(ex);
    }
  }
}
