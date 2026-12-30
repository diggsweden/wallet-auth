// SPDX-FileCopyrightText: 2026 Digg - Agency for Digital Government
//
// SPDX-License-Identifier: EUPL-1.2

package se.digg.wallet.auth.account.application.controller.identity;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.*;
import static org.mockito.Mockito.mock;
import static se.digg.wallet.auth.account.application.controller.util.ProblemDetailAssertion.assertProblemDetails;

import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.boot.webmvc.test.autoconfigure.WebMvcTest;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.client.RestTestClient;
import org.springframework.web.context.WebApplicationContext;
import se.digg.wallet.auth.account.api.v0.model.ProblemResponse;
import se.digg.wallet.auth.account.domain.Accounts;
import se.digg.wallet.auth.account.domain.RevocationCodes;
import se.digg.wallet.auth.account.domain.service.AccountService;
import se.digg.wallet.auth.account.domain.service.AccountService.RevocationResult;
import se.digg.wallet.auth.account.domain.service.GenerateRevocationCodeDeniedException;
import se.digg.wallet.auth.account.infrastructure.identity.RevocationCodeGenerator;

@WebMvcTest(controllers = AccountController.class,
    properties = "logging.level.se.digg.wallet.auth=TRACE")
@ExtendWith(OutputCaptureExtension.class)
class AccountApiRevocationTest {

  private static final String CODES = "/identity/v0/accounts/me/revocation-codes";
  private static final String REVOCATIONS = "/identity/v0/revocations";
  private static final String VALID_REVOCATION_CODE = "K7M9XP-4RT2WB-8N6HYF-3DQ5ZC-7AV2KS-9J0EMC";

  @MockitoBean
  private AccountService accountService;

  private RestTestClient client;

  @BeforeEach
  void setUp(WebApplicationContext context) {
    client = RestTestClient.bindToApplicationContext(context).build();
  }

  @AfterEach
  void clearContext() {
    SecurityContextHolder.clearContext();
  }

  @Test
  void informs_client_of_unexpected_internal_server_problem() {
    authenticate(UUID.randomUUID().toString());
    final var message = "The cause error message";
    var testException = new UnexpectedException(message);
    when(accountService.createRevocationCode(any())).thenThrow(testException);

    var problemResponse =
        client.post().uri(CODES).exchange()
            .expectStatus().is5xxServerError()
            .expectBody(ProblemResponse.class)
            .returnResult()
            .getResponseBody();

    assertProblemDetails(problemResponse, HttpStatus.INTERNAL_SERVER_ERROR, null);
    assertThat(problemResponse.getDetail()).doesNotContain(message);
  }

  @Test
  void denies_code_generation_for_an_ineligible_account() {
    var id = UUID.randomUUID();
    authenticate(id.toString());
    when(accountService.createRevocationCode(id))
        .thenThrow(new GenerateRevocationCodeDeniedException("test"));

    var problemResponse =
        client.post().uri(CODES).contentType(MediaType.APPLICATION_JSON).body("{}").exchange()
            .expectStatus().isForbidden()
            .returnResult(ProblemResponse.class)
            .getResponseBody();
    assertProblemDetails(problemResponse, HttpStatus.FORBIDDEN, null);
  }

  @Test
  void rejects_code_generation_without_authentication() {
    client.post().uri(CODES).exchange().expectStatus().isUnauthorized();
    verifyNoInteractions(accountService);
  }

  @Test
  void rejects_code_generation_for_an_invalid_accountId() {
    authenticate("invalid-account-id");
    client.post().uri(CODES).exchange().expectStatus().isUnauthorized();
    verifyNoInteractions(accountService);
  }

  @Test
  void issues_a_non_cacheable_code_for_the_authenticated_account() {
    var id = UUID.randomUUID();
    authenticate(id.toString());
    when(accountService.createRevocationCode(id)).thenReturn(VALID_REVOCATION_CODE);

    client.post().uri(CODES).exchange()
        .expectStatus().isCreated()
        .expectHeader().valueEquals("Cache-Control", "no-store")
        .expectHeader().contentTypeCompatibleWith(MediaType.APPLICATION_JSON)
        .expectBody().jsonPath("$.revocationCode").isEqualTo(VALID_REVOCATION_CODE);
  }

  @ParameterizedTest
  @CsvSource({
      "REVOKED, OK",
      "ALREADY_REVOKED, ACCEPTED",
      "NOT_FOUND, NOT_FOUND"
  })
  void maps_revocation_results_to_empty_responses(RevocationResult result, HttpStatus status) {
    when(accountService.revokeAccount(VALID_REVOCATION_CODE)).thenReturn(result);

    client.post().uri(REVOCATIONS).contentType(MediaType.APPLICATION_JSON)
        .body(Map.of("revocationCode", VALID_REVOCATION_CODE)).exchange()
        .expectStatus().isEqualTo(status)
        .expectBody().isEmpty();
    verify(accountService).revokeAccount(VALID_REVOCATION_CODE);
  }

  @Test
  void accepts_a_compact_code_at_the_minimum_length() {
    var compact = VALID_REVOCATION_CODE.replace("-", "");
    when(accountService.revokeAccount(compact)).thenReturn(RevocationResult.REVOKED);

    client.post().uri(REVOCATIONS).contentType(MediaType.APPLICATION_JSON)
        .body(Map.of("revocationCode", compact)).exchange()
        .expectStatus().isOk();
    verify(accountService).revokeAccount(compact);
  }

  @ParameterizedTest
  @ValueSource(strings = {
      "", "{", "{}", "{\"revocationCode\":null}",
      "{\"revocationCode\":\"12345678901234567890123456789012345\"}",
      "{\"revocationCode\":\"" + VALID_REVOCATION_CODE + "X\"}"
  })
  void rejects_invalid_revocation_requests_before_calling_the_service(String body) {
    var problemResponse =
        client.post().uri(REVOCATIONS).contentType(MediaType.APPLICATION_JSON)
            .body(body)
            .exchange().expectStatus().isBadRequest()
            .returnResult(ProblemResponse.class)
            .getResponseBody();

    verifyNoInteractions(accountService);
    assertProblemDetails(problemResponse, HttpStatus.BAD_REQUEST, null);
  }

  @Test
  void a_rejected_code_is_neither_returned_nor_logged(CapturedOutput output) {
    var rejected = VALID_REVOCATION_CODE + "X";

    var response = client.post().uri(REVOCATIONS).contentType(MediaType.APPLICATION_JSON)
        .body(Map.of("revocationCode", rejected)).exchange()
        .expectStatus().isBadRequest()
        .returnResult(String.class).getResponseBody();

    assertThat(response).contains("revocationCode").doesNotContain(VALID_REVOCATION_CODE);
    assertThat(output).contains("Input validation failure")
        .doesNotContain(VALID_REVOCATION_CODE);
  }

  @Test
  void a_failed_request_names_its_path() {
    client.post().uri(REVOCATIONS).contentType(MediaType.APPLICATION_JSON).body("{").exchange()
        .expectBody().jsonPath("$.instance").isEqualTo(REVOCATIONS);
  }

  @Test
  void requires_json_for_revocation() {
    client.post().uri(REVOCATIONS).contentType(MediaType.TEXT_PLAIN).body(VALID_REVOCATION_CODE)
        .exchange().expectStatus().isEqualTo(HttpStatus.UNSUPPORTED_MEDIA_TYPE);
    verifyNoInteractions(accountService);
  }

  @Test
  void invalid_checksum_returns_not_found_without_a_lookup() {
    var accounts = mock(Accounts.class);
    var revocationCodes = mock(RevocationCodes.class);
    var accountService =
        new AccountService(accounts, revocationCodes, new RevocationCodeGenerator());
    var client = RestTestClient.bindToController(new AccountController(accountService)).build();

    revoke(client, "011ABC-011ABC-011ABC-011ABC-011ABC-011ACB", HttpStatus.NOT_FOUND);
    verifyNoInteractions(revocationCodes, accounts);
  }

  @Test
  void revocation_distinguishes_success_repeat_and_unknown_code() {
    var accounts = mock(Accounts.class);
    var revocationCodes = mock(RevocationCodes.class);
    var generator = new RevocationCodeGenerator();
    var issued = generator.generate();
    var accountId = UUID.randomUUID();
    authenticate(accountId.toString());
    when(revocationCodes.findAccountId(issued.hash())).thenReturn(Optional.of(accountId));
    when(accounts.revoke(accountId)).thenReturn(true, false);

    var accountService = new AccountService(accounts, revocationCodes, generator);
    var client = RestTestClient.bindToController(new AccountController(accountService)).build();

    revoke(client, issued.code(), HttpStatus.OK);
    revoke(client, issued.code(), HttpStatus.ACCEPTED);
    revoke(client, generator.generate().code(), HttpStatus.NOT_FOUND);
  }

  private void revoke(RestTestClient client, String code, HttpStatus expected) {
    client.post().uri("/identity/v0/revocations")
        .contentType(MediaType.APPLICATION_JSON)
        .body(Map.of("revocationCode", code))
        .exchange()
        .expectStatus().isEqualTo(expected)
        .expectBody().isEmpty();
  }

  private void authenticate(String accountId) {
    var jwt = Jwt.withTokenValue("token")
        .header("alg", "ES256")
        .subject(accountId)
        .build();
    SecurityContextHolder.getContext()
        .setAuthentication(new JwtAuthenticationToken(jwt, List.of()));
  }

  public static class UnexpectedException extends RuntimeException {

    public UnexpectedException(String message) {
      super(message);
    }
  }
}
