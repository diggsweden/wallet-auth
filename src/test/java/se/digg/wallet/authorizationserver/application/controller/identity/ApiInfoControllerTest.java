// SPDX-FileCopyrightText: 2026 Digg - Agency for Digital Government
//
// SPDX-License-Identifier: EUPL-1.2

package se.digg.wallet.authorizationserver.application.controller.identity;

import java.time.LocalDate;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.springframework.boot.webmvc.test.autoconfigure.WebMvcTest;
import org.springframework.test.web.servlet.client.RestTestClient;
import org.springframework.web.context.WebApplicationContext;
import se.digg.wallet.auth.account.api.v0.model.ApiInfoResponse;

import static org.assertj.core.api.Assertions.assertThat;

@WebMvcTest(ApiInfoController.class)
public class ApiInfoControllerTest {

  private static RestTestClient client;

  @BeforeAll
  static void setUp(WebApplicationContext context) {
    client = RestTestClient.bindToApplicationContext(context).build();
  }

  @Test
  void servesApiInfo() {

    var apiInfoResponse = client.get()
        .uri("/identity/api-info")
        .exchange()
        .expectStatus()
        .isOk()
        .expectBody(ApiInfoResponse.class)
        .returnResult()
        .getResponseBody();

    assertThat(apiInfoResponse).isNotNull();
    assertThat(apiInfoResponse.getName()).isNotEmpty();
    assertThat(apiInfoResponse.getVersion()).isNotEmpty();
    assertThat(apiInfoResponse.getReleaseDate()).isNotNull();
    assertThat(apiInfoResponse.getReleaseDate()).isAfter(LocalDate.EPOCH);
    assertThat(apiInfoResponse.getStatus()).isNotEmpty();
  }
}
