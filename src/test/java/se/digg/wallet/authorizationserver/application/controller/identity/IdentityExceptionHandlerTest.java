// SPDX-FileCopyrightText: 2026 Digg - Agency for Digital Government
//
// SPDX-License-Identifier: EUPL-1.2

package se.digg.wallet.authorizationserver.application.controller.identity;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.slf4j.MDC;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.web.context.request.ServletWebRequest;
import org.springframework.web.context.request.WebRequest;
import se.digg.wallet.auth.account.api.v0.model.ProblemResponse;

import static org.assertj.core.api.Assertions.assertThat;

public class IdentityExceptionHandlerTest {

  private static IdentityExceptionHandler exceptionHandler;

  private WebRequest webRequest;

  @BeforeEach
  void setUp() {
    MockHttpServletRequest servletRequest = new MockHttpServletRequest();
    servletRequest.setRequestURI("/test");
    webRequest = new ServletWebRequest(servletRequest);
    exceptionHandler = new IdentityExceptionHandler(servletRequest);
  }

  @AfterEach
  void cleanUp() {
    MDC.clear();
  }

  @ParameterizedTest
  @EnumSource(value = HttpStatus.class, names = {"BAD_REQUEST", "INTERNAL_SERVER_ERROR"})
  void unknownBodyObjectReturnsProblemResponse(HttpStatus httpStatus) {

    var unknownBody = "a-non-problem-detail-body";

    var responseEntity = exceptionHandler
        .createResponseEntity(unknownBody, HttpHeaders.EMPTY, httpStatus, webRequest);

    assertThat(responseEntity.getBody()).isInstanceOf(ProblemResponse.class);
    var problemResponse = (ProblemResponse) responseEntity.getBody();
    assertProblemDetails(problemResponse, httpStatus);
  }

  private static void assertProblemDetails(ProblemResponse problemResponse,
      HttpStatus expectedHttpStatus) {

    assertThat(problemResponse).isNotNull();
    assertThat(problemResponse.getStatus()).isEqualTo(expectedHttpStatus.value());
    assertThat(problemResponse.getTitle()).isNotEmpty();
    assertThat(problemResponse.getDetail()).isNotEmpty();
    assertThat(problemResponse.getInstance()).isNotNull();
    assertThat(problemResponse.getType()).isNotEmpty();
  }
}
