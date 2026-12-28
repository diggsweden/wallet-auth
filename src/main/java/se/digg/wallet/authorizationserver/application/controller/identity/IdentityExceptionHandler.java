// SPDX-FileCopyrightText: 2026 Digg - Agency for Digital Government
//
// SPDX-License-Identifier: EUPL-1.2

package se.digg.wallet.authorizationserver.application.controller.identity;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.ConstraintViolationException;
import org.jspecify.annotations.Nullable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.*;
import org.springframework.validation.FieldError;
import org.springframework.validation.ObjectError;
import org.springframework.web.bind.MethodArgumentNotValidException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;
import org.springframework.web.context.request.WebRequest;
import org.springframework.web.servlet.mvc.method.annotation.ResponseEntityExceptionHandler;
import se.digg.wallet.auth.account.api.v0.model.ProblemParameterResponse;
import se.digg.wallet.auth.account.api.v0.model.ProblemResponse;
import se.digg.wallet.authorizationserver.domain.service.GenerateRevocationCodeDeniedException;

import java.text.MessageFormat;
import java.util.Collection;
import java.util.Map;
import java.util.Optional;
import java.util.stream.Stream;

import static se.digg.wallet.authorizationserver.application.controller.identity.ProblemType.*;

@RestControllerAdvice(
    basePackages = "se.digg.wallet.authorizationserver.application.controller.identity")
public class IdentityExceptionHandler extends ResponseEntityExceptionHandler {

  private static final Logger LOGGER = LoggerFactory.getLogger(IdentityExceptionHandler.class);
  private static final String ABOUT_BLANK = "about:blank";

  private final HttpServletRequest httpServletRequest;

  IdentityExceptionHandler(HttpServletRequest httpServletRequest) {
    this.httpServletRequest = httpServletRequest;
  }

  /*
   * Handle Constraint Violation Exception Occurs when validation fails on query parameters, path
   * variables, or service layer methods. Managed by a class-level @Validated annotation.
   */
  @ExceptionHandler({ConstraintViolationException.class})
  public ResponseEntity<Object> handleConstraintViolation(ConstraintViolationException e,
      WebRequest request) {

    var method = httpServletRequest.getMethod();
    var path = httpServletRequest.getServletPath();

    var problemResponse = buildProblemResponse(REQUEST_ARGUMENT_NOT_VALID)
        .detail(e.getLocalizedMessage())
        .instance(path);

    try {
      var violations = e
          .getConstraintViolations().stream().map(violation -> ProblemParameterResponse.builder()
              .reason(violation.getMessage())
              .value(Optional.ofNullable(violation.getInvalidValue()).map(Object::toString)
                  .orElse(null))
              .property(violation.getPropertyPath().toString())
              .build())
          .toList();

      problemResponse.invalidParameters(violations);

    } catch (Throwable ex) {
      logWarn("Unable to extract invalid parameters from ConstraintViolationException",
          method, path, ex);
    }

    var violations = Map.of(
        "violations",
        e.getConstraintViolations().stream().map(violation -> MessageFormat.format("{0} {1} {2}",
            violation.getRootBeanClass().getName(),
            violation.getPropertyPath().toString(),
            violation.getMessage())).toList());
    logDebug("Request argument not valid", method, path, violations, e);
    return createResponseEntity(problemResponse.build());
  }

  /*
   * Handle Method Argument Not Valid Exception Occurs when processing the request body, and a field
   * value does not meet validation criteria. Activated on model class fields annotated with @Valid
   * (@NotNull, @NotBlank, @Size etc.)
   */
  @Override
  protected @Nullable ResponseEntity<Object> handleMethodArgumentNotValid(
      MethodArgumentNotValidException e, HttpHeaders headers, HttpStatusCode status,
      WebRequest request) {

    var method = httpServletRequest.getMethod();
    var path = httpServletRequest.getServletPath();

    var problemResponse = buildProblemResponse(REQUEST_VALIDATION_FAILURE)
        .detail("Request body field value(s) does not validate.")
        .instance(path);

    try {
      var objectErrors = e.getBindingResult().getGlobalErrors().stream()
          .map(error -> ProblemParameterResponse.builder()
              .reason(error.getDefaultMessage())
              .value(null)
              .property(error.getObjectName())
              .build())
          .toList();

      var fieldErrors = e.getBindingResult().getFieldErrors().stream()
          .map(error -> ProblemParameterResponse.builder()
              .reason(error.getDefaultMessage())
              .value(Optional.ofNullable(error.getRejectedValue()).map(Object::toString)
                  .orElse(null))
              .property(error.getField())
              .build())
          .toList();

      var allErrors = Stream.of(objectErrors, fieldErrors)
          .flatMap(Collection::stream)
          .toList();

      problemResponse.invalidParameters(allErrors);

    } catch (Throwable ex) {
      logWarn("Unable to extract invalid parameters from MethodArgumentNotValidException",
          method, path, ex);
    }

    var errors = Map.of(
        "globalErrors", e.getBindingResult().getGlobalErrors().stream()
            .map(ObjectError::getDefaultMessage).toList(),
        "fieldErrors", e.getBindingResult().getFieldErrors().stream()
            .map(FieldError::getDefaultMessage).toList());
    logDebug("Input validation failure", method, path, errors, e);
    return createResponseEntity(problemResponse.build());
  }

  /*
   * Handle GenerateRevocationCodeDeniedException. Occurs when generating a revocation code is not
   * possible or applicable, such as a suspended account.
   */
  @ExceptionHandler(GenerateRevocationCodeDeniedException.class)
  public ResponseEntity<Object> handleRevocationCodeDeniedException(
      GenerateRevocationCodeDeniedException e) {

    var method = httpServletRequest.getMethod();
    var path = httpServletRequest.getServletPath();
    var problemResponse = buildProblemResponse(GENERATE_REVOCATION_CODE_DENIED)
        .detail(e.getLocalizedMessage())
        .instance(path)
        .build();

    logWarn("Generate revocation code was denied.", method, path, e);
    return createResponseEntity(problemResponse);
  }

  /*
   * Handle exception not handled elsewhere.
   */
  @ExceptionHandler(Throwable.class)
  public ResponseEntity<Object> handleAnyException(Throwable e) {

    var method = httpServletRequest.getMethod();
    var path = httpServletRequest.getServletPath();
    var problemResponse = buildProblemResponse(INTERNAL)
        .detail(e.getLocalizedMessage())
        .instance(path)
        .build();

    logError("Unexpected exception", method, path, e);
    return createResponseEntity(problemResponse);
  }

  /*
   * For exceptions handled by the super class, map to the problem response defined by the API.
   */
  @Override
  protected ResponseEntity<Object> createResponseEntity(@Nullable Object body,
      HttpHeaders headers, HttpStatusCode statusCode, WebRequest request) {

    var problemDetailResponse = ProblemResponse.builder()
        .type(ABOUT_BLANK)
        .status(statusCode.value())
        .instance(request.getContextPath());

    if (body instanceof ProblemDetail problemDetail) {
      problemDetailResponse
          .title(problemDetail.getTitle())
          .detail(problemDetail.getDetail());

    } else {
      LOGGER.info("Unsupported problem detail body object class: {}",
          body != null ? body.getClass().getName() : "null");

      var title = statusCode.is4xxClientError() ? HttpStatus.BAD_REQUEST.getReasonPhrase()
          : HttpStatus.INTERNAL_SERVER_ERROR.getReasonPhrase();

      problemDetailResponse
          .title(title)
          .detail("unknown");
    }

    return createResponseEntity(problemDetailResponse.build());
  }

  private ResponseEntity<Object> createResponseEntity(ProblemResponse problemResponse) {

    return ResponseEntity.status(problemResponse.getStatus()).body(problemResponse);
  }

  private ProblemResponse.Builder buildProblemResponse(ProblemType problemType) {

    return ProblemResponse.builder()
        .type(Optional.ofNullable(problemType.getUri().toASCIIString())
            .orElse(ABOUT_BLANK))
        .title(problemType.getTitle())
        .status(problemType.getHttpStatus().value());
  }

  private void logDebug(String message, String method, String path,
      @Nullable Map<String, ?> properties, Throwable e) {

    LOGGER.debug("{} {} {} {}", method, path, message,
        Optional.ofNullable(properties).orElse(Map.of()), e);
  }

  private void logWarn(String message, String method, String path, Throwable e) {

    LOGGER.warn("{} {} {}", method, path, message, e);
  }

  private void logError(String message, String method, String path, Throwable e) {

    LOGGER.error("{} {} {}", method, path, message, e);
  }
}
