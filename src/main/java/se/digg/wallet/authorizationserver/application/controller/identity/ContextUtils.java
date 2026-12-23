// SPDX-FileCopyrightText: 2026 Digg - Agency for Digital Government
//
// SPDX-License-Identifier: EUPL-1.2

package se.digg.wallet.authorizationserver.application.controller.identity;

import org.springframework.http.HttpStatus;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.server.ResponseStatusException;

import java.util.Optional;
import java.util.UUID;

public class ContextUtils {

  static UUID currentAccountId() {
    var authentication = SecurityContextHolder.getContext().getAuthentication();
    if (authentication == null || !authentication.isAuthenticated()
        || !(authentication.getPrincipal() instanceof Jwt jwt) || jwt.getSubject() == null) {
      throw new ResponseStatusException(HttpStatus.UNAUTHORIZED);
    }

    // DeviceKeyGrantAuthenticationProvider uses the account ID as the access token subject.
    var accountId = Optional.ofNullable(jwt.getSubject());
    if (accountId.isPresent()) {
      try {
        return UUID.fromString(accountId.get());
      } catch (IllegalArgumentException ex) {
        throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Invalid account ID", ex);
      }
    } else {
      throw new ResponseStatusException(HttpStatus.UNAUTHORIZED, "Account ID not present");
    }
  }
}
