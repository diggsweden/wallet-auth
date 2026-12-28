// SPDX-FileCopyrightText: 2026 Digg - Agency for Digital Government
//
// SPDX-License-Identifier: EUPL-1.2

package se.digg.wallet.authorizationserver.application.controller.identity;

import static se.digg.wallet.authorizationserver.application.controller.identity.ContextUtils.currentAccountId;

import org.springframework.http.CacheControl;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.RestController;
import se.digg.wallet.auth.account.api.v0.AccountApi;
import se.digg.wallet.auth.account.api.v0.model.RevocationCodeResponse;
import se.digg.wallet.auth.account.api.v0.model.RevokeAccountRequest;
import se.digg.wallet.authorizationserver.domain.service.AccountService;

@RestController
public class AccountController implements AccountApi {

  private final AccountService accountService;

  public AccountController(AccountService accountService) {
    this.accountService = accountService;
  }

  @Override
  public ResponseEntity<RevocationCodeResponse> generateRevocationCode(Object body) {
    var code = accountService.createRevocationCode(currentAccountId());
    return ResponseEntity.status(HttpStatus.CREATED)
        .cacheControl(CacheControl.noStore())
        .body(RevocationCodeResponse.builder().revocationCode(code).build());
  }

  @Override
  public ResponseEntity<Void> revokeAccount(RevokeAccountRequest revokeAccountRequest) {
    return switch (accountService.revokeAccount(revokeAccountRequest.getRevocationCode())) {
      case REVOKED -> ResponseEntity.ok().build();
      case ALREADY_REVOKED -> ResponseEntity.accepted().build();
      case NOT_FOUND -> ResponseEntity.notFound().build();
    };
  }
}
