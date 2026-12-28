// SPDX-FileCopyrightText: 2026 Digg - Agency for Digital Government
//
// SPDX-License-Identifier: EUPL-1.2

package se.digg.wallet.authorizationserver.domain.service;

import java.util.UUID;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import se.digg.wallet.authorizationserver.domain.Accounts;
import se.digg.wallet.authorizationserver.domain.RevocationCodes;
import se.digg.wallet.authorizationserver.infrastructure.identity.RevocationCodeGenerator;

@Service
public class AccountService {

  private final Accounts accounts;
  private final RevocationCodes revocationCodes;
  private final RevocationCodeGenerator generator;

  public AccountService(Accounts accounts, RevocationCodes revocationCodes,
      RevocationCodeGenerator generator) {
    this.accounts = accounts;
    this.revocationCodes = revocationCodes;
    this.generator = generator;
  }

  public String createRevocationCode(UUID accountId) {
    var generated = generator.generate();
    if (!revocationCodes.replaceForActiveAccount(accountId, generated.hash())) {
      throw new GenerateRevocationCodeDeniedException("Active account not found");
    }
    return generated.code();
  }

  public enum RevocationResult {
    REVOKED, ALREADY_REVOKED, NOT_FOUND
  }

  /**
   * The lookup locks the matching account and revocation code until the status update completes.
   */
  @Transactional
  public RevocationResult revokeAccount(String revocationCode) {
    return generator.hashForLookup(revocationCode)
        .flatMap(revocationCodes::findAccountId)
        .map(accountId -> accounts.revoke(accountId)
            ? RevocationResult.REVOKED
            : RevocationResult.ALREADY_REVOKED)
        .orElse(RevocationResult.NOT_FOUND);
  }
}
