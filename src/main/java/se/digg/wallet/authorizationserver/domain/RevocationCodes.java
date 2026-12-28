// SPDX-FileCopyrightText: 2026 Digg - Agency for Digital Government
//
// SPDX-License-Identifier: EUPL-1.2

package se.digg.wallet.authorizationserver.domain;

import java.util.Optional;
import java.util.UUID;

/** The account revocation codes this service owns. */
public interface RevocationCodes {

  /** Replace the code only if the account exists and is active. */
  boolean replaceForActiveAccount(UUID accountId, byte[] hash);

  /** Find the owner and lock the account and code until the transaction ends. */
  Optional<UUID> findAccountId(byte[] hash);
}
