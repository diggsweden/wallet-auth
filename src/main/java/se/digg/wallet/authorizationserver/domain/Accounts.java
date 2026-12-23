// SPDX-FileCopyrightText: 2026 Digg - Agency for Digital Government
//
// SPDX-License-Identifier: EUPL-1.2

package se.digg.wallet.authorizationserver.domain;

import java.util.Optional;
import java.util.UUID;

/** The accounts this server owns. */
public interface Accounts {

  /** Returns the account with this id, or empty if there is none. */
  Optional<Account> findById(UUID id);

  /** Returns true only if this call changed the account from active to suspended. */
  boolean revoke(UUID id);
}
