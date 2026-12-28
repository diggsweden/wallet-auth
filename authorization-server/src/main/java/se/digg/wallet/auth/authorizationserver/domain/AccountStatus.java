// SPDX-FileCopyrightText: 2026 Digg - Agency for Digital Government
//
// SPDX-License-Identifier: EUPL-1.2

package se.digg.wallet.auth.authorizationserver.domain;

import java.util.UUID;

/** Tells whether an account may sign in. */
public interface AccountStatus {

  /** Returns true if the account exists and is active. */
  boolean isActive(UUID accountId);
}
