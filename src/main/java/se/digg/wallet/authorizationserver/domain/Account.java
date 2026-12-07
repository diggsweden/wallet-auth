// SPDX-FileCopyrightText: 2026 Digg - Agency for Digital Government
//
// SPDX-License-Identifier: EUPL-1.2

package se.digg.wallet.authorizationserver.domain;

import java.util.UUID;

/** An account, which owns the sign-in methods. A suspended account cannot sign in. */
public record Account(UUID id, Status status) {

  public boolean isActive() {
    return status == Status.ACTIVE;
  }

  /** Whether the account may sign in. */
  public enum Status {
    ACTIVE,
    SUSPENDED
  }
}
