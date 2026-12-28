// SPDX-FileCopyrightText: 2026 Digg - Agency for Digital Government
//
// SPDX-License-Identifier: EUPL-1.2

package se.digg.wallet.authorizationserver.domain.service;

public class GenerateRevocationCodeDeniedException extends RuntimeException {

  public GenerateRevocationCodeDeniedException(String message) {
    super(message);
  }
}
