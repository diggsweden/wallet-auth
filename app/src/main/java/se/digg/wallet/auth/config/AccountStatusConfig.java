// SPDX-FileCopyrightText: 2026 Digg - Agency for Digital Government
//
// SPDX-License-Identifier: EUPL-1.2

package se.digg.wallet.auth.config;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import se.digg.wallet.auth.account.domain.Account;
import se.digg.wallet.auth.account.domain.Accounts;
import se.digg.wallet.auth.authorizationserver.domain.AccountStatus;

@Configuration
class AccountStatusConfig {

  @Bean
  AccountStatus accountStatus(Accounts accounts) {
    return accountId -> accounts.findById(accountId).filter(Account::isActive).isPresent();
  }
}
