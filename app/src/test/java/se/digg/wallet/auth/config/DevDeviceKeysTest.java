// SPDX-FileCopyrightText: 2026 Digg - Agency for Digital Government
//
// SPDX-License-Identifier: EUPL-1.2

package se.digg.wallet.auth.config;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.verify;

import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import se.digg.wallet.auth.account.domain.Account;
import se.digg.wallet.auth.account.infrastructure.JdbcAccounts;
import se.digg.wallet.auth.authorizationserver.domain.DeviceKey;
import se.digg.wallet.auth.authorizationserver.infrastructure.InMemoryDeviceKeyCredentials;

@ExtendWith(MockitoExtension.class)
class DevDeviceKeysTest {

  private final InMemoryDeviceKeyCredentials credentials = new InMemoryDeviceKeyCredentials();

  @Mock
  JdbcAccounts accounts;

  @Test
  void a_configured_thumbprint_is_registered_as_an_active_device_key() {
    new DevDeviceKeys(credentials, accounts, List.of("thumbprint"));

    assertThat(credentials.findByThumbprint("thumbprint"))
        .hasValueSatisfying(key -> assertThat(key.status()).isEqualTo(DeviceKey.Status.ACTIVE));
  }

  @Test
  void a_configured_thumbprint_gets_an_active_account() {
    new DevDeviceKeys(credentials, accounts, List.of("thumbprint"));

    var accountId = credentials.findByThumbprint("thumbprint").orElseThrow().accountId();
    verify(accounts).add(new Account(accountId, Account.Status.ACTIVE));
  }

  @Test
  void the_same_thumbprint_gets_the_same_account_after_a_restart() {
    new DevDeviceKeys(credentials, accounts, List.of("thumbprint"));
    var restarted = new InMemoryDeviceKeyCredentials();
    new DevDeviceKeys(restarted, accounts, List.of("thumbprint"));

    assertThat(restarted.findByThumbprint("thumbprint").map(DeviceKey::accountId))
        .isEqualTo(credentials.findByThumbprint("thumbprint").map(DeviceKey::accountId));
  }
}
