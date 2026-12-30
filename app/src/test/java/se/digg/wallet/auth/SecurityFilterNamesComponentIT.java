// SPDX-FileCopyrightText: 2026 Digg - Agency for Digital Government
//
// SPDX-License-Identifier: EUPL-1.2

package se.digg.wallet.auth;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.List;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;
import org.springframework.security.web.SecurityFilterChain;

@SpringBootTest
@Import(TestcontainersConfiguration.class)
class SecurityFilterNamesComponentIT {

  @Autowired
  List<SecurityFilterChain> filterChains;

  /** Spring Security names metrics after the filters, and OpenTelemetry rejects lambda names. */
  @Test
  void every_security_filter_has_a_name_that_is_valid_in_a_metric() {
    assertThat(filterChains).flatExtracting(SecurityFilterChain::getFilters)
        .isNotEmpty()
        .extracting(filter -> filter.getClass().getSimpleName())
        .allSatisfy(name -> assertThat(name).matches("[A-Za-z][A-Za-z0-9]*"));
  }
}
