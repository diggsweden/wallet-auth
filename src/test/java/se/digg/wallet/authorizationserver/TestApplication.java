// SPDX-FileCopyrightText: 2026 Digg - Agency for Digital Government
//
// SPDX-License-Identifier: EUPL-1.2

package se.digg.wallet.authorizationserver;

import org.springframework.boot.SpringApplication;

/**
 * Runs the server locally against PostgreSQL in a container: {@code ./mvnw spring-boot:test-run}.
 */
public final class TestApplication {

  private TestApplication() {}

  public static void main(String[] args) {
    SpringApplication.from(Application::main).with(TestcontainersConfiguration.class).run(args);
  }
}
