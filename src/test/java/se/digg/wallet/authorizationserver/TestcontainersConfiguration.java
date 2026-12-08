// SPDX-FileCopyrightText: 2026 Digg - Agency for Digital Government
//
// SPDX-License-Identifier: EUPL-1.2

package se.digg.wallet.authorizationserver;

import org.springframework.boot.test.context.TestConfiguration;
import org.springframework.boot.testcontainers.service.connection.ServiceConnection;
import org.springframework.context.annotation.Bean;
import org.testcontainers.postgresql.PostgreSQLContainer;
import org.testcontainers.utility.DockerImageName;

/** PostgreSQL in a container, for tests and for running the server locally. */
@TestConfiguration(proxyBeanMethods = false)
public class TestcontainersConfiguration {

  // Same image as the wallet-ecosystem databases. Testcontainers does not recognise a tag
  // combined with a digest as the postgres image, hence asCompatibleSubstituteFor.
  private static final DockerImageName POSTGRES = DockerImageName.parse(
      "postgres:16@sha256:95206741a5b214807675e14165369d05b93a9cf692223b616d07cca227e74b0b")
      .asCompatibleSubstituteFor("postgres");

  @Bean
  @ServiceConnection
  PostgreSQLContainer postgres() {
    return new PostgreSQLContainer(POSTGRES);
  }
}
