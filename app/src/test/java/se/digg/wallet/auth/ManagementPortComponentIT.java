// SPDX-FileCopyrightText: 2026 Digg - Agency for Digital Government
//
// SPDX-License-Identifier: EUPL-1.2

package se.digg.wallet.auth;

import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.resttestclient.autoconfigure.AutoConfigureRestTestClient;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalManagementPort;
import org.springframework.context.annotation.Import;
import org.springframework.test.web.servlet.client.RestTestClient;

@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@AutoConfigureRestTestClient
@Import(TestcontainersConfiguration.class)
class ManagementPortComponentIT {

  @LocalManagementPort
  int managementPort;

  @Autowired
  RestTestClient restClient;

  @Test
  void health_needs_no_login_on_the_management_port() {
    assertThat(statusOf(managementUri("/actuator/health"))).isEqualTo(200);
    assertThat(statusOf(managementUri("/actuator/health/readiness"))).isEqualTo(200);
    assertThat(statusOf(managementUri("/actuator/health/liveness"))).isEqualTo(200);
  }

  @Test
  void health_is_not_available_on_the_public_port() {
    assertThat(statusOf("/actuator/health")).isEqualTo(401);
  }

  @Test
  void other_paths_on_the_management_port_require_login() {
    assertThat(statusOf(managementUri("/identity/api-info"))).isEqualTo(401);
  }

  private String managementUri(String path) {
    return "http://localhost:" + managementPort + path;
  }

  private int statusOf(String uri) {
    return restClient.get().uri(uri).exchange().returnResult(String.class).getStatus().value();
  }
}
