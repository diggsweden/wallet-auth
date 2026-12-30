// SPDX-FileCopyrightText: 2026 Digg - Agency for Digital Government
//
// SPDX-License-Identifier: EUPL-1.2

package se.digg.wallet.auth.config;

import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.security.autoconfigure.actuate.web.servlet.EndpointRequest;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpStatus;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.HttpStatusEntryPoint;

/** Access to every path that is neither sign-in nor an account operation. */
@Configuration
@EnableConfigurationProperties(PublicPathsProperties.class)
class FallbackSecurityConfig {

  /** Comes last, as it matches every path. */
  @Bean
  @Order(Ordered.LOWEST_PRECEDENCE)
  SecurityFilterChain fallbackFilterChain(HttpSecurity http, PublicPathsProperties publicPaths) {
    http.authorizeHttpRequests(authorize -> {
      // Matches only on the management server, as long as it has its own port
      // (management.server.port).
      authorize.requestMatchers(EndpointRequest.to("health", "info")).permitAll();
      publicPaths.publicPaths().forEach(path -> authorize.requestMatchers(path).permitAll());
      authorize.anyRequest().authenticated();
    }).exceptionHandling(
        errors -> errors.authenticationEntryPoint(
            new HttpStatusEntryPoint(HttpStatus.UNAUTHORIZED)));
    return http.build();
  }
}
