// SPDX-FileCopyrightText: 2026 Digg - Agency for Digital Government
//
// SPDX-License-Identifier: EUPL-1.2

package se.digg.wallet.auth.config;

import static org.springframework.security.config.Customizer.withDefaults;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpMethod;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.web.SecurityFilterChain;

/** Access to the account operations, with the access tokens this server issues. */
@Configuration
class AccountApiConfig {

  private static final String ACCOUNT_OPERATIONS = "/identity/*/accounts/**";
  private static final String REVOCATIONS = "/identity/*/revocations";

  /** Comes before the authorization server's chain, which matches every path. */
  @Bean
  @Order(1)
  SecurityFilterChain accountApiFilterChain(HttpSecurity http) {
    http.securityMatcher(ACCOUNT_OPERATIONS, REVOCATIONS)
        .authorizeHttpRequests(authorize -> authorize
            // For a lost device: the revocation code is the only proof.
            .requestMatchers(HttpMethod.POST, REVOCATIONS).permitAll()
            .anyRequest().authenticated())
        .oauth2ResourceServer(server -> server.jwt(withDefaults()).dPoP(withDefaults()))
        .sessionManagement(
            session -> session.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
        // No cookies are used, so there is nothing for CSRF to exploit.
        .csrf(AbstractHttpConfigurer::disable);
    return http.build();
  }
}
