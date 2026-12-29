// SPDX-FileCopyrightText: 2026 Digg - Agency for Digital Government
//
// SPDX-License-Identifier: EUPL-1.2

package se.digg.wallet.auth.config;

import java.util.List;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.bind.DefaultValue;

/**
 * Settings for access without login.
 *
 * @param publicPaths path patterns that need no login; every other path does
 */
@ConfigurationProperties("wallet.authorization-server")
record PublicPathsProperties(@DefaultValue List<String> publicPaths) {

  PublicPathsProperties {
    publicPaths = List.copyOf(publicPaths);
  }
}
