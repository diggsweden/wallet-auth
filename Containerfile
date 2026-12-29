# SPDX-FileCopyrightText: 2026 Digg - Agency for Digital Government
# SPDX-License-Identifier: EUPL-1.2

# Copies the JAR that ./mvnw package leaves in target/
FROM gcr.io/distroless/java25-debian13:nonroot@sha256:8ac5525549d14b8ddd34562f9fc8e6ba4840c995363a1507b17cadf8bb7ab57e

LABEL maintainer="Digg - Agency for Digital Government"
LABEL description="Wallet Authorization Server"

WORKDIR /app

COPY target/*.jar app.jar

USER 65532

EXPOSE 8080 8081

# JVM options are set directly in ENTRYPOINT since distroless has no shell
ENTRYPOINT ["/usr/bin/java", "-XX:MaxRAMPercentage=75.0", "-Dfile.encoding=UTF-8", "-jar", "app.jar"]
