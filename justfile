# SPDX-FileCopyrightText: 2026 Digg - Agency for Digital Government
#
# SPDX-License-Identifier: CC0-1.0

# Quality checks and automation for Wallet Authorization Server
# Run 'just' to see available commands

# Color variables
CYAN_BOLD := "\\033[1;36m"
GREEN := "\\033[1;32m"
BLUE := "\\033[1;34m"
NC := "\\033[0m"

# ==================================================================================== #
# DEFAULT - Show available recipes
# ==================================================================================== #

# Display available recipes
default:
    @printf "{{ CYAN_BOLD }} Wallet Authorization Server{{ NC }}\n\n"
    @printf "Quick start: {{ GREEN }}just setup-devtools{{ NC }} | {{ BLUE }}just verify{{ NC }}\n\n"
    @just --list --unsorted

# ==================================================================================== #
# SETUP - Development environment setup
# ==================================================================================== #

# ▪ Install devtools and tools
[group('setup')]
install: tools-install

# ▪ Install the pinned development tools
[group('setup')]
setup-devtools:
    @mise install

# Check required tools are installed
[group('setup')]
check-tools:
    @mise exec -- nanolinter check-tools --required-for-plan

# Install tools via mise
[group('setup')]
tools-install:
    @mise install

# ==================================================================================== #
# LOCAL - Run the server and call it as the wallet app
# ==================================================================================== #

# ▪ Run the server with a database in a container and a registered device key
[group('local')]
run:
    #!/usr/bin/env bash
    set -euo pipefail
    thumbprint="$(mise exec -- java development/LocalClient.java thumbprint)"
    export WALLET_AUTHORIZATIONSERVER_DEV_DEVICEKEYTHUMBPRINTS="$thumbprint"
    mise exec -- ./mvnw spring-boot:test-run -Dspring-boot.run.profiles=local

# Run the server in the background and wait until it is ready
[group('local')]
start:
    #!/usr/bin/env bash
    set -euo pipefail
    if curl -s -o /dev/null http://localhost:8081/actuator/health; then
        echo "A server is already running on port 8081." >&2
        exit 1
    fi
    set -m # gives the server its own process group, so that stop can end all of it
    nohup just run >development/server.local.log 2>&1 </dev/null &
    pid=$!
    echo "$pid" >development/server.local.pid
    echo "Starting, log in development/server.local.log"
    until curl -sf -o /dev/null http://localhost:8081/actuator/health; do
        if ! kill -0 "$pid" 2>/dev/null; then
            tail -n 30 development/server.local.log >&2
            echo "The server did not start." >&2
            exit 1
        fi
        sleep 1
    done
    echo "Ready on http://localhost:8080"

# Stop the server started with just start
[group('local')]
stop:
    #!/usr/bin/env bash
    set -euo pipefail
    pid="$(cat development/server.local.pid 2>/dev/null || true)"
    # The process id may have been reused since, so check what it is.
    if [[ -z "$pid" || "$(ps -o command= -p "$pid")" != *"just run"* ]]; then
        echo "No server started with just start is running."
        exit 0
    fi
    kill -- "-$pid"
    while kill -0 -- "-$pid" 2>/dev/null; do sleep 0.2; done
    rm development/server.local.pid
    echo "Stopped"

# Sign in with the device key and print an access token
[group('local')]
token:
    @mise exec -- java development/LocalClient.java token

# Sign in and call the API (e.g. just call POST /identity/v0/accounts/me/revocation-codes '{}')
[group('local')]
[positional-arguments]
call +args:
    @mise exec -- java development/LocalClient.java call "$@"

# Sign in and print a new revocation code
[group('local')]
get-revocation-code:
    #!/usr/bin/env bash
    set -euo pipefail
    just call POST /identity/v0/accounts/me/revocation-codes '{}' |
        sed -E 's/.*"revocationCode":"([^"]+)".*/\1/'

# ==================================================================================== #
# VERIFY - Quality assurance
# ==================================================================================== #

# ▪ Run all checks (linters + tests)
[group('verify')]
verify: check-tools
    @mise exec -- nanolinter verify
    @just test

# ==================================================================================== #
# LINT - Code quality checks
# ==================================================================================== #

# ▪ Run all linters with summary
[group('lint')]
lint-all:
    @mise exec -- nanolinter verify

# Validate version control
[group('lint')]
lint-version-control:
    @mise exec -- nanolinter lint version-control

# Validate commit messages
[group('lint')]
lint-commits:
    @mise exec -- nanolinter lint commits

# Scan for secrets
[group('lint')]
lint-secrets:
    @mise exec -- nanolinter lint secrets

# Lint YAML files
[group('lint')]
lint-yaml:
    @mise exec -- nanolinter lint yaml

# Lint markdown files
[group('lint')]
lint-markdown:
    @mise exec -- nanolinter lint markdown

# Lint shell scripts
[group('lint')]
lint-shell:
    @mise exec -- nanolinter lint shell

# Check shell formatting
[group('lint')]
lint-shell-fmt:
    @mise exec -- nanolinter lint shell-format

# Lint GitHub Actions
[group('lint')]
lint-actions:
    @mise exec -- nanolinter lint actions

# Check license compliance
[group('lint')]
lint-license:
    @mise exec -- nanolinter lint license

# Lint XML files
[group('lint')]
lint-xml:
    @mise exec -- nanolinter lint xml

# Lint containers
[group('lint')]
lint-container:
    @mise exec -- nanolinter lint container

# Lint Java code (all: checkstyle, pmd, spotbugs)
[group('lint')]
lint-java:
    @mise exec -- nanolinter lint java

# Lint Java - checkstyle only
[group('lint')]
lint-java-checkstyle:
    @mise exec -- nanolinter lint java-checkstyle

# Lint Java - pmd only
[group('lint')]
lint-java-pmd:
    @mise exec -- nanolinter lint java-pmd

# Lint Java - spotbugs only
[group('lint')]
lint-java-spotbugs:
    @mise exec -- nanolinter lint java-spotbugs

# Check Java formatting
[group('lint')]
lint-java-fmt:
    @mise exec -- nanolinter lint java-format

# ==================================================================================== #
# LINT-FIX - Auto-fix code issues
# ==================================================================================== #

# ▪ Fix all auto-fixable issues
[group('lint-fix')]
lint-fix: lint-yaml-fix lint-markdown-fix lint-shell-fmt-fix lint-java-fmt-fix
    #!/usr/bin/env bash
    set -euo pipefail
    printf '%s\n' "All auto-fixes completed"

# Fix YAML formatting
[group('lint-fix')]
lint-yaml-fix:
    @mise exec -- nanolinter lint yaml --fix

# Fix markdown formatting
[group('lint-fix')]
lint-markdown-fix:
    @mise exec -- nanolinter lint markdown --fix

# Fix shell formatting
[group('lint-fix')]
lint-shell-fmt-fix:
    @mise exec -- nanolinter lint shell-format --fix

# Fix Java formatting
[group('lint-fix')]
lint-java-fmt-fix:
    @mise exec -- nanolinter lint java-format --fix

# ==================================================================================== #
# TEST - Run tests
# ==================================================================================== #

# ▪ Run tests
[group('test')]
test:
    @mise exec -- mvn --batch-mode --no-transfer-progress verify
