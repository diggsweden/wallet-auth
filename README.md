<!--
SPDX-FileCopyrightText: 2026 Digg - Agency for Digital Government

SPDX-License-Identifier: CC0-1.0
-->

# Wallet Authorization Server

[![Version](https://img.shields.io/github/v/tag/diggsweden/wallet-auth?style=for-the-badge&color=green&label=Version)](https://github.com/diggsweden/wallet-auth/tags)
[![REUSE](https://img.shields.io/badge/dynamic/json?url=https%3A%2F%2Fapi.reuse.software%2Fstatus%2Fgithub.com%2Fdiggsweden%2Fwallet-auth&query=status&style=for-the-badge&label=REUSE)](https://api.reuse.software/info/github.com/diggsweden/wallet-auth)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/diggsweden/wallet-auth/badge?style=for-the-badge)](https://scorecard.dev/viewer/?uri=github.com/diggsweden/wallet-auth)
![Standard for Public Code Commitment](https://img.shields.io/badge/Standard%20for%20Public%20Code%20Commitment-green?style=for-the-badge)

**Description**: Authorization server for the European Digital Identity Wallet ecosystem.
It authenticates wallet devices and issues access tokens, in the OAuth 2.0 role of
authorization server.

**Status**: In development, not for production use. There is no registration yet, device keys
are kept in memory, and device attestation is not verified.

## Table of Contents

- [Installation and Requirements](#installation-and-requirements)
- [Quick start instructions](#quick-start-instructions)
- [Usage](#usage)
- [Public paths](#public-paths)
- [Device key sign-in](#device-key-sign-in)
- [Revocation codes](#revocation-codes)
- [Support](#support)
- [Contributing](#contributing)
- [License](#license)
- [Maintainers](#maintainers)

## Installation and Requirements

- Java 25
- PostgreSQL, configured with `SPRING_DATASOURCE_URL`, `SPRING_DATASOURCE_USERNAME` and
  `SPRING_DATASOURCE_PASSWORD`. Flyway creates the schema at startup from
  [`db/migration`](account/src/main/resources/db/migration).

## Quick start instructions

```shell
./mvnw spring-boot:test-run
```

This runs the server against PostgreSQL in a container (Testcontainers, needs Docker or Podman).
The server starts on port 8080, with health checks on port 8081. Without `SIGNING_KEY` (an EC P-256
private JWK) it generates an ephemeral signing key.

To try the API as the wallet app, start the server and call it:

```shell
just start
just token
just call POST /identity/v0/accounts/me/revocation-codes '{}'
just stop
```

To revoke the account, which needs no login:

```shell
code=$(just get-revocation-code)
curl -i -H 'Content-Type: application/json' \
  -d "{\"revocationCode\":\"$code\"}" http://localhost:8080/identity/v0/revocations
```

`just start` registers a device key kept in `development/device-key.local`. `just token` signs in with
it. The token is bound to the key, so every call also needs a new DPoP proof. `just call` signs in,
creates the proof and sends the request. The database is empty after each start. Use `just run` to
keep the server and its log in the terminal.

## Usage

The app signs in with its **device key**, a sign-in method of the account. The app gets a
short-lived access token with scope `wallet`, bound to the device key with DPoP. The server does
not know about wallets: services that need one find it in
[wallet-account](https://github.com/diggsweden/wallet-account) by `sub` and `cnf.jkt`.

The app sends a [jwt-bearer](https://www.rfc-editor.org/rfc/rfc7523) token request:

```http
POST /oauth2/token
Content-Type: application/x-www-form-urlencoded
DPoP: <DPoP proof signed with the device key>

grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer
&client_id=wallet-app
&assertion=<ES256 JWT signed with the device key>
```

The assertion has the device public key in its `jwk` header and the claims `iss` (client id),
`aud` (issuer), `iat`, `exp` (at most 5 minutes later) and `jti`. The DPoP proof must use the
same key. The access token is an ES256 JWT with:

- `sub`: the account id
- `cnf.jkt`: the device key thumbprint

The DPoP proof is accepted if its `iat` is within 30 seconds of the server clock, and its `jti`
has not been used before. The proof's freshness relies on the app's clock. A server-provided
`DPoP-Nonce` ([RFC 9449, section 8](https://www.rfc-editor.org/rfc/rfc9449#section-8)) would add
protection against proofs created ahead of time, but is not supported yet.

An unknown or suspended device key, or a device key of an unknown or suspended account, gets
`invalid_grant`. There is no registration yet.

For development and test environments, `WALLET_AUTHORIZATIONSERVER_DEV_DEVICEKEYTHUMBPRINTS` (a
comma-separated list of RFC 7638 device key thumbprints) registers those keys as active at startup.
The account id is derived from the thumbprint, so it stays the same across restarts. It is empty by
default and must not be set in production.

Other endpoints:

- `GET /.well-known/oauth-authorization-server` - metadata
- `GET /oauth2/jwks` - public signing keys

## Public paths

`wallet.authorization-server.public-paths` lists the paths that need no login. It is empty by
default; the `local` profile opens `/identity/api-info` and the API documentation. To open paths in
an environment, set `WALLET_AUTHORIZATIONSERVER_PUBLICPATHS` to a comma-separated list. The account
operations under `/identity/*/accounts` cannot be opened this way.

Health checks (`/actuator/health`) are served without login on the management port, 8081. Do not
expose that port outside the cluster.

## Device key sign-in

A token request passes Spring Authorization Server's two steps: client authentication, then the
grant. The application layer turns HTTP and JOSE input into checked types; the sign-in rules are in
the domain layer.

```mermaid
sequenceDiagram
    autonumber
    participant App
    box Application layer
        participant Client as PublicClientAuthentication
        participant Converter as DeviceKeyGrantAuthenticationConverter
        participant Provider as DeviceKeyGrantAuthenticationProvider
        participant Parser as DeviceKeyAssertionParser
    end
    box Domain layer
        participant SignIn as DeviceKeySignIn
    end

    App->>Client: POST /oauth2/token (client_id, assertion, DPoP)
    Client->>Client: wallet-app registered with auth method none?
    Client->>Converter: authenticated client
    Converter->>Provider: DeviceKeyGrantAuthenticationToken
    Provider->>Provider: client may use jwt-bearer, scopes allowed, verify DPoP proof
    Provider->>Parser: assertion
    Parser-->>Provider: DeviceKeyAssertion (signature verified)
    Provider->>SignIn: assertion, DPoP key thumbprint
    SignIn->>SignIn: valid claims, same key as DPoP, trusted device,<br/>active device key and account, assertion not used before
    SignIn-->>Provider: DeviceKey (account id)
    Provider-->>App: DPoP-bound access token (sub, cnf.jkt)
```

- A failed client check gives `invalid_client`, a rejected sign-in `invalid_grant`.
- Issued tokens are not stored: there is no refresh, introspection or revocation, and resource
  servers verify tokens against the JWKS.
- The domain reaches device keys, attestation and replay protection through the interfaces
  `DeviceKeyCredentials`, `Accounts`, `AttestationVerifier` and `ReplayCache`. Accounts are stored
  in PostgreSQL. The others are interim: device keys and replay protection are in memory (device
  keys move to the database with registration), and attestation is not verified yet.

## Revocation codes

If you lose access to your device, you can use a revocation code to suspend your account.
Suspension blocks new sign-ins. Access tokens already issued remain valid until they expire.

- `POST /identity/v0/accounts/me/revocation-codes` generates a code. It needs an access token and a
  DPoP proof.
- `POST /identity/v0/revocations` suspends the account the code belongs to. It needs no
  login, so it works without the device.

Generate a code while your account is active and keep it somewhere safe, separate from your
device. The server returns the code only once and stores only its SHA-256 hash. Generating a
new code invalidates the previous one.

## Support

If you have questions, concerns, bug reports, etc, please file an issue in this repository's Issue Tracker.

## Contributing

See [CONTRIBUTING](CONTRIBUTING.md).

---

## License

This project is licensed under the European Union Public Licence v. 1.2 (EUPL-1.2) - see the [LICENSE](LICENSE) file for details.

The [CODE_OF_CONDUCT](CODE_OF_CONDUCT.md) is from the [Contributor Covenant](https://www.contributor-covenant.org/) and licensed under CC-BY-4.0.

---

## Maintainers

See [CODEOWNERS](CODEOWNERS).
