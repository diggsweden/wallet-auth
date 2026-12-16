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
- [Device key sign-in](#device-key-sign-in)
- [Support](#support)
- [Contributing](#contributing)
- [License](#license)
- [Maintainers](#maintainers)

## Installation and Requirements

- Java 25
- PostgreSQL, configured with `SPRING_DATASOURCE_URL`, `SPRING_DATASOURCE_USERNAME` and
  `SPRING_DATASOURCE_PASSWORD`. Flyway creates the schema at startup from
  [`db/migration`](src/main/resources/db/migration).

## Quick start instructions

```shell
./mvnw spring-boot:test-run
```

This runs the server against PostgreSQL in a container (Testcontainers, needs Docker or Podman).
The server starts on port 9000. Without `SIGNING_KEY` (an EC P-256 private JWK) it generates
an ephemeral signing key. `DPOP_NONCE_SECRET` (base64, at least 32 bytes, e.g.
`openssl rand -base64 32`) is required and must be the same on every instance; tests and the quick
start get a fixed test-only secret from `src/test/resources/config/application.yml`.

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

The DPoP proof is accepted if its `iat` is within 30 seconds of the server clock, its `jti` has
not been used before, and its `nonce` claim holds a nonce from this server
([RFC 9449, section 8](https://www.rfc-editor.org/rfc/rfc9449#section-8)), so proofs cannot be
created ahead of time:

1. Every token endpoint response has a new nonce in the `DPoP-Nonce` header. A nonce is valid for
   5 minutes (`wallet.authorization-server.dpop-nonce.lifetime`) and can be used more than once.
2. A proof without a valid nonce gets 400 `use_dpop_nonce`, with a nonce in `DPoP-Nonce`. The app
   retries with that nonce in a new proof and the same assertion: the nonce is checked before the
   assertion is used.
3. The app keeps the latest nonce for its next token request, so it usually needs no retry.

A nonce is a JWS signed with HMAC-SHA256 whose only claim is `iat`, the time it was issued. It is
not stored, and any instance with the same `DPOP_NONCE_SECRET` accepts it. The app treats it as
an opaque string.

An unknown or suspended device key, or a device key of an unknown or suspended account, gets
`invalid_grant`. There is no registration yet.

For development and test environments, `WALLET_AUTHORIZATIONSERVER_DEV_DEVICEKEYTHUMBPRINTS` (a
comma-separated list of RFC 7638 device key thumbprints) registers those keys as active at startup.
The account id is derived from the thumbprint, so it stays the same across restarts. It is empty by
default and must not be set in production.

Other endpoints:

- `GET /.well-known/oauth-authorization-server` - metadata
- `GET /oauth2/jwks` - public signing keys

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
    Provider->>Provider: client may use jwt-bearer, scopes allowed, verify DPoP proof,<br/>valid nonce in the proof
    Provider->>Parser: assertion
    Parser-->>Provider: DeviceKeyAssertion (signature verified)
    Provider->>SignIn: assertion, DPoP key thumbprint
    SignIn->>SignIn: valid claims, same key as DPoP, trusted device,<br/>active device key and account, assertion not used before
    SignIn-->>Provider: DeviceKey (account id)
    Provider-->>App: DPoP-bound access token (sub, cnf.jkt)
```

- A failed client check gives `invalid_client`, a missing or expired nonce `use_dpop_nonce`, a
  rejected sign-in `invalid_grant`.
- Issued tokens are not stored: there is no refresh, introspection or revocation, and resource
  servers verify tokens against the JWKS.
- The domain reaches device keys, attestation and replay protection through the interfaces
  `DeviceKeyCredentials`, `Accounts`, `AttestationVerifier` and `ReplayCache`. Accounts are stored
  in PostgreSQL. The others are interim: device keys and replay protection are in memory (device
  keys move to the database with registration), and attestation is not verified yet.
- The database also holds each account's revocation code, which blocks the account. Only a SHA-256
  hash of the code is stored. Nothing creates or uses the code yet.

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
