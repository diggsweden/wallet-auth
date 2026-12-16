// SPDX-FileCopyrightText: 2026 Digg - Agency for Digital Government
//
// SPDX-License-Identifier: EUPL-1.2

package se.digg.wallet.authorizationserver.application;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.MACSigner;
import com.nimbusds.jose.crypto.MACVerifier;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import java.text.ParseException;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Date;

/**
 * Server-provided DPoP nonces (RFC 9449, section 8).
 *
 * <p>
 * A nonce is a JWS signed with HMAC-SHA256 (HS256) whose only claim is {@code iat}, the time it was
 * issued. Only a holder of the secret can make one, and every instance that shares the secret can
 * check one without storing it. The app treats the nonce as an opaque string. A nonce is valid for
 * its lifetime from when it was issued and may be used more than once: the DPoP proof's {@code jti}
 * prevents replay, the nonce only proves the proof was made after the nonce was issued.
 */
public final class DpopNonces {

  /** HS256 needs a key of at least 256 bits. */
  public static final int MIN_SECRET_BYTES = 32;

  // Instances' clocks may differ a little: a nonce from another instance may look newer.
  private static final Duration CLOCK_SKEW = Duration.ofSeconds(30);

  private final MACSigner signer;
  private final MACVerifier verifier;
  private final Duration lifetime;
  private final Clock clock;

  public DpopNonces(byte[] secret, Duration lifetime, Clock clock) {
    if (secret.length < MIN_SECRET_BYTES) {
      throw new IllegalArgumentException(
          "The DPoP nonce secret must be at least " + MIN_SECRET_BYTES + " bytes");
    }
    try {
      this.signer = new MACSigner(secret);
      this.verifier = new MACVerifier(secret);
    } catch (JOSEException ex) {
      throw new IllegalArgumentException("Unusable DPoP nonce secret", ex);
    }
    this.lifetime = lifetime;
    this.clock = clock;
  }

  /** A new nonce, issued now. */
  public String issue() {
    JWTClaimsSet claims = new JWTClaimsSet.Builder().issueTime(Date.from(clock.instant())).build();
    SignedJWT nonce = new SignedJWT(new JWSHeader(JWSAlgorithm.HS256), claims);
    try {
      nonce.sign(signer);
    } catch (JOSEException ex) {
      throw new IllegalStateException("Failed to sign a DPoP nonce", ex);
    }
    return nonce.serialize();
  }

  /**
   * Whether the nonce is signed with this secret (the HMAC is compared in constant time) and was
   * issued within its lifetime. Anything else, including a malformed nonce, is invalid.
   */
  public boolean isValid(String nonce) {
    if (nonce == null) {
      return false;
    }
    try {
      SignedJWT jwt = SignedJWT.parse(nonce);
      if (!JWSAlgorithm.HS256.equals(jwt.getHeader().getAlgorithm()) || !jwt.verify(verifier)) {
        return false;
      }
      Date issueTime = jwt.getJWTClaimsSet().getIssueTime();
      return issueTime != null && isWithinLifetime(issueTime.toInstant());
    } catch (ParseException | JOSEException ex) {
      return false;
    }
  }

  private boolean isWithinLifetime(Instant issued) {
    Instant now = clock.instant();
    return !issued.isAfter(now.plus(CLOCK_SKEW)) && !issued.plus(lifetime).isBefore(now);
  }
}
