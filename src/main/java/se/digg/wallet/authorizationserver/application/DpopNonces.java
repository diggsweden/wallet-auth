// SPDX-FileCopyrightText: 2026 Digg - Agency for Digital Government
//
// SPDX-License-Identifier: EUPL-1.2

package se.digg.wallet.authorizationserver.application;

import java.nio.ByteBuffer;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.Base64;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * Server-provided DPoP nonces (RFC 9449, section 8). A nonce is the time it was issued and an HMAC
 * of that time, so every instance that shares the secret can check one without storing it. A nonce
 * is valid for its lifetime from when it was issued; it is not single-use, the proof's {@code jti}
 * is.
 */
public final class DpopNonces {

  public static final int MIN_SECRET_BYTES = 32;

  private static final String HMAC = "HmacSHA256";
  private static final int TIME_BYTES = Long.BYTES;
  private static final int MAC_BYTES = 32;
  // Instances' clocks may differ a little: a nonce from another instance may look newer.
  private static final Duration CLOCK_SKEW = Duration.ofSeconds(30);

  private final SecretKeySpec secret;
  private final Duration lifetime;
  private final Clock clock;

  public DpopNonces(byte[] secret, Duration lifetime, Clock clock) {
    if (secret.length < MIN_SECRET_BYTES) {
      throw new IllegalArgumentException(
          "The DPoP nonce secret must be at least " + MIN_SECRET_BYTES + " bytes");
    }
    this.secret = new SecretKeySpec(secret.clone(), HMAC);
    this.lifetime = lifetime;
    this.clock = clock;
  }

  /** A new nonce, issued now. */
  public String issue() {
    byte[] time = ByteBuffer.allocate(TIME_BYTES).putLong(clock.instant().getEpochSecond())
        .array();
    byte[] nonce = ByteBuffer.allocate(TIME_BYTES + MAC_BYTES).put(time).put(mac(time)).array();
    return Base64.getUrlEncoder().withoutPadding().encodeToString(nonce);
  }

  /** Whether the nonce was issued with this secret and is still within its lifetime. */
  public boolean isValid(String nonce) {
    if (nonce == null) {
      return false;
    }
    byte[] bytes;
    try {
      bytes = Base64.getUrlDecoder().decode(nonce);
    } catch (IllegalArgumentException ex) {
      return false;
    }
    if (bytes.length != TIME_BYTES + MAC_BYTES) {
      return false;
    }
    byte[] time = Arrays.copyOf(bytes, TIME_BYTES);
    byte[] mac = Arrays.copyOfRange(bytes, TIME_BYTES, bytes.length);
    if (!MessageDigest.isEqual(mac, mac(time))) {
      return false;
    }
    Instant issued = Instant.ofEpochSecond(ByteBuffer.wrap(time).getLong());
    Instant now = clock.instant();
    return !issued.isAfter(now.plus(CLOCK_SKEW)) && !issued.plus(lifetime).isBefore(now);
  }

  private byte[] mac(byte[] time) {
    try {
      Mac hmac = Mac.getInstance(HMAC);
      hmac.init(secret);
      return hmac.doFinal(time);
    } catch (GeneralSecurityException ex) {
      throw new IllegalStateException("HmacSHA256 is not available", ex);
    }
  }
}
