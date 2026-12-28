// SPDX-FileCopyrightText: 2026 Digg - Agency for Digital Government
//
// SPDX-License-Identifier: EUPL-1.2

package se.digg.wallet.authorizationserver.infrastructure.identity;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.Optional;
import org.springframework.stereotype.Component;

/** Issues and normalizes Crockford Base32 account revocation codes. */
@Component
public class RevocationCodeGenerator {

  private static final String ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
  private static final int GROUP_SIZE = 6;
  private static final int CODE_LENGTH = 6 * GROUP_SIZE;
  private static final int PAYLOAD_LENGTH = CODE_LENGTH - 2;
  private final SecureRandom random = new SecureRandom();

  /** Generate 170 random bits and append two checksum digits before grouping. */
  public RevocationCode generate() {
    var code = new StringBuilder(CODE_LENGTH);
    for (int i = 0; i < PAYLOAD_LENGTH; i++) {
      code.append(ALPHABET.charAt(random.nextInt(ALPHABET.length())));
    }
    code.append(checksum(code.toString()));
    byte[] hash = sha256(code.toString());
    for (int i = CODE_LENGTH - GROUP_SIZE; i > 0; i -= GROUP_SIZE) {
      code.insert(i, '-');
    }
    return new RevocationCode(code.toString(), hash);
  }

  /** Ignore spaces and hyphens and resolve common transcription ambiguities. */
  public Optional<byte[]> hashForLookup(String code) {
    if (code == null) {
      return Optional.empty();
    }
    var normalized = new StringBuilder(CODE_LENGTH);
    for (int i = 0; i < code.length(); i++) {
      char c = code.charAt(i);
      if (c == '-' || c == ' ') {
        continue;
      }
      if (c >= 'a' && c <= 'z') {
        c = Character.toUpperCase(c);
      }
      char digit = switch (c) {
        case 'O' -> '0';
        case 'I', 'L' -> '1';
        default -> c;
      };
      if (normalized.length() == CODE_LENGTH || ALPHABET.indexOf(digit) < 0) {
        return Optional.empty();
      }
      normalized.append(digit);
    }
    if (normalized.length() != CODE_LENGTH) {
      return Optional.empty();
    }
    String expected = checksum(normalized.substring(0, PAYLOAD_LENGTH));
    if (!expected.equals(normalized.substring(PAYLOAD_LENGTH))) {
      return Optional.empty();
    }
    return Optional.of(sha256(normalized.toString()));
  }

  private static byte[] sha256(String secret) {
    try {
      return MessageDigest.getInstance("SHA-256")
          .digest(secret.getBytes(StandardCharsets.US_ASCII));
    } catch (NoSuchAlgorithmException e) {
      throw new IllegalStateException("SHA-256 is unavailable", e);
    }
  }

  /** Encode the first ten SHA-256 bits as two Crockford Base32 digits. */
  private static String checksum(String payload) {
    byte[] digest = sha256(payload);
    int prefix = (Byte.toUnsignedInt(digest[0]) << 8) | Byte.toUnsignedInt(digest[1]);
    return String.valueOf(ALPHABET.charAt(prefix >>> 11)) + ALPHABET.charAt((prefix >>> 6) & 31);
  }

  /** Return the formatted code once and persist only the hash. */
  public record RevocationCode(String code, byte[] hash) {
    /** Keep a defensive copy of the hash. */
    public RevocationCode {
      hash = hash.clone();
    }

    @Override
    public byte[] hash() {
      return hash.clone();
    }

    @Override
    public String toString() {
      return "RevocationCode[redacted]";
    }
  }
}
