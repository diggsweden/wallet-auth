// SPDX-FileCopyrightText: 2026 Digg - Agency for Digital Government
//
// SPDX-License-Identifier: EUPL-1.2

package se.digg.wallet.authorizationserver.infrastructure.identity;

import static org.assertj.core.api.Assertions.assertThat;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import org.junit.jupiter.api.Test;

class RevocationCodeGeneratorTest {

  private final RevocationCodeGenerator generator = new RevocationCodeGenerator();

  @Test
  void hashes_the_36_canonical_digits() throws NoSuchAlgorithmException {
    var generated = generator.generate();

    assertThat(generated.code()).matches("([0-9A-HJKMNP-TV-Z]{6}-){5}[0-9A-HJKMNP-TV-Z]{6}");
    byte[] secret = generated.code().replace("-", "").getBytes(StandardCharsets.US_ASCII);
    assertThat(generated.hash()).isEqualTo(MessageDigest.getInstance("SHA-256").digest(secret));
    assertThat(generator.hashForLookup(generated.code())).contains(generated.hash());
  }

  @Test
  void accepts_common_transcription_variants() {
    var canonical = generator.hashForLookup("011ABC".repeat(5) + "011ACA").orElseThrow();

    assertThat(generator.hashForLookup("oilabc-OILABC oilabc oilabc oilabc oilaca"))
        .contains(canonical);
  }

  @Test
  void rejects_transcription_errors_in_the_payload_and_both_checksum_digits() {
    String payload = "011ABC".repeat(5) + "011A";
    // SHA-256 starts with 0x62B0, so the first ten bits encode as CA.
    assertThat(generator.hashForLookup(payload + "CA")).isPresent();
    assertThat(generator.hashForLookup("1" + payload.substring(1) + "CA")).isEmpty();
    assertThat(generator.hashForLookup(payload + "DA")).isEmpty();
    assertThat(generator.hashForLookup(payload + "CB")).isEmpty();
  }

  @Test
  void rejects_invalid_digits_and_lengths() {
    assertThat(generator.hashForLookup(null)).isEmpty();
    for (String suffix : new String[] {"", "AA", "U", "_", "ſ", " ", "-"}) {
      assertThat(generator.hashForLookup("A".repeat(35) + suffix)).isEmpty();
    }
  }

  @Test
  void generates_a_fresh_code_and_hash_each_time() {
    var first = generator.generate();
    var second = generator.generate();

    assertThat(second.code()).isNotEqualTo(first.code());
    assertThat(second.hash()).isNotEqualTo(first.hash());
  }

  @Test
  void protects_the_code_from_logging_and_the_hash_from_mutation() {
    var generated = generator.generate();
    byte[] original = generated.hash();

    generated.hash()[0] ^= 1;

    assertThat(generated.hash()).isEqualTo(original);
    assertThat(generated.toString()).doesNotContain(generated.code());
  }
}
