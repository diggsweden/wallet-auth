// SPDX-FileCopyrightText: 2026 Digg - Agency for Digital Government
//
// SPDX-License-Identifier: EUPL-1.2

import java.io.IOException;
import java.math.BigInteger;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpRequest.BodyPublishers;
import java.net.http.HttpResponse;
import java.net.http.HttpResponse.BodyHandlers;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.Signature;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.time.Instant;
import java.util.Base64;
import java.util.List;
import java.util.UUID;
import java.util.regex.Pattern;

/**
 * Acts as the wallet app against a local server: signs in with a device key and calls the API.
 * Uses only the JDK, so {@code java development/LocalClient.java} runs it without a build.
 * The device key is created on first use and kept in {@code development/device-key.local}.
 */
public final class LocalClient {

  private static final String USAGE = """
      Usage: java development/LocalClient.java <command>
        thumbprint                  print the device key thumbprint
        token                       sign in and print the access token
        call METHOD PATH [JSON]     sign in and call the API
      The server is http://localhost:8080, or AUTH_URL if set. PATH can also be a full URL.""";
  private static final String CLIENT_ID = "wallet-app";
  private static final Path KEY_FILE = Path.of("development", "device-key.local");
  private static final Pattern ACCESS_TOKEN = Pattern.compile("\"access_token\"\\s*:\\s*\"([^\"]+)");

  private final HttpClient http = HttpClient.newHttpClient();
  private final String server;
  private final KeyPair deviceKey;

  private LocalClient(String server, KeyPair deviceKey) {
    this.server = server;
    this.deviceKey = deviceKey;
  }

  public static void main(String[] args) throws Exception {
    var command = args.length == 0 ? "" : args[0];
    var client = new LocalClient(
        System.getenv().getOrDefault("AUTH_URL", "http://localhost:8080"), loadOrCreateKey());

    if ("thumbprint".equals(command)) {
      System.out.println(client.thumbprint());
    } else if ("token".equals(command)) {
      System.out.println(client.signIn());
    } else if ("call".equals(command) && (args.length == 3 || args.length == 4)) {
      client.call(args[1], args[2], args.length == 4 ? args[3] : null);
    } else {
      fail(USAGE);
    }
  }

  private String signIn() throws Exception {
    var now = Instant.now().getEpochSecond();
    var assertion = sign("JWT", """
        {"iss":"%s","sub":"%s","aud":"%s","iat":%d,"exp":%d,"jti":"%s"}"""
        .formatted(CLIENT_ID, CLIENT_ID, server, now, now + 60, UUID.randomUUID()));
    var form = "grant_type=" + encode("urn:ietf:params:oauth:grant-type:jwt-bearer")
        + "&client_id=" + CLIENT_ID + "&assertion=" + assertion;
    var uri = server + "/oauth2/token";

    var response = send(HttpRequest.newBuilder(URI.create(uri))
        .header("Content-Type", "application/x-www-form-urlencoded")
        .header("DPoP", proof("POST", uri, ""))
        .POST(BodyPublishers.ofString(form)));
    var token = ACCESS_TOKEN.matcher(response.body());
    if (!token.find()) {
      fail("Sign-in failed: HTTP " + response.statusCode() + " " + response.body());
    }
    return token.group(1);
  }

  private void call(String method, String path, String json) throws Exception {
    var token = signIn();
    var uri = path.startsWith("http") ? path : server + path;
    var request = HttpRequest.newBuilder(URI.create(uri))
        .header("Authorization", "DPoP " + token)
        .header("DPoP", proof(method, uri, ",\"ath\":\"" + sha256(token) + "\""));
    if (json == null) {
      request.method(method, BodyPublishers.noBody());
    } else {
      request.header("Content-Type", "application/json")
          .method(method, BodyPublishers.ofString(json));
    }

    var response = send(request);
    System.err.println("HTTP " + response.statusCode());
    response.headers().firstValue("WWW-Authenticate").ifPresent(System.err::println);
    System.out.println(response.body());
    if (response.statusCode() >= 400) {
      System.exit(1);
    }
  }

  private HttpResponse<String> send(HttpRequest.Builder request) throws InterruptedException {
    try {
      return http.send(request.build(), BodyHandlers.ofString());
    } catch (IOException e) {
      fail("No answer from " + request.build().uri() + ". Is the server running (just start)?");
      throw new IllegalStateException(e);
    }
  }

  /** A DPoP proof is valid for one request only (RFC 9449). */
  private String proof(String method, String uri, String extraClaims)
      throws GeneralSecurityException {
    return sign("dpop+jwt", """
        {"htm":"%s","htu":"%s","iat":%d,"jti":"%s"%s}""".formatted(method,
        uri.split("[?#]")[0], Instant.now().getEpochSecond(), UUID.randomUUID(), extraClaims));
  }

  private String sign(String type, String claims) throws GeneralSecurityException {
    var header = "{\"alg\":\"ES256\",\"typ\":\"%s\",\"jwk\":%s}".formatted(type, publicJwk());
    var content = base64(header.getBytes(StandardCharsets.UTF_8)) + "."
        + base64(claims.getBytes(StandardCharsets.UTF_8));
    var signature = Signature.getInstance("SHA256withECDSAinP1363Format");
    signature.initSign(deviceKey.getPrivate());
    signature.update(content.getBytes(StandardCharsets.US_ASCII));
    return content + "." + base64(signature.sign());
  }

  private String thumbprint() throws GeneralSecurityException {
    return sha256(publicJwk());
  }

  /** The members and order that the thumbprint is calculated from (RFC 7638). */
  private String publicJwk() {
    var point = ((ECPublicKey) deviceKey.getPublic()).getW();
    return "{\"crv\":\"P-256\",\"kty\":\"EC\",\"x\":\"%s\",\"y\":\"%s\"}"
        .formatted(coordinate(point.getAffineX()), coordinate(point.getAffineY()));
  }

  private static String coordinate(BigInteger value) {
    var bytes = value.toByteArray();
    var padded = new byte[32];
    var length = Math.min(bytes.length, padded.length);
    System.arraycopy(bytes, bytes.length - length, padded, padded.length - length, length);
    return base64(padded);
  }

  private static KeyPair loadOrCreateKey() throws IOException, GeneralSecurityException {
    var decoder = Base64.getDecoder();
    if (Files.exists(KEY_FILE)) {
      var lines = Files.readAllLines(KEY_FILE);
      var factory = KeyFactory.getInstance("EC");
      return new KeyPair(
          factory.generatePublic(new X509EncodedKeySpec(decoder.decode(lines.get(0)))),
          factory.generatePrivate(new PKCS8EncodedKeySpec(decoder.decode(lines.get(1)))));
    }
    var generator = KeyPairGenerator.getInstance("EC");
    generator.initialize(new ECGenParameterSpec("secp256r1"));
    var created = generator.generateKeyPair();
    var encoder = Base64.getEncoder();
    Files.createFile(KEY_FILE, PosixFilePermissions.asFileAttribute(
        PosixFilePermissions.fromString("rw-------")));
    Files.write(KEY_FILE, List.of(encoder.encodeToString(created.getPublic().getEncoded()),
        encoder.encodeToString(created.getPrivate().getEncoded())));
    return created;
  }

  private static String sha256(String value) throws GeneralSecurityException {
    return base64(MessageDigest.getInstance("SHA-256")
        .digest(value.getBytes(StandardCharsets.US_ASCII)));
  }

  private static String base64(byte[] value) {
    return Base64.getUrlEncoder().withoutPadding().encodeToString(value);
  }

  private static String encode(String value) {
    return URLEncoder.encode(value, StandardCharsets.UTF_8);
  }

  private static void fail(String message) {
    System.err.println(message);
    System.exit(1);
  }
}
