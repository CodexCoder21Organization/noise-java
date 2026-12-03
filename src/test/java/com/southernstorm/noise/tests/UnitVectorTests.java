package com.southernstorm.noise.tests;

import java.io.InputStream;
import java.security.MessageDigest;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

public class UnitVectorTests {
  @Test
  void testBasicVector() throws Exception {
    String resource = "/com/southernstorm/noise/tests/UnitVectorTests/noise-c-basic.txt";
    try (InputStream stream = UnitVectorTests.class.getResourceAsStream(resource)) {
      assertNotNull(stream, "Missing owned vector corpus: " + resource);
      java.security.DigestInputStream checked = new java.security.DigestInputStream(
          stream, MessageDigest.getInstance("SHA-256"));
      VectorTests vectors = new VectorTests();
      vectors.processInputStream(checked);
      assertEquals(480, vectors.getTotal(), "Every pinned corpus vector must execute");
      assertEquals(0, vectors.getSkipped(), "No pinned corpus vector may be skipped");
      assertEquals(0, vectors.getFailed(), "Every pinned corpus vector must pass");
      byte[] digest = checked.getMessageDigest().digest();
      StringBuilder hex = new StringBuilder();
      for (byte value : digest) hex.append(String.format("%02x", value & 255));
      assertEquals("e826749cf90efda26be85410381f4b1f75552c61c7c0dcad7f9ffb4d639e4e45", hex.toString());
    }
  }
}
