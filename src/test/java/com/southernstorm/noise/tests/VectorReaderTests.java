package com.southernstorm.noise.tests;

import java.io.*;
import java.nio.charset.StandardCharsets;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

public class VectorReaderTests {
    @Test
    void readErrorAfterCompleteVectorRemainsVisible() throws Exception {
        String fixture;
        try (InputStream input = getClass().getResourceAsStream(
                "/com/southernstorm/noise/tests/VectorReaderTests/one-vector.json")) {
            assertNotNull(input, "Missing owned one-vector fixture");
            ByteArrayOutputStream bytes = new ByteArrayOutputStream();
            byte[] buffer = new byte[1024];
            int count;
            while ((count = input.read(buffer)) != -1) bytes.write(buffer, 0, count);
            fixture = new String(bytes.toByteArray(), StandardCharsets.UTF_8);
        }
        // Deliver a complete vector and closing array, then fail before the root closes.
        String prefix = fixture.substring(0, fixture.lastIndexOf('}'));
        IOException expected = new IOException("Owned vector reader failed after complete vector data");
        boolean[] closed = {false};
        Reader source = new Reader() {
            private int position;
            @Override public int read(char[] target, int offset, int length) throws IOException {
                if (position == prefix.length()) throw expected;
                int count = Math.min(length, prefix.length() - position);
                prefix.getChars(position, position + count, target, offset);
                position += count;
                return count;
            }
            @Override public void close() { closed[0] = true; }
        };
        VectorTests vectors = new VectorTests();
        assertSame(expected, assertThrows(IOException.class, () -> vectors.processReader(source)));
        assertTrue(closed[0], "Harness must close the owned Reader on failure");
        assertEquals(1, vectors.getTotal(), "A completed vector must not conceal a subsequent read error");
        assertEquals(0, vectors.getSkipped());
        assertEquals(0, vectors.getFailed());
    }
    @Test
    void malformedInputCannotBeReportedAsSuccessfulCorpus() {
        VectorTests vectors = new VectorTests();
        assertThrows(IOException.class, () -> vectors.processReader(new StringReader("{\"vectors\":[")));
    }

    @Test
    void inputStreamReadFailureRemainsVisible() {
        IOException expected = new IOException("Owned input stream failed before vector data");
        boolean[] closed = {false};
        InputStream input = new InputStream() {
            @Override public int read() throws IOException { throw expected; }
            @Override public void close() { closed[0] = true; }
        };
        assertSame(expected, assertThrows(IOException.class,
                () -> new VectorTests().processInputStream(input)));
        assertTrue(closed[0]);
    }
}
