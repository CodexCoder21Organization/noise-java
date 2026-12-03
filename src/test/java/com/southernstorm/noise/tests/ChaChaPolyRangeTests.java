package com.southernstorm.noise.tests;

import com.southernstorm.noise.protocol.CipherState;
import com.southernstorm.noise.protocol.Noise;
import javax.crypto.BadPaddingException;
import javax.crypto.ShortBufferException;
import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

public class ChaChaPolyRangeTests {
    @Test
    void rejectedInputAndOutputRangesPreserveNonceForValidRetry() throws Exception {
        // Each invalid request is followed by the original valid packet on the same state.
        for (boolean decrypt : new boolean[] {false, true}) {
            for (int[] range : new int[][] {
                    {-1, 0, 65}, {Integer.MAX_VALUE, 0, 65},
                    {0, -1, 65}, {0, Integer.MAX_VALUE, 65},
                    {0, 0, -1}, {0, 0, Integer.MAX_VALUE}}) {
                CipherState reference = null, selected = null;
                try {
                    byte[] key = new byte[32], message = new byte[65], ad = new byte[17];
                    for (int i = 0; i < key.length; i++) key[i] = (byte)(i + 1);
                    Noise.setForceFallbacks(true);
                    reference = Noise.createCipher("ChaChaPoly"); reference.initializeKey(key, 0);
                    byte[] expected = new byte[81];
                    assertEquals(81, reference.encryptWithAd(ad, message, 0, expected, 0, 65));
                    Noise.setForceFallbacks(false);
                    selected = Noise.createCipher("ChaChaPoly"); selected.initializeKey(key, 0);
                    CipherState active = selected;
                    if (decrypt) {
                        Class<? extends Exception> error = range[2] == Integer.MAX_VALUE
                                ? ShortBufferException.class : IllegalArgumentException.class;
                        assertThrows(error, () -> active.decryptWithAd(ad, expected, range[0],
                                new byte[65], range[1], range[2]));
                        byte[] plain = new byte[65];
                        assertEquals(65, active.decryptWithAd(ad, expected, 0, plain, 0, 81));
                        assertArrayEquals(message, plain);
                    } else {
                        assertThrows(IllegalArgumentException.class, () -> active.encryptWithAd(ad,
                                message, range[0], new byte[81], range[1], range[2]));
                        byte[] packet = new byte[81];
                        assertEquals(81, active.encryptWithAd(ad, message, 0, packet, 0, 65));
                        assertArrayEquals(expected, packet);
                    }
                } finally {
                    if (reference != null) reference.destroy(); if (selected != null) selected.destroy();
                    Noise.setForceFallbacks(false);
                }
            }
        }
    }

    @Test
    void shortOutputAndShortTagPreserveNonceForBothDirections() throws Exception {
        for (boolean decrypt : new boolean[] {false, true}) {
            CipherState reference = null, selected = null;
            try {
                byte[] key = new byte[32], message = new byte[65];
                Noise.setForceFallbacks(true);
                reference = Noise.createCipher("ChaChaPoly"); reference.initializeKey(key, 0);
                byte[] expected = new byte[81]; reference.encryptWithAd(null, message, 0, expected, 0, 65);
                Noise.setForceFallbacks(false);
                selected = Noise.createCipher("ChaChaPoly"); selected.initializeKey(key, 0);
                CipherState active = selected;
                if (decrypt) {
                    assertThrows(ShortBufferException.class,
                            () -> active.decryptWithAd(null, expected, 0, new byte[64], 0, 81));
                    assertThrows(BadPaddingException.class,
                            () -> active.decryptWithAd(null, new byte[15], 0, new byte[0], 0, 15));
                    byte[] plain = new byte[65];
                    assertEquals(65, active.decryptWithAd(null, expected, 0, plain, 0, 81));
                    assertArrayEquals(message, plain);
                } else {
                    assertThrows(ShortBufferException.class,
                            () -> active.encryptWithAd(null, message, 0, new byte[80], 0, 65));
                    byte[] packet = new byte[81];
                    assertEquals(81, active.encryptWithAd(null, message, 0, packet, 0, 65));
                    assertArrayEquals(expected, packet);
                }
            } finally {
                if (reference != null) reference.destroy(); if (selected != null) selected.destroy();
                Noise.setForceFallbacks(false);
            }
        }
    }

    @Test
    void invalidKeyRangesPreserveExistingKeyAndNextNonce() throws Exception {
        for (int offset : new int[] {-1, 1, Integer.MAX_VALUE}) {
            CipherState reference = null, selected = null;
            try {
                byte[] key = new byte[32], message = new byte[17];
                for (int i = 0; i < key.length; i++) key[i] = (byte)(i + 7);
                Noise.setForceFallbacks(true);
                reference = Noise.createCipher("ChaChaPoly"); reference.initializeKey(key, 0);
                Noise.setForceFallbacks(false);
                selected = Noise.createCipher("ChaChaPoly"); selected.initializeKey(key, 0);
                byte[] first = new byte[33], expected = new byte[33], actual = new byte[33];
                reference.encryptWithAd(null, message, 0, expected, 0, 17);
                selected.encryptWithAd(null, message, 0, first, 0, 17);
                assertArrayEquals(expected, first);
                CipherState active = selected;
                assertThrows(IllegalArgumentException.class, () -> active.initializeKey(new byte[32], offset));
                assertTrue(active.hasKey());
                reference.encryptWithAd(null, message, 0, expected, 0, 17);
                active.encryptWithAd(null, message, 0, actual, 0, 17);
                assertArrayEquals(expected, actual);
            } finally {
                if (reference != null) reference.destroy(); if (selected != null) selected.destroy();
                Noise.setForceFallbacks(false);
            }
        }
    }
}
