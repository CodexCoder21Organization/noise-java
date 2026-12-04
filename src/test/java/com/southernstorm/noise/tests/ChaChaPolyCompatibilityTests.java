package com.southernstorm.noise.tests;

import com.southernstorm.noise.protocol.CipherState;
import com.southernstorm.noise.protocol.Noise;
import org.junit.jupiter.api.Test;
import javax.crypto.BadPaddingException;
import javax.crypto.ShortBufferException;
import java.util.Arrays;
import static org.junit.jupiter.api.Assertions.*;

public class ChaChaPolyCompatibilityTests {
    @Test
    public void preservesPacketsAcrossSizesNoncesAssociatedDataAndInPlaceBuffers() throws Exception {
        for (int size : new int[] {0, 1, 15, 16, 63, 64, 65, 65519}) {
            for (long nonce : new long[] {0, 1, 0x100000000L, Long.MAX_VALUE, Long.MIN_VALUE, -2L}) {
                for (byte[] ad : new byte[][] {null, new byte[0], new byte[] {1, 2, 3, 4, 5}}) {
                    Noise.setForceFallbacks(true);
                    CipherState reference = Noise.createCipher("ChaChaPoly");
                    Noise.setForceFallbacks(false);
                    CipherState sender = Noise.createCipher("ChaChaPoly");
                    CipherState receiver = Noise.createCipher("ChaChaPoly");
                    try {
                        byte[] key = new byte[34];
                        for (int i = 0; i < key.length; i++) key[i] = (byte)i;
                        reference.initializeKey(key, 2); sender.initializeKey(key, 2); receiver.initializeKey(key, 2);
                        Arrays.fill(key, (byte)0); // initializeKey owns a copy of its input.
                        reference.setNonce(nonce); sender.setNonce(nonce); receiver.setNonce(nonce);
                        byte[] input = new byte[size + 3];
                        for (int i = 0; i < size; i++) input[3 + i] = (byte)i;
                        byte[] expected = new byte[size + 16 + 3];
                        byte[] actual = Arrays.copyOf(input, expected.length);
                        assertEquals(size + 16, reference.encryptWithAd(ad, input, 3, expected, 3, size));
                        assertEquals(size + 16, sender.encryptWithAd(ad, actual, 3, actual, 3, size));
                        assertArrayEquals(Arrays.copyOfRange(expected, 3, expected.length),
                                Arrays.copyOfRange(actual, 3, actual.length));
                        assertEquals(size, receiver.decryptWithAd(ad, actual, 3, actual, 3, size + 16));
                        assertArrayEquals(input, Arrays.copyOf(actual, input.length));
                    } finally { reference.destroy(); sender.destroy(); receiver.destroy(); Noise.setForceFallbacks(false); }
                }
            }
        }
    }

    @Test
    public void preservesNoKeyCopyReinitializationForkAndNonceExhaustion() throws Exception {
        Noise.setForceFallbacks(false);
        CipherState cipher = Noise.createCipher("ChaChaPoly");
        CipherState fork = null;
        try {
            byte[] plain = new byte[] {9, 8, 7};
            byte[] output = new byte[19];
            assertFalse(cipher.hasKey()); assertEquals(0, cipher.getMACLength());
            assertEquals(3, cipher.encryptWithAd(null, plain, 0, output, 2, 3));
            assertArrayEquals(plain, Arrays.copyOfRange(output, 2, 5));
            assertEquals(3, cipher.decryptWithAd(null, plain, 0, output, 2, 3));
            assertArrayEquals(plain, Arrays.copyOfRange(output, 2, 5));
            byte[] key = new byte[32];
            cipher.initializeKey(key, 0);
            assertTrue(cipher.hasKey()); assertEquals(16, cipher.getMACLength());
            assertThrows(ShortBufferException.class, () -> cipher.encryptWithAd(null, plain, 0, new byte[18], 0, 3));
            byte[] first = new byte[19];
            cipher.encryptWithAd(null, plain, 0, first, 0, plain.length);
            cipher.initializeKey(key, 0);
            byte[] reset = new byte[19];
            cipher.encryptWithAd(null, plain, 0, reset, 0, plain.length);
            assertArrayEquals(first, reset);
            fork = cipher.fork(key, 0);
            byte[] forked = new byte[19];
            fork.encryptWithAd(null, plain, 0, forked, 0, plain.length);
            assertArrayEquals(first, forked);
            cipher.setNonce(-2L);
            cipher.encryptWithAd(null, plain, 0, reset, 0, plain.length);
            IllegalStateException exhausted = assertThrows(IllegalStateException.class,
                    () -> cipher.encryptWithAd(null, plain, 0, reset, 0, plain.length));
            assertEquals("Nonce has wrapped around", exhausted.getMessage());
        } finally { cipher.destroy(); if (fork != null) fork.destroy(); Noise.setForceFallbacks(false); }
    }

    @Test
    public void rejectedPacketDoesNotWritePlaintextAndConsumesItsNonce() throws Exception {
        Noise.setForceFallbacks(false);
        CipherState sender = Noise.createCipher("ChaChaPoly");
        CipherState receiver = Noise.createCipher("ChaChaPoly");
        try {
            byte[] key = new byte[32], ad = new byte[] {1}, plain = new byte[] {2, 3, 4};
            sender.initializeKey(key, 0); receiver.initializeKey(key, 0);
            byte[] damaged = new byte[19];
            sender.encryptWithAd(ad, plain, 0, damaged, 0, plain.length);
            damaged[18] ^= 1;
            byte[] output = new byte[3]; Arrays.fill(output, (byte)99);
            assertThrows(BadPaddingException.class, () -> receiver.decryptWithAd(ad, damaged, 0, output, 0, damaged.length));
            assertArrayEquals(new byte[] {99, 99, 99}, output);
            byte[] next = new byte[19];
            sender.encryptWithAd(ad, plain, 0, next, 0, plain.length);
            assertEquals(plain.length, receiver.decryptWithAd(ad, next, 0, output, 0, next.length));
            assertArrayEquals(plain, output);
        } finally { sender.destroy(); receiver.destroy(); Noise.setForceFallbacks(false); }
    }
}
