package com.southernstorm.noise.tests;

import com.southernstorm.noise.protocol.CipherState;
import com.southernstorm.noise.protocol.Noise;
import java.util.Arrays;
import javax.crypto.BadPaddingException;
import org.junit.jupiter.api.RepeatedTest;
import static org.junit.jupiter.api.Assertions.*;

public class ChaChaPolyRejectedOutputTests {
    @RepeatedTest(10)
    public void rejectedLargePacketsPreserveTheCompleteCallerBufferAndAdvanceTheNonce() throws Exception {
        for (boolean overlap : new boolean[] {false, true}) {
            for (int damage : new int[] {0, 1, 2}) {
                CipherState sender = null, receiver = null;
                try {
                    Noise.setForceFallbacks(false);
                    sender = Noise.createCipher("ChaChaPoly");
                    receiver = Noise.createCipher("ChaChaPoly");
                    byte[] key = new byte[32], ad = new byte[] {1, 2, 3};
                    byte[] message = new byte[65519];
                    for (int index = 0; index < message.length; index++) message[index] = (byte) index;
                    sender.initializeKey(key, 0);
                    receiver.initializeKey(key, 0);
                    byte[] packet = new byte[message.length + 16 + 10];
                    Arrays.fill(packet, (byte) 97);
                    sender.encryptWithAd(ad, message, 0, packet, 5, message.length);
                    byte[] receivedAd = ad.clone();
                    if (damage == 0) packet[5 + message.length + 15] ^= 1;
                    else if (damage == 1) receivedAd[0] ^= 1;
                    else packet[5] ^= 1;
                    byte[] output = overlap ? packet : new byte[message.length + 10];
                    if (!overlap) Arrays.fill(output, (byte) 99);
                    byte[] before = output.clone();
                    CipherState active = receiver;
                    assertThrows(BadPaddingException.class, () -> active.decryptWithAd(
                            receivedAd, packet, 5, output, 5, message.length + 16));
                    assertArrayEquals(before, output,
                            "A rejected packet must leave the entire caller buffer unchanged, including overlapping input");
                    sender.encryptWithAd(ad, message, 0, packet, 5, message.length);
                    assertEquals(message.length, receiver.decryptWithAd(ad, packet, 5, output, 5, message.length + 16));
                    assertArrayEquals(message, Arrays.copyOfRange(output, 5, 5 + message.length));
                    assertEquals(before[0], output[0]);
                    assertEquals(before[output.length - 1], output[output.length - 1]);
                } finally {
                    if (sender != null) sender.destroy();
                    if (receiver != null) receiver.destroy();
                    Noise.setForceFallbacks(false);
                }
            }
        }
    }
}
