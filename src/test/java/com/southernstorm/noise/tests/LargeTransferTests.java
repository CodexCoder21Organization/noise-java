package com.southernstorm.noise.tests;

import com.southernstorm.noise.protocol.CipherState;
import com.southernstorm.noise.protocol.Noise;
import java.util.Arrays;
import org.junit.jupiter.api.Test;
import static org.junit.Assert.*;

public class LargeTransferTests {
    @Test
    void repeatedFramesKeepBytesAndBufferRanges() throws Exception {
        byte[] key = new byte[44];
        for (int index = 0; index < key.length; index++) key[index] = (byte) (index * 17);
        byte[] content = new byte[65519];
        for (int index = 0; index < content.length; index++) content[index] = (byte) (index * 31 + 17);
        byte[] wire = new byte[7 + content.length + 16 + 9];
        byte[] received = new byte[11 + content.length + 5];
        int[] lengths = {0, 1, 15, 16, 17, 63, 64, 65, 1023, 1024, 1025, 65517, 65518, 65519};
        CipherState sender = Noise.createCipher("ChaChaPoly");
        CipherState receiver = Noise.createCipher("ChaChaPoly");
        try {
            sender.initializeKey(key, 4);
            receiver.initializeKey(key, 4);
            // Frames are ordered because each direction advances its own shared counter.
            for (int frame = 0; frame < 1024; frame++) {
                int length = lengths[frame % lengths.length];
                Arrays.fill(wire, (byte) 0x5a);
                Arrays.fill(received, (byte) 0x4d);
                byte[] context = {(byte) frame, (byte) (frame >>> 8)};
                int written = sender.encryptWithAd(context, content, 0, wire, 7, length);
                assertEquals(length + 16, written);
                int read = receiver.decryptWithAd(context, wire, 7, received, 11, written);
                assertEquals(length, read);
                for (int index = 0; index < length; index++) assertEquals(content[index], received[11 + index]);
                for (int index = 0; index < 7; index++) assertEquals((byte) 0x5a, wire[index]);
                for (int index = 7 + written; index < wire.length; index++) assertEquals((byte) 0x5a, wire[index]);
                for (int index = 0; index < 11; index++) assertEquals((byte) 0x4d, received[index]);
                for (int index = 11 + read; index < received.length; index++) assertEquals((byte) 0x4d, received[index]);
            }
        } finally {
            try { sender.destroy(); } finally { receiver.destroy(); }
        }
    }
}
