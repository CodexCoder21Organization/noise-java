package com.southernstorm.noise.tests;

import com.southernstorm.noise.protocol.CipherState;
import com.southernstorm.noise.protocol.Noise;
import jdk.jfr.Recording;
import jdk.jfr.consumer.RecordingFile;
import org.conscrypt.Conscrypt;
import org.junit.jupiter.api.RepeatedTest;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.Provider;
import java.security.Security;
import java.time.Duration;
import static org.junit.jupiter.api.Assertions.*;

public class ChaChaPolyNativeProviderTests {
    @RepeatedTest(10)
    public void nativePacketProviderReceivesWorkWithoutChangingTheProviderRegistry() throws Exception {
        assertTrue(Conscrypt.isAvailable(), "The supported platform artifact must provide its packet implementation");
        String nativeName = Conscrypt.newProvider().getName();
        Provider[] original = Security.getProviders();
        Provider platform = Security.getProvider("SunJCE");
        assertNotNull(platform, "This provider-selection scenario uses the OpenJDK SunJCE provider");
        byte[] key = new byte[32];
        byte[] input = new byte[65519];
        for (int index = 0; index < input.length; index++) input[index] = (byte) index;
        byte[] expected = new byte[input.length + 16];
        CipherState reference = null, sender = null, receiver = null;
        Path trace = Files.createTempFile("noise-provider-requests-", ".jfr");
        try {
            // Own the provider ordering, including on a host with additional installed providers.
            Security.removeProvider(platform.getName());
            Security.insertProviderAt(platform, 1);
            Provider[] before = Security.getProviders();
            Noise.setForceFallbacks(true);
            reference = Noise.createCipher("ChaChaPoly");
            reference.initializeKey(key, 0);
            reference.encryptWithAd(null, input, 0, expected, 0, input.length);
            Noise.setForceFallbacks(false);
            try (Recording recording = new Recording()) {
                // Record only requests crossing the public JCA provider API, without timing bounds.
                recording.enable("jdk.SecurityProviderService").withThreshold(Duration.ZERO).withoutStackTrace();
                recording.start();
                sender = Noise.createCipher("ChaChaPoly");
                receiver = Noise.createCipher("ChaChaPoly");
                sender.initializeKey(key, 0);
                receiver.initializeKey(key, 0);
                byte[] actual = new byte[expected.length];
                assertEquals(actual.length, sender.encryptWithAd(null, input, 0, actual, 0, input.length));
                assertArrayEquals(expected, actual);
                byte[] decoded = new byte[input.length];
                assertEquals(input.length, receiver.decryptWithAd(null, actual, 0, decoded, 0, actual.length));
                assertArrayEquals(input, decoded);
                recording.stop();
                recording.dump(trace);
            }
            long requests = RecordingFile.readAllEvents(trace).stream().filter(event ->
                event.getEventType().getName().equals("jdk.SecurityProviderService") &&
                event.getString("type").equals("Cipher") &&
                event.getString("algorithm").equals("ChaCha20-Poly1305") &&
                event.getString("provider").equals(nativeName)).count();
            assertTrue(requests > 0, "Noise must send packet cipher requests to the available native provider; received " + requests);
            assertArrayEquals(before, Security.getProviders(), "Choosing a packet provider must not alter the process provider registry");
        } finally {
            if (reference != null) reference.destroy();
            if (sender != null) sender.destroy();
            if (receiver != null) receiver.destroy();
            Noise.setForceFallbacks(false);
            for (Provider provider : Security.getProviders()) Security.removeProvider(provider.getName());
            for (int index = 0; index < original.length; index++) Security.insertProviderAt(original[index], index + 1);
            Files.deleteIfExists(trace);
        }
    }
}
