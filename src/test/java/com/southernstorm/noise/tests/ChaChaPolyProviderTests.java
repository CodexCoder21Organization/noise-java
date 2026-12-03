package com.southernstorm.noise.tests;

import com.southernstorm.noise.protocol.CipherState;
import com.southernstorm.noise.protocol.Noise;
import org.junit.jupiter.api.Test;
import javax.crypto.*;
import java.security.*;
import java.security.spec.AlgorithmParameterSpec;
import java.util.*;
import java.util.concurrent.atomic.AtomicLong;
import static org.junit.jupiter.api.Assertions.*;

public class ChaChaPolyProviderTests {
    @Test
    public void sendsCompletePacketsToTheAvailableSystemProvider() throws Exception {
        // This is a real provider wrapping the JDK provider, counting the work it receives.
        Provider delegate = Cipher.getInstance("ChaCha20-Poly1305").getProvider();
        AtomicLong bytes = new AtomicLong();
        Provider recording = new RecordingProvider("NoisePacketTest", delegate, bytes, null);
        Security.insertProviderAt(recording, 1);
        CipherState reference = null, sender = null, receiver = null;
        try {
            byte[] key = new byte[32];
            byte[] input = new byte[65_519];
            for (int i = 0; i < input.length; i++) input[i] = (byte)i;
            Noise.setForceFallbacks(true);
            reference = Noise.createCipher("ChaChaPoly");
            reference.initializeKey(key, 0);
            Noise.setForceFallbacks(false);
            sender = Noise.createCipher("ChaChaPoly");
            receiver = Noise.createCipher("ChaChaPoly");
            sender.initializeKey(key, 0); receiver.initializeKey(key, 0);
            for (int packet = 0; packet < 2; packet++) {
                byte[] expected = new byte[input.length + 16];
                byte[] actual = new byte[expected.length];
                byte[] decoded = new byte[input.length];
                assertEquals(expected.length, reference.encryptWithAd(null, input, 0, expected, 0, input.length));
                assertEquals(actual.length, sender.encryptWithAd(null, input, 0, actual, 0, input.length));
                assertArrayEquals(expected, actual);
                assertEquals(input.length, receiver.decryptWithAd(null, actual, 0, decoded, 0, actual.length));
                assertArrayEquals(input, decoded);
            }
            assertEquals(2L * (input.length + input.length + 16), bytes.get(),
                    "The available system provider must receive every complete packet for both directions");
        } finally {
            if (reference != null) reference.destroy();
            if (sender != null) sender.destroy();
            if (receiver != null) receiver.destroy();
            Noise.setForceFallbacks(false);
            Security.removeProvider(recording.getName());
        }
    }

    @Test
    public void providerFailuresRemainVisibleWithoutSwitchingImplementations() throws Exception {
        Provider delegate = Cipher.getInstance("ChaCha20-Poly1305").getProvider();
        AtomicLong bytes = new AtomicLong();
        ProviderException expected = new ProviderException("The selected provider rejected this packet");
        Provider rejecting = new RecordingProvider("NoiseFailureTest", delegate, bytes, expected);
        Security.insertProviderAt(rejecting, 1);
        Noise.setForceFallbacks(false);
        CipherState cipher = null;
        try {
            cipher = Noise.createCipher("ChaChaPoly");
            cipher.initializeKey(new byte[32], 0);
            CipherState active = cipher;
            ProviderException actual = assertThrows(ProviderException.class,
                    () -> active.encryptWithAd(null, new byte[3], 0, new byte[19], 0, 3));
            assertSame(expected, actual);
            assertEquals(3, bytes.get(), "The failing packet must reach the selected provider exactly once");
        } finally {
            if (cipher != null) cipher.destroy();
            Security.removeProvider(rejecting.getName());
            Noise.setForceFallbacks(false);
        }
    }

    private static final class RecordingProvider extends Provider {
        RecordingProvider(String name, Provider delegate, AtomicLong bytes, ProviderException failure) {
            super(name, 1.0, "Packet accounting and fault injection");
            putService(new Provider.Service(this, "Cipher", "ChaCha20-Poly1305",
                    RecordingCipher.class.getName(), Collections.emptyList(), Collections.emptyMap()) {
                @Override public Object newInstance(Object parameter) throws NoSuchAlgorithmException {
                    try { return new RecordingCipher(Cipher.getInstance("ChaCha20-Poly1305", delegate), bytes, failure); }
                    catch (NoSuchPaddingException error) { throw new NoSuchAlgorithmException(error); }
                }
            });
        }
    }

    private static final class RecordingCipher extends CipherSpi {
        private final Cipher delegate;
        private final AtomicLong bytes;
        private final ProviderException failure;
        RecordingCipher(Cipher delegate, AtomicLong bytes) { this(delegate, bytes, null); }
        RecordingCipher(Cipher delegate, AtomicLong bytes, ProviderException failure) {
            this.delegate = delegate; this.bytes = bytes; this.failure = failure;
        }
        @Override protected void engineSetMode(String mode) { throw new UnsupportedOperationException(mode); }
        @Override protected void engineSetPadding(String padding) { throw new UnsupportedOperationException(padding); }
        @Override protected int engineGetBlockSize() { return delegate.getBlockSize(); }
        @Override protected int engineGetOutputSize(int size) { return delegate.getOutputSize(size); }
        @Override protected byte[] engineGetIV() { return delegate.getIV(); }
        @Override protected AlgorithmParameters engineGetParameters() { return delegate.getParameters(); }
        @Override protected void engineInit(int mode, Key key, SecureRandom random) throws InvalidKeyException {
            delegate.init(mode, key, random);
        }
        @Override protected void engineInit(int mode, Key key, AlgorithmParameterSpec spec, SecureRandom random)
                throws InvalidKeyException, InvalidAlgorithmParameterException { delegate.init(mode, key, spec, random); }
        @Override protected void engineInit(int mode, Key key, AlgorithmParameters spec, SecureRandom random)
                throws InvalidKeyException, InvalidAlgorithmParameterException { delegate.init(mode, key, spec, random); }
        @Override protected byte[] engineUpdate(byte[] input, int offset, int size) {
            bytes.addAndGet(size); return delegate.update(input, offset, size);
        }
        @Override protected int engineUpdate(byte[] input, int offset, int size, byte[] output, int outOffset)
                throws ShortBufferException { bytes.addAndGet(size); return delegate.update(input, offset, size, output, outOffset); }
        @Override protected void engineUpdateAAD(byte[] input, int offset, int size) { delegate.updateAAD(input, offset, size); }
        @Override protected byte[] engineDoFinal(byte[] input, int offset, int size)
                throws IllegalBlockSizeException, BadPaddingException {
            bytes.addAndGet(size); if (failure != null) throw failure; return delegate.doFinal(input, offset, size);
        }
        @Override protected int engineDoFinal(byte[] input, int offset, int size, byte[] output, int outOffset)
                throws ShortBufferException, IllegalBlockSizeException, BadPaddingException {
            bytes.addAndGet(size); if (failure != null) throw failure; return delegate.doFinal(input, offset, size, output, outOffset);
        }
    }
}
