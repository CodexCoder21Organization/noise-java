package com.southernstorm.noise.tests;

import com.southernstorm.noise.protocol.CipherState;
import com.southernstorm.noise.protocol.Noise;
import org.junit.jupiter.api.Test;
import javax.crypto.*;
import java.security.*;
import java.security.spec.AlgorithmParameterSpec;
import java.util.*;
import java.util.concurrent.atomic.AtomicReference;
import static org.junit.jupiter.api.Assertions.*;

public class ChaChaPolyReviewRegressionTests {
    @Test public void advertisedProviderConstructionFailureIsReported() throws Exception {
        Provider[] original = Security.getProviders();
        ProviderException expected = new ProviderException("The advertised provider could not start");
        Provider broken = new Provider("NoiseConstructorFailure", 1.0, "Owned construction failure") {{
            putService(new Service(this, "Cipher", "ChaCha20-Poly1305", "unused", Collections.emptyList(), Collections.emptyMap()) {
                @Override public Object newInstance(Object value) { throw expected; }
            });
        }};
        try {
            for (Provider provider : original) Security.removeProvider(provider.getName());
            Security.addProvider(broken);
            Noise.setForceFallbacks(false);
            Exception actual = assertThrows(Exception.class, () -> Noise.createCipher("ChaChaPoly"),
                    "An advertised provider failure must remain visible");
            Throwable cause = actual;
            while (cause != null && cause != expected) cause = cause.getCause();
            assertSame(expected, cause);
        } finally {
            Security.removeProvider(broken.getName());
            for (int i = 0; i < original.length; i++) Security.insertProviderAt(original[i], i + 1);
            Noise.setForceFallbacks(false);
        }
    }

    @Test public void destroyClearsTheKeyGivenToTheProvider() throws Exception { checkKeyCleanup(false); }
    @Test public void rekeyClearsThePreviousKeyGivenToTheProvider() throws Exception { checkKeyCleanup(true); }

    private static void checkKeyCleanup(boolean rekey) throws Exception {
        Provider delegate = Cipher.getInstance("ChaCha20-Poly1305").getProvider();
        AtomicReference<Key> received = new AtomicReference<>();
        Provider recording = new Provider("NoiseKeyOwnership", 1.0, "Owned key boundary") {{
            putService(new Service(this, "Cipher", "ChaCha20-Poly1305", KeyCipher.class.getName(), Collections.emptyList(), Collections.emptyMap()) {
                @Override public Object newInstance(Object value) throws NoSuchAlgorithmException {
                    try { return new KeyCipher(Cipher.getInstance("ChaCha20-Poly1305", delegate), received); }
                    catch (NoSuchPaddingException failure) { throw new NoSuchAlgorithmException(failure); }
                }
            });
        }};
        CipherState state = null;
        try {
            Security.insertProviderAt(recording, 1);
            Noise.setForceFallbacks(false);
            state = Noise.createCipher("ChaChaPoly");
            byte[] key = new byte[32]; Arrays.fill(key, (byte)71);
            state.initializeKey(key, 0);
            state.encryptWithAd(null, new byte[1], 0, new byte[17], 0, 1);
            Key boundaryKey = received.get();
            assertNotNull(boundaryKey);
            assertArrayEquals(key, boundaryKey.getEncoded());
            if (rekey) state.initializeKey(new byte[32], 0); else state.destroy();
            assertArrayEquals(new byte[32], boundaryKey.getEncoded(),
                    "The library-owned key supplied to the provider must be cleared");
        } finally {
            if (state != null) state.destroy();
            Security.removeProvider(recording.getName());
            Noise.setForceFallbacks(false);
        }
    }

    public static final class KeyCipher extends CipherSpi {
        private final Cipher delegate;
        private final AtomicReference<Key> received;
        KeyCipher(Cipher delegate, AtomicReference<Key> received) { this.delegate = delegate; this.received = received; }
        protected void engineSetMode(String mode) { }
        protected void engineSetPadding(String padding) { }
        protected int engineGetBlockSize() { return delegate.getBlockSize(); }
        protected int engineGetOutputSize(int size) { return delegate.getOutputSize(size); }
        protected byte[] engineGetIV() { return delegate.getIV(); }
        protected AlgorithmParameters engineGetParameters() { return delegate.getParameters(); }
        protected void engineInit(int mode, Key key, SecureRandom random) throws InvalidKeyException { received.set(key); delegate.init(mode, key, random); }
        protected void engineInit(int mode, Key key, AlgorithmParameterSpec parameters, SecureRandom random) throws InvalidKeyException, InvalidAlgorithmParameterException { received.set(key); delegate.init(mode, key, parameters, random); }
        protected void engineInit(int mode, Key key, AlgorithmParameters parameters, SecureRandom random) throws InvalidKeyException, InvalidAlgorithmParameterException { received.set(key); delegate.init(mode, key, parameters, random); }
        protected byte[] engineUpdate(byte[] input, int offset, int length) { return delegate.update(input, offset, length); }
        protected int engineUpdate(byte[] input, int offset, int length, byte[] output, int outputOffset) throws ShortBufferException { return delegate.update(input, offset, length, output, outputOffset); }
        protected byte[] engineDoFinal(byte[] input, int offset, int length) throws IllegalBlockSizeException, BadPaddingException { return delegate.doFinal(input, offset, length); }
        protected int engineDoFinal(byte[] input, int offset, int length, byte[] output, int outputOffset) throws ShortBufferException, IllegalBlockSizeException, BadPaddingException { return delegate.doFinal(input, offset, length, output, outputOffset); }
    }
}
