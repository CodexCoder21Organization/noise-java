package com.southernstorm.noise.tests;

import com.southernstorm.noise.protocol.CipherState;
import com.southernstorm.noise.protocol.Noise;
import org.junit.jupiter.api.Test;
import javax.crypto.*;
import javax.crypto.spec.IvParameterSpec;
import java.security.*;
import java.security.spec.AlgorithmParameterSpec;
import java.util.*;
import static org.junit.jupiter.api.Assertions.*;

public class ChaChaPolyBoundaryTests {
    private enum Fault { NONE, CONSTRUCTOR, INIT, AAD, FINAL }
    private static final class Boundary {
        Fault fault = Fault.NONE;
        final ProviderException error = new ProviderException("Owned provider rejected the requested operation");
        long bytes;
        Key key;
        AlgorithmParameterSpec parameters;
        void reject(Fault stage) { if (fault == stage) throw error; }
    }

    @Test
    void packetFailuresStayVisibleAndConsumeOneNonceInEachDirection() throws Exception {
        // These calls are serial because each packet observes the preceding nonce transition.
        for (Fault stage : new Fault[] {Fault.INIT, Fault.AAD, Fault.FINAL}) {
            for (boolean decrypt : new boolean[] {false, true}) {
                Boundary boundary = new Boundary();
                Provider provider = provider("NoiseBoundaryFailure", boundary);
                CipherState reference = null, selected = null;
                Security.insertProviderAt(provider, 1);
                try {
                    byte[] key = data(32), ad = data(17), message = data(65);
                    reference = state(true, key);
                    byte[] first = encrypt(reference, ad, message);
                    byte[] second = encrypt(reference, ad, message);
                    selected = state(false, key);
                    CipherState active = selected;
                    boundary.fault = stage;
                    assertSame(boundary.error, assertThrows(ProviderException.class, () -> {
                        if (decrypt) active.decryptWithAd(ad, first, 0, new byte[65], 0, first.length);
                        else active.encryptWithAd(ad, message, 0, new byte[81], 0, message.length);
                    }));
                    assertNotNull(boundary.key, "The selected provider must receive the key");
                    assertArrayEquals(key, boundary.key.getEncoded());
                    assertArrayEquals(new byte[12], ((IvParameterSpec)boundary.parameters).getIV());
                    boundary.fault = Fault.NONE;
                    if (decrypt) {
                        byte[] plain = new byte[65];
                        assertEquals(65, active.decryptWithAd(ad, second, 0, plain, 0, second.length));
                        assertArrayEquals(message, plain);
                    } else assertArrayEquals(second, encrypt(active, ad, message));
                    int packetBytes = decrypt ? 81 : 65;
                    assertEquals((stage == Fault.FINAL ? 2L : 1L) * packetBytes, boundary.bytes,
                            "No failed packet may be replayed through another implementation");
                    byte[] nonceOne = new byte[12]; nonceOne[4] = 1;
                    assertArrayEquals(nonceOne, ((IvParameterSpec)boundary.parameters).getIV());
                } finally {
                    if (reference != null) reference.destroy();
                    if (selected != null) selected.destroy();
                    Security.removeProvider(provider.getName());
                    Noise.setForceFallbacks(false);
                }
            }
        }
    }

    @Test
    void explicitPortableSelectionSendsNoProviderBytes() throws Exception {
        Boundary boundary = new Boundary();
        Provider provider = provider("NoiseBoundaryPortable", boundary);
        Security.insertProviderAt(provider, 1);
        CipherState sender = null, receiver = null;
        try {
            byte[] key = data(32), message = data(65519), ad = data(65);
            sender = state(true, key); receiver = state(true, key);
            byte[] packet = encrypt(sender, ad, message), plain = new byte[message.length];
            assertEquals(message.length, receiver.decryptWithAd(ad, packet, 0, plain, 0, packet.length));
            assertArrayEquals(message, plain);
            assertEquals(0, boundary.bytes);
            assertNull(boundary.key);
        } finally {
            if (sender != null) sender.destroy(); if (receiver != null) receiver.destroy();
            Noise.setForceFallbacks(false); Security.removeProvider(provider.getName());
        }
    }

    @Test
    void absentAlgorithmUsesPortablePacketsAndRestoresRegistryOrder() throws Exception {
        Provider[] original = Security.getProviders();
        CipherState reference = null, absent = null;
        try {
            byte[] key = data(32), message = data(65), ad = data(16);
            reference = state(true, key);
            byte[] expected = encrypt(reference, ad, message);
            for (Provider candidate : original)
                if (candidate.getService("Cipher", "ChaCha20-Poly1305") != null)
                    Security.removeProvider(candidate.getName());
            absent = state(false, key);
            assertArrayEquals(expected, encrypt(absent, ad, message));
        } finally {
            if (reference != null) reference.destroy(); if (absent != null) absent.destroy();
            restore(original); Noise.setForceFallbacks(false);
        }
        assertArrayEquals(original, Security.getProviders(), "Restore exact provider objects and order");
    }

    @Test
    void forkKeepsItsProviderAndIndependentKeyAndNonceAcrossOriginalLifecycle() throws Exception {
        Boundary selectedBoundary = new Boundary(), replacementBoundary = new Boundary();
        Provider selectedProvider = provider("NoiseBoundaryFork", selectedBoundary);
        Provider replacement = provider("NoiseBoundaryReplacement", replacementBoundary);
        Provider[] originalRegistry = Security.getProviders();
        CipherState original = null, fork = null, laterFork = null, reference = null;
        try {
            Security.insertProviderAt(selectedProvider, 1);
            byte[] originalKey = data(32), forkKey = data(34), message = data(65), ad = data(15);
            original = state(false, originalKey);
            fork = original.fork(forkKey, 2);
            byte[] ownedForkKey = Arrays.copyOfRange(forkKey, 2, 34);
            reference = state(true, ownedForkKey);
            Noise.setForceFallbacks(false);
            Arrays.fill(forkKey, (byte)0);
            Security.removeProvider(selectedProvider.getName());
            Security.insertProviderAt(replacement, 1);
            original.initializeKey(data(32), 0);
            laterFork = original.fork(ownedForkKey, 0);
            original.destroy();
            assertArrayEquals(encrypt(reference, ad, message), encrypt(fork, ad, message));
            assertArrayEquals(encrypt(reference, ad, message), encrypt(fork, ad, message));
            reference.initializeKey(ownedForkKey, 0);
            assertArrayEquals(encrypt(reference, ad, message), encrypt(laterFork, ad, message));
            assertEquals(3L * message.length, selectedBoundary.bytes);
            assertEquals(0, replacementBoundary.bytes, "Registry change must not redirect existing states or forks");
        } finally {
            if (original != null) original.destroy(); if (fork != null) fork.destroy();
            if (laterFork != null) laterFork.destroy(); if (reference != null) reference.destroy();
            restore(originalRegistry); Noise.setForceFallbacks(false);
        }
        assertArrayEquals(originalRegistry, Security.getProviders());
    }

    @Test
    void associatedDataBoundariesAndLargeRawCipherInputsMatchPortableWireBytes() throws Exception {
        Boundary boundary = new Boundary();
        Provider provider = provider("NoiseBoundarySizes", boundary);
        Security.insertProviderAt(provider, 1);
        long expectedBytes = 0;
        try {
            for (int size : new int[] {0, 1, 65519, 65536 + 17, 1024 * 1024 + 17}) {
                for (int adSize : new int[] {15, 16, 17, 63, 64, 65, 65536 + 17}) {
                    CipherState reference = null, sender = null, receiver = null;
                    try {
                        byte[] key = data(32), message = data(size), ad = data(adSize);
                        reference = state(true, key); sender = state(false, key); receiver = state(false, key);
                        byte[] packet = encrypt(sender, ad, message);
                        assertArrayEquals(encrypt(reference, ad, message), packet);
                        byte[] plain = new byte[size];
                        assertEquals(size, receiver.decryptWithAd(ad, packet, 0, plain, 0, packet.length));
                        assertArrayEquals(message, plain);
                        expectedBytes += 2L * size + 16;
                    } finally {
                        if (reference != null) reference.destroy(); if (sender != null) sender.destroy();
                        if (receiver != null) receiver.destroy();
                    }
                }
            }
            assertEquals(expectedBytes, boundary.bytes, "Every complete packet must cross the selected provider boundary");
        } finally { Security.removeProvider(provider.getName()); Noise.setForceFallbacks(false); }
    }

    @Test
    void providerKeyEncodingsCannotMutateFuturePackets() throws Exception {
        Boundary boundary = new Boundary();
        Provider provider = provider("NoiseBoundaryEncoding", boundary);
        Security.insertProviderAt(provider, 1);
        CipherState selected = null, reference = null;
        try {
            byte[] key = data(32), message = data(65), ad = data(17);
            reference = state(true, key); selected = state(false, key);
            assertArrayEquals(encrypt(reference, ad, message), encrypt(selected, ad, message));
            Key receivedKey = boundary.key;
            assertNotNull(receivedKey, "Provider must receive the selected state's Key");
            Arrays.fill(receivedKey.getEncoded(), (byte)0);
            assertArrayEquals(key, receivedKey.getEncoded(), "Returned encoding belongs to its caller");
            assertArrayEquals(encrypt(reference, ad, message), encrypt(selected, ad, message));
            assertEquals(2L * message.length, boundary.bytes);
        } finally {
            if (selected != null) selected.destroy(); if (reference != null) reference.destroy();
            Security.removeProvider(provider.getName()); Noise.setForceFallbacks(false);
        }
    }

    private static CipherState state(boolean portable, byte[] key) throws Exception {
        Noise.setForceFallbacks(portable);
        CipherState state = Noise.createCipher("ChaChaPoly");
        try { state.initializeKey(key, 0); return state; }
        catch (RuntimeException failure) { state.destroy(); throw failure; }
    }
    private static byte[] data(int size) {
        byte[] result = new byte[size];
        for (int i = 0; i < size; i++) result[i] = (byte)(i * 31 + 7);
        return result;
    }
    private static byte[] encrypt(CipherState state, byte[] ad, byte[] message) throws Exception {
        byte[] result = new byte[message.length + 16];
        assertEquals(result.length, state.encryptWithAd(ad, message, 0, result, 0, message.length));
        return result;
    }
    private static void restore(Provider[] providers) {
        for (Provider present : Security.getProviders()) Security.removeProvider(present.getName());
        for (int i = 0; i < providers.length; i++) Security.insertProviderAt(providers[i], i + 1);
    }
    private static Provider provider(String name, Boundary boundary) throws Exception {
        Provider delegate = Cipher.getInstance("ChaCha20-Poly1305").getProvider();
        return new Provider(name, 1.0, "Real JDK packet processing with boundary capture and controlled faults") {{
            putService(new Service(this, "Cipher", "ChaCha20-Poly1305", DelegatingCipher.class.getName(),
                    Collections.emptyList(), Collections.emptyMap()) {
                @Override public Object newInstance(Object parameter) throws NoSuchAlgorithmException {
                    boundary.reject(Fault.CONSTRUCTOR);
                    try { return new DelegatingCipher(Cipher.getInstance("ChaCha20-Poly1305", delegate), boundary); }
                    catch (NoSuchPaddingException failure) { throw new NoSuchAlgorithmException(failure); }
                }
            });
        }};
    }
    private static final class DelegatingCipher extends CipherSpi {
        final Cipher delegate;
        final Boundary boundary;
        DelegatingCipher(Cipher delegate, Boundary boundary) { this.delegate = delegate; this.boundary = boundary; }
        @Override protected void engineSetMode(String mode) { throw new UnsupportedOperationException(mode); }
        @Override protected void engineSetPadding(String padding) { throw new UnsupportedOperationException(padding); }
        @Override protected int engineGetBlockSize() { return delegate.getBlockSize(); }
        @Override protected int engineGetOutputSize(int size) { return delegate.getOutputSize(size); }
        @Override protected byte[] engineGetIV() { return delegate.getIV(); }
        @Override protected AlgorithmParameters engineGetParameters() { return delegate.getParameters(); }
        @Override protected void engineInit(int mode, Key key, SecureRandom random) throws InvalidKeyException {
            boundary.key = key; boundary.reject(Fault.INIT); delegate.init(mode, key, random);
        }
        @Override protected void engineInit(int mode, Key key, AlgorithmParameterSpec spec, SecureRandom random)
                throws InvalidKeyException, InvalidAlgorithmParameterException {
            boundary.key = key; boundary.parameters = spec; boundary.reject(Fault.INIT);
            delegate.init(mode, key, spec, random);
        }
        @Override protected void engineInit(int mode, Key key, AlgorithmParameters spec, SecureRandom random)
                throws InvalidKeyException, InvalidAlgorithmParameterException {
            boundary.key = key; boundary.reject(Fault.INIT); delegate.init(mode, key, spec, random);
        }
        @Override protected byte[] engineUpdate(byte[] input, int offset, int size) {
            boundary.bytes += size; return delegate.update(input, offset, size);
        }
        @Override protected int engineUpdate(byte[] input, int offset, int size, byte[] output, int outOffset)
                throws ShortBufferException { boundary.bytes += size; return delegate.update(input, offset, size, output, outOffset); }
        @Override protected void engineUpdateAAD(byte[] input, int offset, int size) {
            boundary.reject(Fault.AAD); delegate.updateAAD(input, offset, size);
        }
        @Override protected byte[] engineDoFinal(byte[] input, int offset, int size)
                throws IllegalBlockSizeException, BadPaddingException {
            boundary.bytes += size; boundary.reject(Fault.FINAL); return delegate.doFinal(input, offset, size);
        }
        @Override protected int engineDoFinal(byte[] input, int offset, int size, byte[] output, int outOffset)
                throws ShortBufferException, IllegalBlockSizeException, BadPaddingException {
            boundary.bytes += size; boundary.reject(Fault.FINAL); return delegate.doFinal(input, offset, size, output, outOffset);
        }
    }
}
