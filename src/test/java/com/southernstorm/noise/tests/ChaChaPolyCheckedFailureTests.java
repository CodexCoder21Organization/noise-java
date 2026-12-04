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

public class ChaChaPolyCheckedFailureTests {
    private enum Fault { NONE, KEY, PARAMETERS, BLOCK, BUFFER }
    private static final class Boundary {
        Fault fault = Fault.NONE;
        final InvalidKeyException keyError = new InvalidKeyException("Owned provider rejected the packet key");
        final InvalidAlgorithmParameterException parameterError = new InvalidAlgorithmParameterException("Owned provider rejected the packet parameters");
        final IllegalBlockSizeException blockError = new IllegalBlockSizeException("Owned provider rejected the packet block size");
        final ShortBufferException bufferError = new ShortBufferException("Owned provider rejected the packet output buffer");
        final List<byte[]> nonces = new ArrayList<>();
        long bytes;
    }

    @Test
    void checkedInitErrorsRemainVisibleAndConsumeOneNonce() throws Exception {
        checkFailures(new Fault[] {Fault.KEY, Fault.PARAMETERS});
    }

    @Test
    void checkedFinalErrorsRemainVisibleAndConsumeOneNonce() throws Exception {
        checkFailures(new Fault[] {Fault.BLOCK, Fault.BUFFER});
    }

    private static void checkFailures(Fault[] faults) throws Exception {
        // Each recovery packet observes the immediately preceding failed attempt on the same state.
        for (Fault fault : faults) {
            for (boolean decrypt : new boolean[] {false, true}) {
                Boundary boundary = new Boundary();
                Provider provider = provider(boundary);
                CipherState reference = null, selected = null;
                try {
                    byte[] key = new byte[32], message = new byte[65], ad = new byte[17];
                    for (int i = 0; i < key.length; i++) key[i] = (byte)(i + 1);
                    for (int i = 0; i < message.length; i++) message[i] = (byte)(i * 17 + 3);
                    Noise.setForceFallbacks(true);
                    reference = Noise.createCipher("ChaChaPoly"); reference.initializeKey(key, 0);
                    byte[] first = encrypt(reference, ad, message), second = encrypt(reference, ad, message);
                    Security.insertProviderAt(provider, 1);
                    Noise.setForceFallbacks(false);
                    selected = Noise.createCipher("ChaChaPoly"); selected.initializeKey(key, 0);
                    boundary.fault = fault;
                    CipherState active = selected;
                    Exception actual = assertThrows(Exception.class, () -> {
                        if (decrypt) active.decryptWithAd(ad, first, 0, new byte[65], 0, first.length);
                        else active.encryptWithAd(ad, message, 0, new byte[81], 0, message.length);
                    });
                    if (fault == Fault.BUFFER) {
                        assertSame(boundary.bufferError, actual);
                        assertEquals("Owned provider rejected the packet output buffer", actual.getMessage());
                    }
                    else {
                        assertEquals(IllegalStateException.class, actual.getClass());
                        assertEquals("The selected ChaCha20-Poly1305 provider could not " +
                                (decrypt ? "decrypt" : "encrypt") + " the packet", actual.getMessage());
                        assertSame(fault == Fault.KEY ? boundary.keyError :
                                fault == Fault.PARAMETERS ? boundary.parameterError : boundary.blockError, actual.getCause());
                    }
                    assertEquals(1, boundary.nonces.size());
                    assertArrayEquals(new byte[12], boundary.nonces.get(0));
                    boundary.fault = Fault.NONE;
                    if (decrypt) {
                        byte[] plain = new byte[65];
                        assertEquals(65, active.decryptWithAd(ad, second, 0, plain, 0, second.length));
                        assertArrayEquals(message, plain);
                    } else assertArrayEquals(second, encrypt(active, ad, message));
                    assertEquals(2, boundary.nonces.size());
                    byte[] nonceOne = new byte[12]; nonceOne[4] = 1;
                    assertArrayEquals(nonceOne, boundary.nonces.get(1));
                    int packetBytes = decrypt ? 81 : 65;
                    assertEquals((fault == Fault.BLOCK || fault == Fault.BUFFER ? 2L : 1L) * packetBytes,
                            boundary.bytes, "Every attempted final operation reaches the provider once, without replay");
                } finally {
                    if (selected != null) selected.destroy(); if (reference != null) reference.destroy();
                    Security.removeProvider(provider.getName()); Noise.setForceFallbacks(false);
                }
            }
        }
    }

    private static byte[] encrypt(CipherState state, byte[] ad, byte[] message) throws Exception {
        byte[] output = new byte[message.length + 16];
        assertEquals(output.length, state.encryptWithAd(ad, message, 0, output, 0, message.length));
        return output;
    }

    private static Provider provider(Boundary boundary) throws Exception {
        Provider delegate = Cipher.getInstance("ChaCha20-Poly1305").getProvider();
        return new Provider("NoiseCheckedFailure", 1.0, "Real JDK packets with controlled checked failures") {{
            putService(new Service(this, "Cipher", "ChaCha20-Poly1305", CheckedCipher.class.getName(),
                    Collections.emptyList(), Collections.emptyMap()) {
                @Override public Object newInstance(Object parameter) throws NoSuchAlgorithmException {
                    try { return new CheckedCipher(Cipher.getInstance("ChaCha20-Poly1305", delegate), boundary); }
                    catch (NoSuchPaddingException failure) { throw new NoSuchAlgorithmException(failure); }
                }
            });
        }};
    }

    private static final class CheckedCipher extends CipherSpi {
        private final Cipher delegate;
        private final Boundary boundary;
        CheckedCipher(Cipher delegate, Boundary boundary) { this.delegate = delegate; this.boundary = boundary; }
        @Override protected void engineSetMode(String mode) { throw new UnsupportedOperationException(mode); }
        @Override protected void engineSetPadding(String padding) { throw new UnsupportedOperationException(padding); }
        @Override protected int engineGetBlockSize() { return delegate.getBlockSize(); }
        @Override protected int engineGetOutputSize(int size) { return delegate.getOutputSize(size); }
        @Override protected byte[] engineGetIV() { return delegate.getIV(); }
        @Override protected AlgorithmParameters engineGetParameters() { return delegate.getParameters(); }
        @Override protected void engineInit(int mode, Key key, SecureRandom random) throws InvalidKeyException {
            if (boundary.fault == Fault.KEY) throw boundary.keyError;
            delegate.init(mode, key, random);
        }
        @Override protected void engineInit(int mode, Key key, AlgorithmParameterSpec parameters, SecureRandom random)
                throws InvalidKeyException, InvalidAlgorithmParameterException {
            boundary.nonces.add(((IvParameterSpec)parameters).getIV());
            if (boundary.fault == Fault.KEY) throw boundary.keyError;
            if (boundary.fault == Fault.PARAMETERS) throw boundary.parameterError;
            delegate.init(mode, key, parameters, random);
        }
        @Override protected void engineInit(int mode, Key key, AlgorithmParameters parameters, SecureRandom random)
                throws InvalidKeyException, InvalidAlgorithmParameterException { delegate.init(mode, key, parameters, random); }
        @Override protected byte[] engineUpdate(byte[] input, int offset, int size) {
            boundary.bytes += size; return delegate.update(input, offset, size);
        }
        @Override protected int engineUpdate(byte[] input, int offset, int size, byte[] output, int outOffset)
                throws ShortBufferException { boundary.bytes += size; return delegate.update(input, offset, size, output, outOffset); }
        @Override protected void engineUpdateAAD(byte[] input, int offset, int size) { delegate.updateAAD(input, offset, size); }
        @Override protected byte[] engineDoFinal(byte[] input, int offset, int size)
                throws IllegalBlockSizeException, BadPaddingException {
            boundary.bytes += size;
            if (boundary.fault == Fault.BLOCK) throw boundary.blockError;
            return delegate.doFinal(input, offset, size);
        }
        @Override protected int engineDoFinal(byte[] input, int offset, int size, byte[] output, int outOffset)
                throws ShortBufferException, IllegalBlockSizeException, BadPaddingException {
            boundary.bytes += size;
            if (boundary.fault == Fault.BLOCK) throw boundary.blockError;
            if (boundary.fault == Fault.BUFFER) throw boundary.bufferError;
            return delegate.doFinal(input, offset, size, output, outOffset);
        }
    }
}
