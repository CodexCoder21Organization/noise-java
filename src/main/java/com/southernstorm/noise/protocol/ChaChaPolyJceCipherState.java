package com.southernstorm.noise.protocol;

import javax.crypto.BadPaddingException;
import javax.crypto.Cipher;
import javax.crypto.NoSuchPaddingException;
import javax.crypto.ShortBufferException;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.SecretKey;
import java.security.GeneralSecurityException;
import java.security.NoSuchAlgorithmException;
import java.security.Provider;
import java.util.Arrays;

/** Uses a selected JCA provider for complete ChaChaPoly packets. */
final class ChaChaPolyJceCipherState implements CipherState {
    private static final String TRANSFORMATION = "ChaCha20-Poly1305";
    private static final class NativeProviderHolder {
        private static final Provider INSTANCE = org.conscrypt.Conscrypt.isAvailable()
                ? org.conscrypt.Conscrypt.newProvider() : null;
    }
    private final Provider provider;
    private Cipher cipher;
    private byte[] key;
    private PacketKey keySpec;
    private long nonce;

    ChaChaPolyJceCipherState() throws NoSuchAlgorithmException {
        try {
            cipher = createCipher(null);
        } catch (NoSuchAlgorithmException unavailable) {
            if (unavailable.getCause() != null) throw unavailable;
            Provider nativeProvider = NativeProviderHolder.INSTANCE;
            if (nativeProvider == null) throw unavailable;
            cipher = createCipher(nativeProvider);
        }
        // Preserve an explicitly preferred provider while accelerating the OpenJDK default.
        if ("SunJCE".equals(cipher.getProvider().getName())) {
            Provider nativeProvider = NativeProviderHolder.INSTANCE;
            if (nativeProvider != null) cipher = createCipher(nativeProvider);
        }
        provider = cipher.getProvider();
    }

    private ChaChaPolyJceCipherState(Provider provider) throws NoSuchAlgorithmException {
        this.provider = provider;
        cipher = createCipher(provider);
    }

    private static Cipher createCipher(Provider provider) throws NoSuchAlgorithmException {
        try {
            return provider == null ? Cipher.getInstance(TRANSFORMATION) : Cipher.getInstance(TRANSFORMATION, provider);
        } catch (NoSuchPaddingException unavailable) {
            throw new NoSuchAlgorithmException("The provider does not support " + TRANSFORMATION, unavailable);
        }
    }

    @Override public String getCipherName() { return "ChaChaPoly"; }
    @Override public int getKeyLength() { return 32; }
    @Override public int getMACLength() { return hasKey() ? 16 : 0; }
    @Override public boolean hasKey() { return key != null; }

    @Override public void initializeKey(byte[] input, int offset) {
        if (offset < 0 || offset > input.length || input.length - offset < 32)
            throw new IllegalArgumentException("A ChaChaPoly key needs 32 bytes at offset " + offset +
                    ", but the key buffer contains " + input.length + " bytes");
        if (key != null) Arrays.fill(key, (byte)0);
        key = Arrays.copyOfRange(input, offset, offset + 32);
        keySpec = new PacketKey(key);
        nonce = 0;
        try {
            // A new key starts a fresh provider state, including when the caller reinstalls the same key.
            cipher = createCipher(provider);
        } catch (NoSuchAlgorithmException failure) {
            throw new IllegalStateException("The selected ChaCha20-Poly1305 provider is no longer available", failure);
        }
    }

    private void initializePacket(int mode, byte[] ad) throws GeneralSecurityException {
        if (nonce == -1L) throw new IllegalStateException("Nonce has wrapped around");
        long value = nonce++;
        byte[] iv = new byte[12];
        for (int index = 0; index < 8; index++) iv[index + 4] = (byte)(value >>> (index * 8));
        cipher.init(mode, keySpec, new IvParameterSpec(iv));
        if (ad != null) cipher.updateAAD(ad);
    }

    @Override public int encryptWithAd(byte[] ad, byte[] plaintext, int plaintextOffset,
            byte[] ciphertext, int ciphertextOffset, int length) throws ShortBufferException {
        if (length < 0 || plaintextOffset < 0 || plaintextOffset > plaintext.length ||
                length > plaintext.length - plaintextOffset || ciphertextOffset < 0 || ciphertextOffset > ciphertext.length)
            throw new IllegalArgumentException("The ChaChaPoly input or output range is outside its buffer");
        int macLength = getMACLength();
        int space = ciphertext.length - ciphertextOffset;
        if (space < macLength || length > space - macLength)
            throw new ShortBufferException("ChaChaPoly output needs " + ((long)length + macLength) +
                    " bytes, but only " + space + " bytes are available");
        if (!hasKey()) {
            System.arraycopy(plaintext, plaintextOffset, ciphertext, ciphertextOffset, length);
            return length;
        }
        try {
            initializePacket(Cipher.ENCRYPT_MODE, ad);
            return cipher.doFinal(plaintext, plaintextOffset, length, ciphertext, ciphertextOffset);
        } catch (ShortBufferException failure) {
            throw failure;
        } catch (GeneralSecurityException failure) {
            throw new IllegalStateException("The selected ChaCha20-Poly1305 provider could not encrypt the packet", failure);
        }
    }

    @Override public int decryptWithAd(byte[] ad, byte[] ciphertext, int ciphertextOffset,
            byte[] plaintext, int plaintextOffset, int length) throws ShortBufferException, BadPaddingException {
        if (ciphertextOffset < 0 || ciphertextOffset > ciphertext.length)
            throw new IllegalArgumentException("The ChaChaPoly ciphertext offset is outside its buffer");
        if (length > ciphertext.length - ciphertextOffset)
            throw new ShortBufferException("The ChaChaPoly ciphertext range exceeds the input buffer");
        if (length < 0 || plaintextOffset < 0 || plaintextOffset > plaintext.length)
            throw new IllegalArgumentException("The ChaChaPoly input or output range is outside its buffer");
        int macLength = getMACLength();
        if (length < macLength) Noise.throwBadTagException();
        int resultLength = length - macLength;
        if (resultLength > plaintext.length - plaintextOffset)
            throw new ShortBufferException("ChaChaPoly output needs " + resultLength + " bytes, but only " +
                    (plaintext.length - plaintextOffset) + " bytes are available");
        if (!hasKey()) {
            System.arraycopy(ciphertext, ciphertextOffset, plaintext, plaintextOffset, length);
            return length;
        }
        // Providers may write output before rejecting a packet. Publish only a successful result.
        byte[] decoded = new byte[resultLength];
        try {
            initializePacket(Cipher.DECRYPT_MODE, ad);
            int decodedLength = cipher.doFinal(ciphertext, ciphertextOffset, length, decoded, 0);
            System.arraycopy(decoded, 0, plaintext, plaintextOffset, decodedLength);
            return decodedLength;
        } catch (ShortBufferException | BadPaddingException failure) {
            throw failure;
        } catch (GeneralSecurityException failure) {
            throw new IllegalStateException("The selected ChaCha20-Poly1305 provider could not decrypt the packet", failure);
        } finally {
            Arrays.fill(decoded, (byte)0);
        }
    }

    @Override public CipherState fork(byte[] key, int offset) {
        try {
            CipherState copy = new ChaChaPolyJceCipherState(provider);
            copy.initializeKey(key, offset);
            return copy;
        } catch (NoSuchAlgorithmException failure) {
            throw new IllegalStateException("The selected ChaCha20-Poly1305 provider is no longer available", failure);
        }
    }

    @Override public void setNonce(long nonce) { this.nonce = nonce; }

    @Override public void destroy() {
        if (key != null) Arrays.fill(key, (byte)0);
        key = null;
        keySpec = null;
        cipher = null;
        nonce = 0;
    }

    /** Shares the adapter-owned bytes, so rekey and destroy clear the supplied Key too. */
    private static final class PacketKey implements SecretKey {
        private static final long serialVersionUID = 1L;
        private final byte[] bytes;
        PacketKey(byte[] bytes) { this.bytes = bytes; }
        @Override public String getAlgorithm() { return "ChaCha20"; }
        @Override public String getFormat() { return "RAW"; }
        @Override public byte[] getEncoded() { return bytes.clone(); }
        @Override public void destroy() { Arrays.fill(bytes, (byte)0); }
    }
}
