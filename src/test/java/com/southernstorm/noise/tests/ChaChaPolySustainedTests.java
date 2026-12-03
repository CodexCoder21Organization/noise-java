package com.southernstorm.noise.tests;

import com.southernstorm.noise.protocol.CipherState;
import com.southernstorm.noise.protocol.Noise;
import org.junit.jupiter.api.Test;
import javax.crypto.*;
import java.security.*;
import java.security.spec.AlgorithmParameterSpec;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicLong;
import static org.junit.jupiter.api.Assertions.*;

public class ChaChaPolySustainedTests {
    @Test
    void independentStatesPreservePacketsAndClearOwnedKeysAcrossRepeatedLifecycles() throws Exception {
        // Four workers bound live packet buffers; each worker owns all states it uses.
        final int workers = 4, cycles = 8, packets = 64;
        Provider delegate = Cipher.getInstance("ChaCha20-Poly1305").getProvider();
        AtomicLong bytes = new AtomicLong();
        Queue<Key> receivedKeys = new ConcurrentLinkedQueue<>();
        Provider recording = provider(delegate, bytes, receivedKeys);
        List<CipherState> references = new ArrayList<>();
        List<Future<Long>> results = new ArrayList<>();
        ExecutorService executor = Executors.newFixedThreadPool(workers);
        CountDownLatch start = new CountDownLatch(1);
        Throwable pendingFailure = null;
        try {
            Noise.setForceFallbacks(true);
            for (int worker = 0; worker < workers; worker++) references.add(Noise.createCipher("ChaChaPoly"));
            Security.insertProviderAt(recording, 1);
            Noise.setForceFallbacks(false);
            for (int worker = 0; worker < workers; worker++) {
                final int workerId = worker;
                final CipherState reference = references.get(worker);
                results.add(executor.submit(() -> {
                    CipherState sender = null, receiver = null;
                    try {
                        start.await();
                        sender = Noise.createCipher("ChaChaPoly"); receiver = Noise.createCipher("ChaChaPoly");
                        MessageDigest expectedDigest = MessageDigest.getInstance("SHA-256");
                        MessageDigest actualDigest = MessageDigest.getInstance("SHA-256");
                        long expectedBytes = 0;
                        for (int cycle = 0; cycle < cycles; cycle++) {
                            // Packets within a cycle deliberately share one advancing nonce stream.
                            byte[] key = data(32, workerId * cycles + cycle + 1);
                            sender.initializeKey(key, 0); receiver.initializeKey(key, 0); reference.initializeKey(key, 0);
                            Arrays.fill(key, (byte)0);
                            for (int packet = 0; packet < packets; packet++) {
                                if (Thread.currentThread().isInterrupted()) throw new InterruptedException("Packet worker was cancelled");
                                int size = new int[] {0, 1, 65, 4097}[packet % 4];
                                byte[] message = data(size, packet + cycle * packets + workerId);
                                byte[] ad = data(packet % 66, workerId + cycle);
                                byte[] expected = encrypt(reference, ad, message), actual = encrypt(sender, ad, message);
                                assertArrayEquals(expected, actual);
                                expectedDigest.update(expected); actualDigest.update(actual);
                                byte[] plaintext = new byte[size];
                                assertEquals(size, receiver.decryptWithAd(ad, actual, 0, plaintext, 0, actual.length));
                                assertArrayEquals(message, plaintext);
                                expectedBytes += message.length + actual.length;
                            }
                            CipherState forkSender = null, forkReceiver = null, forkReference = null;
                            try {
                                byte[] forkKey = data(32, workerId * cycles + cycle + 101);
                                forkSender = sender.fork(forkKey, 0); forkReceiver = receiver.fork(forkKey, 0);
                                forkReference = reference.fork(forkKey, 0);
                                Arrays.fill(forkKey, (byte)0);
                                byte[] message = data(65, workerId + cycle), ad = data(17, cycle);
                                byte[] expected = encrypt(forkReference, ad, message), actual = encrypt(forkSender, ad, message);
                                assertArrayEquals(expected, actual);
                                expectedDigest.update(expected); actualDigest.update(actual);
                                byte[] plaintext = new byte[message.length];
                                assertEquals(message.length, forkReceiver.decryptWithAd(ad, actual, 0, plaintext, 0, actual.length));
                                assertArrayEquals(message, plaintext);
                                expectedBytes += message.length + actual.length;
                            } finally {
                                if (forkSender != null) forkSender.destroy(); if (forkReceiver != null) forkReceiver.destroy();
                                if (forkReference != null) forkReference.destroy();
                            }
                        }
                        assertArrayEquals(expectedDigest.digest(), actualDigest.digest(), "Every worker's full wire stream must match");
                        return expectedBytes;
                    } finally {
                        if (sender != null) sender.destroy(); if (receiver != null) receiver.destroy();
                        reference.destroy();
                    }
                }));
            }
            start.countDown();
            long expectedBytes = 0;
            Throwable workerFailure = null;
            for (Future<Long> result : results) {
                try { expectedBytes += result.get(); }
                catch (ExecutionException failure) {
                    if (workerFailure == null) workerFailure = failure.getCause();
                    else workerFailure.addSuppressed(failure.getCause());
                }
            }
            if (workerFailure != null) throw new AssertionError("Independent packet worker failed", workerFailure);
            assertEquals(expectedBytes, bytes.get(), "Every encryption and decryption reaches the selected provider exactly once");
            assertEquals(workers * cycles * (packets + 1) * 2, receivedKeys.size(),
                    "The provider must receive each packet key in both directions");
            for (Key key : receivedKeys) assertArrayEquals(new byte[32], key.getEncoded(),
                    "Rekey and destroy must clear every supplied library-owned Key, including fork keys");
        } catch (Exception | Error failure) {
            pendingFailure = failure;
        } finally {
            try {
                start.countDown();
                for (Future<Long> result : results) result.cancel(true);
                executor.shutdownNow();
                // Bound cleanup if a worker fails; this is not a throughput or latency assertion.
                assertTrue(executor.awaitTermination(30, TimeUnit.SECONDS), "Packet workers must terminate during cleanup");
            } catch (Exception | Error failure) {
                pendingFailure = retainFailure(pendingFailure, failure);
            } finally {
                try {
                    for (CipherState reference : references) reference.destroy();
                } catch (Exception | Error failure) {
                    pendingFailure = retainFailure(pendingFailure, failure);
                } finally {
                    try {
                        Security.removeProvider(recording.getName());
                    } catch (Exception | Error failure) {
                        pendingFailure = retainFailure(pendingFailure, failure);
                    } finally {
                        Noise.setForceFallbacks(false);
                    }
                }
            }
        }
        if (pendingFailure instanceof Exception) throw (Exception)pendingFailure;
        if (pendingFailure instanceof Error) throw (Error)pendingFailure;
    }

    private static Throwable retainFailure(Throwable original, Throwable cleanup) {
        if (original == null) return cleanup;
        original.addSuppressed(cleanup);
        return original;
    }

    private static byte[] data(int length, int seed) {
        byte[] result = new byte[length];
        for (int index = 0; index < length; index++) result[index] = (byte)(seed + index * 31);
        return result;
    }
    private static byte[] encrypt(CipherState state, byte[] ad, byte[] message) throws Exception {
        byte[] result = new byte[message.length + 16];
        assertEquals(result.length, state.encryptWithAd(ad, message, 0, result, 0, message.length));
        return result;
    }
    private static Provider provider(Provider delegate, AtomicLong bytes, Queue<Key> keys) {
        return new Provider("NoiseSustainedPackets", 1.0, "Real JDK packets with concurrent boundary observation") {{
            putService(new Service(this, "Cipher", "ChaCha20-Poly1305", CountingCipher.class.getName(),
                    Collections.emptyList(), Collections.emptyMap()) {
                @Override public Object newInstance(Object parameter) throws NoSuchAlgorithmException {
                    try { return new CountingCipher(Cipher.getInstance("ChaCha20-Poly1305", delegate), bytes, keys); }
                    catch (NoSuchPaddingException failure) { throw new NoSuchAlgorithmException(failure); }
                }
            });
        }};
    }
    private static final class CountingCipher extends CipherSpi {
        private final Cipher delegate;
        private final AtomicLong bytes;
        private final Queue<Key> keys;
        CountingCipher(Cipher delegate, AtomicLong bytes, Queue<Key> keys) { this.delegate = delegate; this.bytes = bytes; this.keys = keys; }
        @Override protected void engineSetMode(String mode) { throw new UnsupportedOperationException(mode); }
        @Override protected void engineSetPadding(String padding) { throw new UnsupportedOperationException(padding); }
        @Override protected int engineGetBlockSize() { return delegate.getBlockSize(); }
        @Override protected int engineGetOutputSize(int size) { return delegate.getOutputSize(size); }
        @Override protected byte[] engineGetIV() { return delegate.getIV(); }
        @Override protected AlgorithmParameters engineGetParameters() { return delegate.getParameters(); }
        @Override protected void engineInit(int mode, Key key, SecureRandom random) throws InvalidKeyException {
            keys.add(key); delegate.init(mode, key, random);
        }
        @Override protected void engineInit(int mode, Key key, AlgorithmParameterSpec parameters, SecureRandom random)
                throws InvalidKeyException, InvalidAlgorithmParameterException { keys.add(key); delegate.init(mode, key, parameters, random); }
        @Override protected void engineInit(int mode, Key key, AlgorithmParameters parameters, SecureRandom random)
                throws InvalidKeyException, InvalidAlgorithmParameterException { keys.add(key); delegate.init(mode, key, parameters, random); }
        @Override protected byte[] engineUpdate(byte[] input, int offset, int size) {
            bytes.addAndGet(size); return delegate.update(input, offset, size);
        }
        @Override protected int engineUpdate(byte[] input, int offset, int size, byte[] output, int outOffset)
                throws ShortBufferException { bytes.addAndGet(size); return delegate.update(input, offset, size, output, outOffset); }
        @Override protected void engineUpdateAAD(byte[] input, int offset, int size) { delegate.updateAAD(input, offset, size); }
        @Override protected byte[] engineDoFinal(byte[] input, int offset, int size)
                throws IllegalBlockSizeException, BadPaddingException { bytes.addAndGet(size); return delegate.doFinal(input, offset, size); }
        @Override protected int engineDoFinal(byte[] input, int offset, int size, byte[] output, int outOffset)
                throws ShortBufferException, IllegalBlockSizeException, BadPaddingException {
            bytes.addAndGet(size); return delegate.doFinal(input, offset, size, output, outOffset);
        }
    }
}
