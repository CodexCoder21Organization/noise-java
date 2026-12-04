# CodexCoder21 Noise-Java fork

This temporary fork starts from [Noise-Java 22.1.0](https://github.com/Consensys-inc-archive/noise-java/tree/22.1.0).
That repository is archived. The fork keeps the existing Noise packet format and public Java API,
and uses the system ChaCha20-Poly1305 provider when it is available. Older runtimes keep the
portable implementation. `Noise.setForceFallbacks(true)` still explicitly selects portable algorithms.
A provider failure while processing a packet is reported to the caller.

The next fork coordinate is below. It is not published yet; these dependency examples apply after
publication and do not replace the original `tech.pegasys:noise-java:22.1.0` artifact.

```gradle
repositories { maven { url 'https://kotlin.directory/' } }
dependencies { implementation 'community.kotlin.noise:noise-java:22.1.0-codexcoder21-1' }
```

Use only one Noise-Java artifact in a dependency graph: the fork retains the original Java packages.
Consumers replacing the original artifact must remove its old dependency, including transitive declarations.

Build and run all tests with JDK 17:

```sh
./gradlew --no-daemon test
./gradlew --no-daemon jar
./gradlew --no-daemon generatePomFileForMavenJavaPublication
```

The last command prepares the fork's POM under `build/publications/mavenJava/`.
This checkout has no external Gradle publishing destination. Release the JAR and POM to
`kotlin.directory` only after the source change has merged, using a new version.

The Java classes retain Java 8 bytecode compatibility. The provider-specific tests use JDK 17's
standard ChaCha20-Poly1305 provider. The test task includes both the original JUnit 4 vectors and
new JUnit 5 scenarios, with a 128 MiB test heap.

Programmatic use:

```java
import com.southernstorm.noise.protocol.CipherState;
import com.southernstorm.noise.protocol.Noise;

CipherState sender = Noise.createCipher("ChaChaPoly");
CipherState receiver = Noise.createCipher("ChaChaPoly");
try {
    // A real Noise handshake supplies an agreed key and separate state for each direction.
    byte[] key = new byte[32];
    sender.initializeKey(key, 0);
    receiver.initializeKey(key, 0);
    byte[] message = new byte[] {1, 2, 3};
    byte[] packet = new byte[message.length + sender.getMACLength()];
    int written = sender.encryptWithAd(null, message, 0, packet, 0, message.length);
    byte[] received = new byte[message.length];
    receiver.decryptWithAd(null, packet, 0, received, 0, written);
} finally {
    sender.destroy();
    receiver.destroy();
}
```

Noise-Java Library
==================

Noise-Java is a plain Java implementation of the
[Noise Protocol](http://noiseprotocol.org), intended as a
reference implementation.  The code is distributed under the
terms of the MIT license.

This library is written in plain Java, making use of the Java Cryptography
Extension (JCE) to provide cryptographic primitives and infrastructure.
When a primitive is not supported by the platform's JDK, Noise-Java provides
a fallback implementation in plain Java.

The following algorithms are commonly available in standard JDK's and
Noise-Java will try to use them if present:

 * SHA-256
 * SHA-512
 * AES/CTR/NoPadding
 * ChaCha20-Poly1305

Some JDK installations restrict the use of 256-bit AES keys.  You may need to
install the "Unlimited Strength Policy Files" for your JDK to get around this
restriction.  Alternatively, the plain Java fallback implementation of AESGCM
in Noise-Java does not have any such restrictions.

If you have better implementations of the cryptographic primitives
available, you can modify the createDH(), createCipher(), and
createHash() functions in the "Noise" class to integrate your versions.

The [package documentation](http://rweather.github.com/noise-java/index.html)
contains more information on the classes in the Noise-Java library.

For more information on this library, to report bugs, to contribute,
or to suggest improvements, please contact the author Rhys Weatherley via
[email](mailto:rhys.weatherley@gmail.com).
