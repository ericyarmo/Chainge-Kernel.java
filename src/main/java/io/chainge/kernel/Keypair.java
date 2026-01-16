package io.chainge.kernel;

import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters;
import org.bouncycastle.crypto.params.Ed25519PublicKeyParameters;
import org.bouncycastle.crypto.signers.Ed25519Signer;

import java.security.SecureRandom;

/**
 * Ed25519 keypair for signing receipts.
 * <p>
 * Uses BouncyCastle which produces deterministic signatures
 * compatible with ed25519-dalek (Rust) and other implementations.
 */
public final class Keypair {
    private final Ed25519PrivateKeyParameters privateKey;
    private final Author author;

    private Keypair(Ed25519PrivateKeyParameters privateKey, Author author) {
        this.privateKey = privateKey;
        this.author = author;
    }

    /**
     * Generate a new random keypair.
     *
     * @return New Keypair instance
     */
    public static Keypair generate() {
        SecureRandom random = new SecureRandom();
        byte[] seed = new byte[32];
        random.nextBytes(seed);
        return fromSeed(seed);
    }

    /**
     * Create from a 32-byte seed.
     * <p>
     * This matches ed25519-dalek's SigningKey::from_bytes behavior.
     *
     * @param seed 32-byte seed
     * @return Keypair instance
     */
    public static Keypair fromSeed(byte[] seed) {
        if (seed.length != 32) {
            throw new IllegalArgumentException("Seed must be 32 bytes");
        }
        Ed25519PrivateKeyParameters privateKey = new Ed25519PrivateKeyParameters(seed, 0);
        Ed25519PublicKeyParameters publicKey = privateKey.generatePublicKey();
        Author author = Author.fromBytes(publicKey.getEncoded());
        return new Keypair(privateKey, author);
    }

    /**
     * Get the public key (author).
     *
     * @return Author instance
     */
    public Author getAuthor() {
        return author;
    }

    /**
     * Sign a message using Ed25519.
     * <p>
     * Produces deterministic signatures matching RFC 8032.
     *
     * @param message The message to sign
     * @return Signature instance
     */
    public Signature sign(byte[] message) {
        Ed25519Signer signer = new Ed25519Signer();
        signer.init(true, privateKey);
        signer.update(message, 0, message.length);
        byte[] signatureBytes = signer.generateSignature();
        return Signature.fromBytes(signatureBytes);
    }
}
