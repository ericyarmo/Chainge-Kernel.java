package io.chainge.kernel;

import org.bouncycastle.crypto.params.Ed25519PublicKeyParameters;
import org.bouncycastle.crypto.signers.Ed25519Signer;

import java.util.Arrays;

/**
 * 32-byte Ed25519 public key.
 */
public final class Author {
    private final byte[] bytes;
    private final Ed25519PublicKeyParameters publicKey;

    private Author(byte[] bytes) {
        if (bytes.length != Constants.PUBLIC_KEY_SIZE) {
            throw new IllegalArgumentException(
                "Author must be " + Constants.PUBLIC_KEY_SIZE + " bytes, got " + bytes.length);
        }
        this.bytes = bytes.clone();
        try {
            this.publicKey = new Ed25519PublicKeyParameters(this.bytes, 0);
        } catch (Exception e) {
            throw new InvalidPublicKeyException();
        }
    }

    /**
     * Create from bytes.
     *
     * @param bytes 32-byte public key
     * @return Author instance
     */
    public static Author fromBytes(byte[] bytes) {
        return new Author(bytes);
    }

    /**
     * Create from hex string.
     *
     * @param hex 64-character hex string
     * @return Author instance
     */
    public static Author fromHex(String hex) {
        return new Author(Crypto.hexToBytes(hex));
    }

    /**
     * Get raw bytes (copy).
     *
     * @return Copy of internal bytes
     */
    public byte[] toBytes() {
        return bytes.clone();
    }

    /**
     * Get hex string representation.
     *
     * @return Lowercase hex string
     */
    public String getHex() {
        return Crypto.toHex(bytes);
    }

    /**
     * Verify a signature over a message.
     *
     * @param message   The message bytes
     * @param signature The signature bytes
     * @throws InvalidSignatureException If verification fails
     */
    public void verify(byte[] message, byte[] signature) {
        if (signature.length != Constants.SIGNATURE_SIZE) {
            throw new InvalidSignatureException();
        }

        Ed25519Signer verifier = new Ed25519Signer();
        verifier.init(false, publicKey);
        verifier.update(message, 0, message.length);

        if (!verifier.verifySignature(signature)) {
            throw new InvalidSignatureException();
        }
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (o == null || getClass() != o.getClass()) return false;
        Author author = (Author) o;
        return Arrays.equals(bytes, author.bytes);
    }

    @Override
    public int hashCode() {
        return Arrays.hashCode(bytes);
    }

    @Override
    public String toString() {
        return "Author(" + getHex().substring(0, 16) + "...)";
    }
}
