package io.chainge.kernel;

import java.util.Arrays;

/**
 * 64-byte Ed25519 signature.
 */
public final class Signature {
    private final byte[] bytes;

    private Signature(byte[] bytes) {
        if (bytes.length != Constants.SIGNATURE_SIZE) {
            throw new IllegalArgumentException(
                "Signature must be " + Constants.SIGNATURE_SIZE + " bytes, got " + bytes.length);
        }
        this.bytes = bytes.clone();
    }

    /**
     * Create from bytes.
     *
     * @param bytes 64-byte signature
     * @return Signature instance
     */
    public static Signature fromBytes(byte[] bytes) {
        return new Signature(bytes);
    }

    /**
     * Create from hex string.
     *
     * @param hex 128-character hex string
     * @return Signature instance
     */
    public static Signature fromHex(String hex) {
        return new Signature(Crypto.hexToBytes(hex));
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

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (o == null || getClass() != o.getClass()) return false;
        Signature signature = (Signature) o;
        return Arrays.equals(bytes, signature.bytes);
    }

    @Override
    public int hashCode() {
        return Arrays.hashCode(bytes);
    }

    @Override
    public String toString() {
        return "Signature(" + getHex().substring(0, 16) + "...)";
    }
}
