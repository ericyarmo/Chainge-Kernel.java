package io.chainge.kernel;

import java.nio.charset.StandardCharsets;

/**
 * Protocol constants for the Chainge Kernel.
 */
public final class Constants {
    private Constants() {} // Prevent instantiation

    /** Maximum schema length in bytes. */
    public static final int MAX_SCHEMA_LEN = 256;

    /** Maximum number of refs per receipt. */
    public static final int MAX_REFS = 128;

    /** Maximum payload size in bytes (64 KB). */
    public static final int MAX_PAYLOAD_LEN = 65536;

    /** Ed25519 public key size in bytes. */
    public static final int PUBLIC_KEY_SIZE = 32;

    /** Ed25519 signature size in bytes. */
    public static final int SIGNATURE_SIZE = 64;

    /** Receipt ID size in bytes (SHA-256 output). */
    public static final int RECEIPT_ID_SIZE = 32;

    /** Domain separation prefix for signing. */
    public static final byte[] SIGN_DOMAIN = "chainge/receipt-sig/v1".getBytes(StandardCharsets.US_ASCII);

    /** Domain separation prefix for receipt ID computation. */
    public static final byte[] ID_DOMAIN = "chainge/receipt-id/v1".getBytes(StandardCharsets.US_ASCII);
}
