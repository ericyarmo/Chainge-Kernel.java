package io.chainge.kernel;

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;

/**
 * Cryptographic utility functions.
 */
public final class Crypto {
    private Crypto() {} // Prevent instantiation

    /**
     * Compute SHA-256 hash.
     *
     * @param data The data to hash
     * @return 32-byte SHA-256 hash
     */
    public static byte[] sha256(byte[] data) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            return digest.digest(data);
        } catch (NoSuchAlgorithmException e) {
            throw new RuntimeException("SHA-256 not available", e);
        }
    }

    /**
     * Convert bytes to hex string.
     *
     * @param bytes The bytes to convert
     * @return Lowercase hex string
     */
    public static String toHex(byte[] bytes) {
        StringBuilder sb = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) {
            sb.append(String.format("%02x", b & 0xFF));
        }
        return sb.toString();
    }

    /**
     * Convert hex string to bytes.
     *
     * @param hex The hex string to convert
     * @return Byte array
     * @throws IllegalArgumentException If hex string is invalid
     */
    public static byte[] hexToBytes(String hex) {
        if (hex.length() % 2 != 0) {
            throw new IllegalArgumentException("Invalid hex string length");
        }
        byte[] result = new byte[hex.length() / 2];
        for (int i = 0; i < result.length; i++) {
            result[i] = (byte) Integer.parseInt(hex.substring(i * 2, i * 2 + 2), 16);
        }
        return result;
    }

    /**
     * Compute receipt ID with domain separation.
     *
     * @param receiptBytes The canonical receipt bytes
     * @return Receipt ID
     */
    public static ReceiptId computeReceiptId(byte[] receiptBytes) {
        byte[] toHash = new byte[Constants.ID_DOMAIN.length + receiptBytes.length];
        System.arraycopy(Constants.ID_DOMAIN, 0, toHash, 0, Constants.ID_DOMAIN.length);
        System.arraycopy(receiptBytes, 0, toHash, Constants.ID_DOMAIN.length, receiptBytes.length);
        return ReceiptId.fromBytes(sha256(toHash));
    }

    /**
     * Convert a SHA-256 hash to CIDv1 (dag-cbor, base32lower).
     * <p>
     * Format: "b" + base32lower(0x01 || 0x71 || 0x12 || 0x20 || hash)
     *
     * @param hashBytes 32-byte SHA-256 hash
     * @return CIDv1 string
     */
    public static String hashToCid(byte[] hashBytes) {
        byte[] cidBytes = new byte[4 + hashBytes.length];
        cidBytes[0] = 0x01; // CIDv1
        cidBytes[1] = 0x71; // dag-cbor codec
        cidBytes[2] = 0x12; // sha2-256 multihash
        cidBytes[3] = 0x20; // 32 bytes
        System.arraycopy(hashBytes, 0, cidBytes, 4, hashBytes.length);
        return "b" + base32Encode(cidBytes);
    }

    // Base32 encoding (RFC 4648, lowercase, no padding)
    private static final String BASE32_ALPHABET = "abcdefghijklmnopqrstuvwxyz234567";

    private static String base32Encode(byte[] data) {
        StringBuilder result = new StringBuilder();
        int buffer = 0;
        int bitsInBuffer = 0;

        for (byte b : data) {
            buffer = (buffer << 8) | (b & 0xFF);
            bitsInBuffer += 8;

            while (bitsInBuffer >= 5) {
                bitsInBuffer -= 5;
                int index = (buffer >> bitsInBuffer) & 0x1F;
                result.append(BASE32_ALPHABET.charAt(index));
            }
        }

        if (bitsInBuffer > 0) {
            int index = (buffer << (5 - bitsInBuffer)) & 0x1F;
            result.append(BASE32_ALPHABET.charAt(index));
        }

        return result.toString();
    }
}
