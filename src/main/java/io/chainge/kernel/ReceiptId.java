package io.chainge.kernel;

import java.util.Arrays;

/**
 * 32-byte content-addressed receipt identifier.
 */
public final class ReceiptId implements Comparable<ReceiptId> {
    private final byte[] bytes;

    private ReceiptId(byte[] bytes) {
        if (bytes.length != Constants.RECEIPT_ID_SIZE) {
            throw new IllegalArgumentException(
                "ReceiptId must be " + Constants.RECEIPT_ID_SIZE + " bytes, got " + bytes.length);
        }
        this.bytes = bytes.clone();
    }

    /**
     * Create from bytes.
     *
     * @param bytes 32-byte array
     * @return ReceiptId instance
     */
    public static ReceiptId fromBytes(byte[] bytes) {
        return new ReceiptId(bytes);
    }

    /**
     * Create from hex string.
     *
     * @param hex 64-character hex string
     * @return ReceiptId instance
     */
    public static ReceiptId fromHex(String hex) {
        return new ReceiptId(Crypto.hexToBytes(hex));
    }

    /**
     * Create the zero ID.
     *
     * @return Zero-filled ReceiptId
     */
    public static ReceiptId zero() {
        return new ReceiptId(new byte[Constants.RECEIPT_ID_SIZE]);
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
     * Check if this is the zero ID.
     *
     * @return True if all bytes are zero
     */
    public boolean isZero() {
        for (byte b : bytes) {
            if (b != 0) return false;
        }
        return true;
    }

    @Override
    public int compareTo(ReceiptId other) {
        for (int i = 0; i < bytes.length; i++) {
            int cmp = Integer.compare(bytes[i] & 0xFF, other.bytes[i] & 0xFF);
            if (cmp != 0) return cmp;
        }
        return 0;
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (o == null || getClass() != o.getClass()) return false;
        ReceiptId receiptId = (ReceiptId) o;
        return Arrays.equals(bytes, receiptId.bytes);
    }

    @Override
    public int hashCode() {
        return Arrays.hashCode(bytes);
    }

    @Override
    public String toString() {
        return "ReceiptId(" + getHex().substring(0, 16) + "...)";
    }
}
