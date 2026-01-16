package io.chainge.kernel;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.List;

/**
 * DAG-CBOR Canonical Encoder/Decoder.
 * <p>
 * Implements RFC 8949 canonical CBOR encoding with deterministic key ordering.
 * Keys are sorted by their CBOR-encoded byte representation.
 */
public final class Cbor {
    private Cbor() {} // Prevent instantiation

    // CBOR major types
    private static final int MAJOR_UNSIGNED = 0;
    private static final int MAJOR_BYTES = 2;
    private static final int MAJOR_TEXT = 3;
    private static final int MAJOR_ARRAY = 4;
    private static final int MAJOR_MAP = 5;

    private static void encodeUint(ByteArrayOutputStream output, int major, long n) {
        int mt = major << 5;

        if (n < 24) {
            output.write(mt | (int) n);
        } else if (n <= 0xFF) {
            output.write(mt | 24);
            output.write((int) n);
        } else if (n <= 0xFFFF) {
            output.write(mt | 25);
            output.write((int) (n >> 8) & 0xFF);
            output.write((int) n & 0xFF);
        } else if (n <= 0xFFFFFFFFL) {
            output.write(mt | 26);
            output.write((int) (n >> 24) & 0xFF);
            output.write((int) (n >> 16) & 0xFF);
            output.write((int) (n >> 8) & 0xFF);
            output.write((int) n & 0xFF);
        } else {
            output.write(mt | 27);
            output.write((int) (n >> 56) & 0xFF);
            output.write((int) (n >> 48) & 0xFF);
            output.write((int) (n >> 40) & 0xFF);
            output.write((int) (n >> 32) & 0xFF);
            output.write((int) (n >> 24) & 0xFF);
            output.write((int) (n >> 16) & 0xFF);
            output.write((int) (n >> 8) & 0xFF);
            output.write((int) n & 0xFF);
        }
    }

    private static void encodeBytes(ByteArrayOutputStream output, byte[] data) {
        encodeUint(output, MAJOR_BYTES, data.length);
        output.write(data, 0, data.length);
    }

    private static void encodeText(ByteArrayOutputStream output, String text) {
        byte[] utf8 = text.getBytes(StandardCharsets.UTF_8);
        encodeUint(output, MAJOR_TEXT, utf8.length);
        output.write(utf8, 0, utf8.length);
    }

    /**
     * Encode receipt content to canonical CBOR bytes (for signing).
     * <p>
     * Keys are sorted by CBOR-encoded bytes (RFC 8949 canonical):
     * "refs" (4) &lt; "author" (6) &lt; "schema" (6, 's' &gt; 'a') &lt; "payload" (7)
     *
     * @param author  The author's public key bytes
     * @param schema  The schema URI
     * @param refs    List of ref byte arrays
     * @param payload The payload bytes
     * @return Canonical CBOR bytes
     */
    public static byte[] canonicalContent(byte[] author, String schema, List<byte[]> refs, byte[] payload) {
        ByteArrayOutputStream output = new ByteArrayOutputStream();

        // Map with 4 entries
        encodeUint(output, MAJOR_MAP, 4);

        // Key order: refs, author, schema, payload (sorted by CBOR-encoded key bytes)

        // refs
        encodeText(output, "refs");
        encodeUint(output, MAJOR_ARRAY, refs.size());
        for (byte[] ref : refs) {
            encodeBytes(output, ref);
        }

        // author
        encodeText(output, "author");
        encodeBytes(output, author);

        // schema
        encodeText(output, "schema");
        encodeText(output, schema);

        // payload
        encodeText(output, "payload");
        encodeBytes(output, payload);

        return output.toByteArray();
    }

    /**
     * Build the message to sign (with domain separation).
     * <p>
     * Returns domain || content (Ed25519 does its own internal hashing).
     *
     * @param contentBytes The canonical content bytes
     * @return The message to sign
     */
    public static byte[] signMessage(byte[] contentBytes) {
        byte[] result = new byte[Constants.SIGN_DOMAIN.length + contentBytes.length];
        System.arraycopy(Constants.SIGN_DOMAIN, 0, result, 0, Constants.SIGN_DOMAIN.length);
        System.arraycopy(contentBytes, 0, result, Constants.SIGN_DOMAIN.length, contentBytes.length);
        return result;
    }

    /**
     * Encode full receipt to canonical CBOR bytes.
     * <p>
     * Keys are sorted by CBOR-encoded bytes:
     * "refs" (4) &lt; "author" (6) &lt; "schema" (6) &lt; "payload" (7) &lt; "signature" (9)
     *
     * @param author    The author's public key bytes
     * @param schema    The schema URI
     * @param refs      List of ref byte arrays
     * @param payload   The payload bytes
     * @param signature The signature bytes
     * @return Canonical CBOR bytes
     */
    public static byte[] canonicalReceipt(byte[] author, String schema, List<byte[]> refs,
                                          byte[] payload, byte[] signature) {
        ByteArrayOutputStream output = new ByteArrayOutputStream();

        // Map with 5 entries
        encodeUint(output, MAJOR_MAP, 5);

        // Key order: refs, author, schema, payload, signature

        // refs
        encodeText(output, "refs");
        encodeUint(output, MAJOR_ARRAY, refs.size());
        for (byte[] ref : refs) {
            encodeBytes(output, ref);
        }

        // author
        encodeText(output, "author");
        encodeBytes(output, author);

        // schema
        encodeText(output, "schema");
        encodeText(output, schema);

        // payload
        encodeText(output, "payload");
        encodeBytes(output, payload);

        // signature
        encodeText(output, "signature");
        encodeBytes(output, signature);

        return output.toByteArray();
    }

    // Decoding

    private static class DecodeState {
        final byte[] data;
        int offset;

        DecodeState(byte[] data) {
            this.data = data;
            this.offset = 0;
        }

        int readByte() {
            if (offset >= data.length) {
                throw new DecodingException("Unexpected end of input");
            }
            return data[offset++] & 0xFF;
        }

        byte[] readBytes(int n) {
            if (offset + n > data.length) {
                throw new DecodingException("Unexpected end of input");
            }
            byte[] result = new byte[n];
            System.arraycopy(data, offset, result, 0, n);
            offset += n;
            return result;
        }
    }

    private static long readLength(DecodeState state, int additionalInfo) {
        if (additionalInfo < 24) {
            return additionalInfo;
        } else if (additionalInfo == 24) {
            return state.readByte();
        } else if (additionalInfo == 25) {
            byte[] b = state.readBytes(2);
            return ((b[0] & 0xFF) << 8) | (b[1] & 0xFF);
        } else if (additionalInfo == 26) {
            byte[] b = state.readBytes(4);
            return ((long) (b[0] & 0xFF) << 24) |
                   ((long) (b[1] & 0xFF) << 16) |
                   ((long) (b[2] & 0xFF) << 8) |
                   (b[3] & 0xFF);
        } else if (additionalInfo == 27) {
            byte[] b = state.readBytes(8);
            return ((long) (b[0] & 0xFF) << 56) |
                   ((long) (b[1] & 0xFF) << 48) |
                   ((long) (b[2] & 0xFF) << 40) |
                   ((long) (b[3] & 0xFF) << 32) |
                   ((long) (b[4] & 0xFF) << 24) |
                   ((long) (b[5] & 0xFF) << 16) |
                   ((long) (b[6] & 0xFF) << 8) |
                   (b[7] & 0xFF);
        } else {
            throw new DecodingException("Unsupported length encoding: " + additionalInfo);
        }
    }

    private static byte[] readCborBytes(DecodeState state) {
        int initial = state.readByte();
        int majorType = initial >> 5;
        int additionalInfo = initial & 0x1F;

        if (majorType != MAJOR_BYTES) {
            throw new DecodingException("Expected byte string, got major type " + majorType);
        }

        int length = (int) readLength(state, additionalInfo);
        return state.readBytes(length);
    }

    private static String readCborText(DecodeState state) {
        int initial = state.readByte();
        int majorType = initial >> 5;
        int additionalInfo = initial & 0x1F;

        if (majorType != MAJOR_TEXT) {
            throw new DecodingException("Expected text string, got major type " + majorType);
        }

        int length = (int) readLength(state, additionalInfo);
        byte[] textBytes = state.readBytes(length);
        return new String(textBytes, StandardCharsets.UTF_8);
    }

    private static int readMapHeader(DecodeState state) {
        int initial = state.readByte();
        int majorType = initial >> 5;
        int additionalInfo = initial & 0x1F;

        if (majorType != MAJOR_MAP) {
            throw new MalformedReceiptException("Expected map, got major type " + majorType);
        }

        return (int) readLength(state, additionalInfo);
    }

    private static int readArrayHeader(DecodeState state) {
        int initial = state.readByte();
        int majorType = initial >> 5;
        int additionalInfo = initial & 0x1F;

        if (majorType != MAJOR_ARRAY) {
            throw new DecodingException("Expected array, got major type " + majorType);
        }

        return (int) readLength(state, additionalInfo);
    }

    /**
     * Decoded receipt data.
     */
    public static class DecodedReceipt {
        public final byte[] author;
        public final String schema;
        public final List<byte[]> refs;
        public final byte[] payload;
        public final byte[] signature;

        DecodedReceipt(byte[] author, String schema, List<byte[]> refs, byte[] payload, byte[] signature) {
            this.author = author;
            this.schema = schema;
            this.refs = refs;
            this.payload = payload;
            this.signature = signature;
        }
    }

    /**
     * Decode a receipt from canonical CBOR bytes.
     *
     * @param data The CBOR-encoded receipt bytes
     * @return Decoded receipt data
     * @throws DecodingException        If CBOR parsing fails
     * @throws MalformedReceiptException If receipt structure is invalid
     */
    public static DecodedReceipt decodeReceipt(byte[] data) {
        DecodeState state = new DecodeState(data);

        int mapLen = readMapHeader(state);
        if (mapLen != 5) {
            throw new MalformedReceiptException("Expected 5 fields, got " + mapLen);
        }

        byte[] author = null;
        String schema = null;
        List<byte[]> refs = null;
        byte[] payload = null;
        byte[] signature = null;

        for (int i = 0; i < 5; i++) {
            String key = readCborText(state);

            switch (key) {
                case "author":
                    author = readCborBytes(state);
                    break;
                case "schema":
                    schema = readCborText(state);
                    break;
                case "refs":
                    int refCount = readArrayHeader(state);
                    byte[][] refArray = new byte[refCount][];
                    for (int j = 0; j < refCount; j++) {
                        byte[] refBytes = readCborBytes(state);
                        if (refBytes.length != Constants.RECEIPT_ID_SIZE) {
                            throw new MalformedReceiptException("Ref must be " + Constants.RECEIPT_ID_SIZE + " bytes");
                        }
                        refArray[j] = refBytes;
                    }
                    refs = java.util.Arrays.asList(refArray);
                    break;
                case "payload":
                    payload = readCborBytes(state);
                    break;
                case "signature":
                    signature = readCborBytes(state);
                    break;
                default:
                    throw new MalformedReceiptException("Unknown key: " + key);
            }
        }

        if (author == null || author.length != Constants.PUBLIC_KEY_SIZE) {
            throw new MalformedReceiptException("Invalid author");
        }
        if (schema == null) {
            throw new MalformedReceiptException("Missing schema");
        }
        if (refs == null) {
            throw new MalformedReceiptException("Missing refs");
        }
        if (payload == null) {
            throw new MalformedReceiptException("Missing payload");
        }
        if (signature == null || signature.length != Constants.SIGNATURE_SIZE) {
            throw new MalformedReceiptException("Invalid signature");
        }

        return new DecodedReceipt(author, schema, refs, payload, signature);
    }
}
