package io.chainge.kernel;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.stream.Collectors;

/**
 * Receipt - Immutable, signed attestation.
 * <p>
 * A receipt is an immutable, signed attestation with 4 semantic fields:
 * <ul>
 *   <li>author: Who created this (Ed25519 public key)</li>
 *   <li>schema: How to interpret the payload (URI, ASCII only)</li>
 *   <li>refs: Causal references to other receipts (sorted, no duplicates)</li>
 *   <li>payload: The actual content (opaque bytes, &lt;= 64KB)</li>
 * </ul>
 */
public final class Receipt {
    private final Author author;
    private final String schema;
    private final List<ReceiptId> refs;
    private final byte[] payload;
    private final Signature signature;

    private Receipt(Author author, String schema, List<ReceiptId> refs, byte[] payload, Signature signature) {
        this.author = author;
        this.schema = schema;
        this.refs = Collections.unmodifiableList(new ArrayList<>(refs));
        this.payload = payload.clone();
        this.signature = signature;
    }

    /**
     * Create and sign a new receipt.
     * <p>
     * Refs are automatically sorted. Duplicate refs are rejected.
     *
     * @param keypair Keypair for signing
     * @param schema  Schema URI (ASCII only, max 256 bytes)
     * @param refs    References to other receipts (will be sorted)
     * @param payload Payload bytes (max 64KB)
     * @return A signed Receipt
     * @throws SchemaTooLongException   If schema exceeds 256 bytes
     * @throws SchemaNotAsciiException  If schema contains non-ASCII characters
     * @throws TooManyRefsException     If more than 128 refs
     * @throws RefsDuplicateException   If duplicate refs
     * @throws PayloadTooLargeException If payload exceeds 64KB
     */
    public static Receipt create(Keypair keypair, String schema, List<ReceiptId> refs, byte[] payload) {
        // Validate schema
        byte[] schemaBytes = schema.getBytes(StandardCharsets.UTF_8);
        if (schemaBytes.length > Constants.MAX_SCHEMA_LEN) {
            throw new SchemaTooLongException(schemaBytes.length);
        }
        if (!isAscii(schema)) {
            throw new SchemaNotAsciiException();
        }

        // Validate refs count
        if (refs.size() > Constants.MAX_REFS) {
            throw new TooManyRefsException(refs.size());
        }

        // Normalize refs: sort and reject duplicates
        List<ReceiptId> sortedRefs = normalizeRefs(refs);

        // Validate payload
        if (payload.length > Constants.MAX_PAYLOAD_LEN) {
            throw new PayloadTooLargeException(payload.length);
        }

        Author author = keypair.getAuthor();

        // Build canonical content and sign
        List<byte[]> refBytes = sortedRefs.stream()
            .map(ReceiptId::toBytes)
            .collect(Collectors.toList());

        byte[] contentBytes = Cbor.canonicalContent(
            author.toBytes(),
            schema,
            refBytes,
            payload
        );

        byte[] signMsg = Cbor.signMessage(contentBytes);
        Signature signature = keypair.sign(signMsg);

        return new Receipt(author, schema, sortedRefs, payload, signature);
    }

    /**
     * Decode from canonical CBOR bytes.
     * <p>
     * Validates signature and refs ordering.
     *
     * @param data CBOR-encoded receipt bytes
     * @return Decoded and verified Receipt
     * @throws DecodingException         If CBOR parsing fails
     * @throws MalformedReceiptException If structure is invalid
     * @throws InvalidSignatureException If signature is invalid
     * @throws SchemaNotAsciiException   If schema is non-ASCII
     * @throws RefsNotSortedException    If refs are not sorted
     * @throws RefsDuplicateException    If duplicate refs
     */
    public static Receipt fromBytes(byte[] data) {
        Cbor.DecodedReceipt decoded = Cbor.decodeReceipt(data);

        // Validate schema is ASCII
        if (!isAscii(decoded.schema)) {
            throw new SchemaNotAsciiException();
        }

        // Convert refs
        List<ReceiptId> refs = decoded.refs.stream()
            .map(ReceiptId::fromBytes)
            .collect(Collectors.toList());

        // Validate refs are sorted and unique
        validateRefsSorted(refs);

        Author author = Author.fromBytes(decoded.author);
        Signature signature = Signature.fromBytes(decoded.signature);

        Receipt receipt = new Receipt(author, decoded.schema, refs, decoded.payload, signature);

        // Verify signature on decode
        receipt.verify();

        return receipt;
    }

    private static boolean isAscii(String s) {
        for (int i = 0; i < s.length(); i++) {
            if (s.charAt(i) >= 128) return false;
        }
        return true;
    }

    private static List<ReceiptId> normalizeRefs(List<ReceiptId> refs) {
        if (refs.size() <= 1) {
            return new ArrayList<>(refs);
        }

        List<ReceiptId> sorted = new ArrayList<>(refs);
        Collections.sort(sorted);

        // Check for duplicates (adjacent after sort)
        for (int i = 1; i < sorted.size(); i++) {
            if (sorted.get(i).equals(sorted.get(i - 1))) {
                throw new RefsDuplicateException();
            }
        }

        return sorted;
    }

    private static void validateRefsSorted(List<ReceiptId> refs) {
        if (refs.size() <= 1) return;

        for (int i = 1; i < refs.size(); i++) {
            int cmp = refs.get(i).compareTo(refs.get(i - 1));
            if (cmp < 0) {
                throw new RefsNotSortedException();
            } else if (cmp == 0) {
                throw new RefsDuplicateException();
            }
        }
    }

    /**
     * Get the author's public key.
     *
     * @return Author instance
     */
    public Author getAuthor() {
        return author;
    }

    /**
     * Get the schema URI.
     *
     * @return Schema string
     */
    public String getSchema() {
        return schema;
    }

    /**
     * Get the causal references.
     *
     * @return Unmodifiable list of ReceiptIds
     */
    public List<ReceiptId> getRefs() {
        return refs;
    }

    /**
     * Get the payload bytes.
     *
     * @return Copy of payload bytes
     */
    public byte[] getPayload() {
        return payload.clone();
    }

    /**
     * Get the signature.
     *
     * @return Signature instance
     */
    public Signature getSignature() {
        return signature;
    }

    /**
     * Compute the receipt ID (content-addressed SHA-256 hash with domain separation).
     *
     * @return ReceiptId instance
     */
    public ReceiptId id() {
        return Crypto.computeReceiptId(toBytes());
    }

    /**
     * Compute the CIDv1 for IPFS interoperability.
     *
     * @return CIDv1 string
     */
    public String cid() {
        byte[] receiptBytes = toBytes();
        byte[] hashBytes = Crypto.sha256(receiptBytes);
        return Crypto.hashToCid(hashBytes);
    }

    /**
     * Verify the signature with domain separation.
     *
     * @throws InvalidSignatureException If signature is invalid
     */
    public void verify() {
        List<byte[]> refBytes = refs.stream()
            .map(ReceiptId::toBytes)
            .collect(Collectors.toList());

        byte[] contentBytes = Cbor.canonicalContent(
            author.toBytes(),
            schema,
            refBytes,
            payload
        );
        byte[] signMsg = Cbor.signMessage(contentBytes);
        author.verify(signMsg, signature.toBytes());
    }

    /**
     * Encode to canonical CBOR bytes.
     *
     * @return CBOR bytes
     */
    public byte[] toBytes() {
        List<byte[]> refBytes = refs.stream()
            .map(ReceiptId::toBytes)
            .collect(Collectors.toList());

        return Cbor.canonicalReceipt(
            author.toBytes(),
            schema,
            refBytes,
            payload,
            signature.toBytes()
        );
    }

    /**
     * Check if this receipt references another.
     *
     * @param receiptId The receipt ID to check
     * @return True if this receipt references the given ID
     */
    public boolean references(ReceiptId receiptId) {
        return refs.contains(receiptId);
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (o == null || getClass() != o.getClass()) return false;
        Receipt receipt = (Receipt) o;
        return id().equals(receipt.id());
    }

    @Override
    public int hashCode() {
        return id().hashCode();
    }

    @Override
    public String toString() {
        return "Receipt(id=" + id().getHex().substring(0, 16) + "..., schema=" + schema + ")";
    }
}
