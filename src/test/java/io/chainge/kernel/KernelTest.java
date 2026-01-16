package io.chainge.kernel;

import com.google.gson.Gson;
import com.google.gson.annotations.SerializedName;
import org.junit.jupiter.api.Test;

import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.*;

class KernelTest {

    @Test
    void shouldCreateAndVerifyReceipt() {
        Keypair keypair = Keypair.generate();
        Receipt receipt = Receipt.create(
            keypair,
            "test/v1",
            Collections.emptyList(),
            "hello".getBytes(StandardCharsets.UTF_8)
        );

        // Should not throw
        receipt.verify();

        assertEquals(keypair.getAuthor(), receipt.getAuthor());
        assertEquals("test/v1", receipt.getSchema());
        assertEquals(0, receipt.getRefs().size());
        assertEquals("hello", new String(receipt.getPayload(), StandardCharsets.UTF_8));
    }

    @Test
    void shouldProduceDeterministicIds() {
        byte[] seed = new byte[32];
        Arrays.fill(seed, (byte) 0x42);
        Keypair keypair = Keypair.fromSeed(seed);
        Receipt receipt = Receipt.create(
            keypair,
            "test/v1",
            Collections.emptyList(),
            "hello".getBytes(StandardCharsets.UTF_8)
        );

        ReceiptId id1 = receipt.id();
        ReceiptId id2 = receipt.id();
        assertEquals(id1, id2);
    }

    @Test
    void shouldRoundtripEncodeDecode() {
        Keypair keypair = Keypair.generate();
        byte[] refBytes = new byte[32];
        Arrays.fill(refBytes, (byte) 0xAB);
        ReceiptId ref = ReceiptId.fromBytes(refBytes);

        Receipt original = Receipt.create(
            keypair,
            "test/v1",
            Collections.singletonList(ref),
            "hello world".getBytes(StandardCharsets.UTF_8)
        );

        byte[] bytes = original.toBytes();
        Receipt decoded = Receipt.fromBytes(bytes);

        assertEquals(original.id(), decoded.id());
        assertEquals(original.getAuthor(), decoded.getAuthor());
        assertEquals(original.getSchema(), decoded.getSchema());
        assertEquals(original.getRefs().size(), decoded.getRefs().size());
        assertArrayEquals(original.getPayload(), decoded.getPayload());
    }

    @Test
    void shouldAutoSortRefs() {
        Keypair keypair = Keypair.generate();
        byte[] refBytes1 = new byte[32];
        Arrays.fill(refBytes1, (byte) 0xAA);
        byte[] refBytes2 = new byte[32];
        Arrays.fill(refBytes2, (byte) 0xBB);
        ReceiptId ref1 = ReceiptId.fromBytes(refBytes1);
        ReceiptId ref2 = ReceiptId.fromBytes(refBytes2);

        // Wrong order - should be auto-sorted
        Receipt receipt = Receipt.create(
            keypair,
            "test/v1",
            Arrays.asList(ref2, ref1),
            "payload".getBytes(StandardCharsets.UTF_8)
        );

        // Verify refs are now sorted
        assertEquals(ref1, receipt.getRefs().get(0));
        assertEquals(ref2, receipt.getRefs().get(1));
    }

    @Test
    void shouldRejectDuplicateRefs() {
        Keypair keypair = Keypair.generate();
        byte[] refBytes = new byte[32];
        Arrays.fill(refBytes, (byte) 0xAA);
        ReceiptId ref1 = ReceiptId.fromBytes(refBytes);

        assertThrows(RefsDuplicateException.class, () -> {
            Receipt.create(
                keypair,
                "test/v1",
                Arrays.asList(ref1, ref1),
                "payload".getBytes(StandardCharsets.UTF_8)
            );
        });
    }

    @Test
    void shouldRejectNonAsciiSchema() {
        Keypair keypair = Keypair.generate();

        // ASCII schema should work
        Receipt.create(keypair, "test/v1", Collections.emptyList(), "hello".getBytes(StandardCharsets.UTF_8));

        // Non-ASCII schema must be rejected
        assertThrows(SchemaNotAsciiException.class, () -> {
            Receipt.create(keypair, "test/v1/\uD83D\uDE00", Collections.emptyList(), "hello".getBytes(StandardCharsets.UTF_8));
        });
    }

    @Test
    void shouldRejectSchemaTooLong() {
        Keypair keypair = Keypair.generate();
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < Constants.MAX_SCHEMA_LEN + 1; i++) {
            sb.append("x");
        }
        String longSchema = sb.toString();

        assertThrows(SchemaTooLongException.class, () -> {
            Receipt.create(keypair, longSchema, Collections.emptyList(), new byte[0]);
        });
    }

    @Test
    void shouldRejectTooManyRefs() {
        Keypair keypair = Keypair.generate();
        List<ReceiptId> refs = new java.util.ArrayList<>();
        for (int i = 0; i < Constants.MAX_REFS + 1; i++) {
            byte[] refBytes = new byte[32];
            refBytes[0] = (byte) (i & 0xFF);
            refBytes[1] = (byte) ((i >> 8) & 0xFF);
            refs.add(ReceiptId.fromBytes(refBytes));
        }

        assertThrows(TooManyRefsException.class, () -> {
            Receipt.create(keypair, "test/v1", refs, new byte[0]);
        });
    }

    @Test
    void shouldRejectPayloadTooLarge() {
        Keypair keypair = Keypair.generate();
        byte[] payload = new byte[Constants.MAX_PAYLOAD_LEN + 1];

        assertThrows(PayloadTooLargeException.class, () -> {
            Receipt.create(keypair, "test/v1", Collections.emptyList(), payload);
        });
    }

    @Test
    void shouldGenerateValidCidFormat() {
        byte[] seed = new byte[32];
        Arrays.fill(seed, (byte) 0x42);
        Keypair keypair = Keypair.fromSeed(seed);
        Receipt receipt = Receipt.create(
            keypair,
            "test/v1",
            Collections.emptyList(),
            "hello".getBytes(StandardCharsets.UTF_8)
        );

        String cid = receipt.cid();

        // CID should start with 'b' (base32 multibase prefix)
        assertTrue(cid.startsWith("b"));
        // Should be lowercase
        assertEquals(cid, cid.toLowerCase());
    }

    @Test
    void shouldHaveCorrectDomainPrefixes() {
        assertEquals("chainge/receipt-sig/v1", new String(Constants.SIGN_DOMAIN, StandardCharsets.US_ASCII));
        assertEquals(22, Constants.SIGN_DOMAIN.length);

        assertEquals("chainge/receipt-id/v1", new String(Constants.ID_DOMAIN, StandardCharsets.US_ASCII));
        assertEquals(21, Constants.ID_DOMAIN.length);
    }

    @Test
    void shouldRoundtripHexEncoding() {
        byte[] original = new byte[]{0x00, 0x01, 0x0F, 0x10, (byte) 0xFF};
        String hex = Crypto.toHex(original);
        assertEquals("00010f10ff", hex);

        byte[] decoded = Crypto.hexToBytes(hex);
        assertArrayEquals(original, decoded);
    }
}

// Golden Vector Tests

class GoldenVector {
    String name;
    String description;
    @SerializedName("author_seed")
    String authorSeed;
    @SerializedName("author_pk")
    String authorPk;
    String schema;
    List<String> refs;
    String payload;
    @SerializedName("content_bytes")
    String contentBytes;
    @SerializedName("signed_message")
    String signedMessage;
    String signature;
    @SerializedName("receipt_bytes")
    String receiptBytes;
    @SerializedName("receipt_id")
    String receiptId;
    String cid;
}

class VectorFile {
    String version;
    String description;
    @SerializedName("domain_sign")
    String domainSign;
    @SerializedName("domain_id")
    String domainId;
    List<GoldenVector> vectors;
}

class GoldenVectorTest {

    private List<GoldenVector> loadVectors() {
        Gson gson = new Gson();
        InputStream is = getClass().getResourceAsStream("/golden_vectors.json");
        VectorFile vf = gson.fromJson(new InputStreamReader(is, StandardCharsets.UTF_8), VectorFile.class);
        return vf.vectors;
    }

    @Test
    void shouldHave10Vectors() {
        List<GoldenVector> vectors = loadVectors();
        assertEquals(10, vectors.size());
    }

    @Test
    void shouldPassAllGoldenVectors() {
        List<GoldenVector> vectors = loadVectors();

        for (GoldenVector v : vectors) {
            // Parse seed and create keypair
            byte[] seed = Crypto.hexToBytes(v.authorSeed);
            Keypair keypair = Keypair.fromSeed(seed);

            // Verify author matches
            assertEquals(v.authorPk, keypair.getAuthor().getHex(), "Vector " + v.name + ": author mismatch");

            // Parse refs
            List<ReceiptId> refs = v.refs.stream()
                .map(ReceiptId::fromHex)
                .collect(Collectors.toList());

            // Parse payload
            byte[] payload = Crypto.hexToBytes(v.payload);

            // Test canonical content
            List<byte[]> refBytes = refs.stream()
                .map(ReceiptId::toBytes)
                .collect(Collectors.toList());
            byte[] contentBytes = Cbor.canonicalContent(
                keypair.getAuthor().toBytes(),
                v.schema,
                refBytes,
                payload
            );
            assertEquals(v.contentBytes, Crypto.toHex(contentBytes), "Vector " + v.name + ": content_bytes mismatch");

            // Test signed message (pre-hash form)
            byte[] fullMsg = Cbor.signMessage(contentBytes);
            assertEquals(v.signedMessage, Crypto.toHex(fullMsg), "Vector " + v.name + ": signed_message mismatch");

            // Create receipt
            Receipt receipt = Receipt.create(keypair, v.schema, refs, payload);

            // Test signature
            assertEquals(v.signature, receipt.getSignature().getHex(), "Vector " + v.name + ": signature mismatch");

            // Test receipt bytes
            assertEquals(v.receiptBytes, Crypto.toHex(receipt.toBytes()), "Vector " + v.name + ": receipt_bytes mismatch");

            // Test receipt ID
            assertEquals(v.receiptId, receipt.id().getHex(), "Vector " + v.name + ": receipt_id mismatch");

            // Test CID
            assertEquals(v.cid, receipt.cid(), "Vector " + v.name + ": cid mismatch");

            // Test verification - should not throw
            receipt.verify();

            // Test roundtrip
            Receipt decoded = Receipt.fromBytes(receipt.toBytes());
            assertEquals(receipt.id(), decoded.id(), "Vector " + v.name + ": roundtrip id mismatch");
        }
    }
}
