# Kernel (Java)

Cryptographic receipts for portable, verifiable memory.

## What It Is

A receipt is a signed attestation:

```java
public class Receipt {
    byte[] author;    // Ed25519 public key (32 bytes)
    String schema;    // Payload type identifier (≤256 bytes)
    byte[][] refs;    // Links to other receipts (sorted, ≤128)
    byte[] payload;   // Opaque content (≤64KB)
    byte[] signature; // Ed25519 signature (64 bytes)
}
```

Properties:
- **Signed** - Cryptographic proof of authorship
- **Immutable** - Content-addressed, can't be changed
- **Linkable** - Refs create DAGs (chains, merges, witnesses)
- **Portable** - Verify anywhere, no network required

## Install

```xml
<dependency>
    <groupId>io.chainge</groupId>
    <artifactId>kernel</artifactId>
    <version>0.1.0</version>
</dependency>
```

## Usage

```java
import io.chainge.kernel.*;

// Create keypair
Keypair keypair = Keypair.generate();
// Keypair keypair = Keypair.fromSeed(seed);  // deterministic

// Create receipt
Receipt receipt = Receipt.create(
    keypair,
    "example/v1",
    Collections.emptyList(),  // refs
    "hello".getBytes()
);

// Verify
receipt.verify();

// Serialize
byte[] bytes = receipt.toBytes();
Receipt decoded = Receipt.fromBytes(bytes);

// Get IDs
ReceiptId receiptId = receipt.id();  // 32-byte hash
String cid = receipt.cid();          // IPFS CIDv1
```

## Encoding

DAG-CBOR with deterministic key ordering:
- Keys: `refs` < `author` < `schema` < `payload` < `signature`
- Refs sorted lexicographically, no duplicates

Domain separation:
- Signing: `sha256("chainge/receipt-sig/v1" || content_cbor)`
- Receipt ID: `sha256("chainge/receipt-id/v1" || receipt_cbor)`

## Test Vectors

`src/test/resources/golden_vectors.json` contains 10 vectors.

```bash
./gradlew test
```

## Other Implementations

| Language | Repository |
|----------|------------|
| Rust | [github.com/ericyarmo/Chainge-Kernel](https://github.com/ericyarmo/Chainge-Kernel) |
| TypeScript | [github.com/ericyarmo/ChaingeKernelTS](https://github.com/ericyarmo/ChaingeKernelTS) |
| Swift | [github.com/ericyarmo/ChaingeKernelSwift](https://github.com/ericyarmo/ChaingeKernelSwift) |
| Go | [github.com/ericyarmo/ChaingeKernelGo](https://github.com/ericyarmo/ChaingeKernelGo) |
| Kotlin | [github.com/ericyarmo/ChaingeKernelKotlin](https://github.com/ericyarmo/ChaingeKernelKotlin) |
| Python | [github.com/ericyarmo/ChaingeKernelPy](https://github.com/ericyarmo/ChaingeKernelPy) |
| C# | [github.com/ericyarmo/ChaingeKernelCSharp](https://github.com/ericyarmo/ChaingeKernelCSharp) |
| JavaScript | [github.com/ericyarmo/ChaingeKernelJS](https://github.com/ericyarmo/ChaingeKernelJS) |
| R | [github.com/ericyarmo/ChaingeKernelR](https://github.com/ericyarmo/ChaingeKernelR) |

## License

MIT

## Contact

chaingestl@gmail.com
