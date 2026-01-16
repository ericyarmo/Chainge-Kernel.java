# Chainge Kernel (Java)

Canonical Java implementation of the Chainge Kernel - cryptographic receipts for building verifiable DAGs.

## Overview

The Chainge Kernel provides a minimal, cryptographically-secure primitive for creating signed, content-addressed receipts. These receipts form the foundation of verifiable data structures in the Chainge protocol.

## Features

- **Ed25519 Signatures**: Deterministic signatures (RFC 8032) via BouncyCastle
- **DAG-CBOR Encoding**: Canonical byte-perfect serialization
- **Content Addressing**: SHA-256 based receipt IDs with domain separation
- **CIDv1 Generation**: IPFS-compatible content identifiers
- **Cross-Platform**: Byte-compatible with Rust, Swift, TypeScript, Go, Python, and Kotlin implementations
- **Pure Java**: No Kotlin dependency - works in any JVM environment

## Installation

### Gradle (Kotlin DSL)

```kotlin
dependencies {
    implementation("io.chainge:kernel:0.1.0")
}
```

### Gradle (Groovy)

```groovy
dependencies {
    implementation 'io.chainge:kernel:0.1.0'
}
```

### Maven

```xml
<dependency>
    <groupId>io.chainge</groupId>
    <artifactId>kernel</artifactId>
    <version>0.1.0</version>
</dependency>
```

## Quick Start

```java
import io.chainge.kernel.*;
import java.nio.charset.StandardCharsets;
import java.util.Collections;

// Generate a new keypair
Keypair keypair = Keypair.generate();

// Create a receipt
Receipt receipt = Receipt.create(
    keypair,
    "example/v1",
    Collections.emptyList(),
    "Hello, Chainge!".getBytes(StandardCharsets.UTF_8)
);

// Verify the receipt
receipt.verify();

// Get the content-addressed ID
ReceiptId id = receipt.id();
System.out.println("Receipt ID: " + id.getHex());

// Get CIDv1 for IPFS
String cid = receipt.cid();
System.out.println("CID: " + cid);

// Serialize to bytes
byte[] bytes = receipt.toBytes();

// Deserialize (verifies signature automatically)
Receipt decoded = Receipt.fromBytes(bytes);
```

## API Reference

### Keypair

```java
// Generate random keypair
Keypair keypair = Keypair.generate();

// Create from 32-byte seed (deterministic)
byte[] seed = new byte[32];
Arrays.fill(seed, (byte) 0x42);
Keypair keypair = Keypair.fromSeed(seed);

// Get public key
Author author = keypair.getAuthor();
```

### Receipt

```java
// Create and sign
Receipt receipt = Receipt.create(
    keypair,      // Signing keypair
    "schema/v1",  // Schema URI (ASCII, max 256 bytes)
    refs,         // List<ReceiptId> (max 128, auto-sorted)
    payload       // byte[] (max 64KB)
);

// Decode from bytes (verifies signature)
Receipt receipt = Receipt.fromBytes(bytes);

// Properties
receipt.getAuthor()     // Author (Ed25519 public key)
receipt.getSchema()     // String (schema URI)
receipt.getRefs()       // List<ReceiptId> (sorted, unmodifiable)
receipt.getPayload()    // byte[]
receipt.getSignature()  // Signature

// Methods
receipt.verify()   // Verify signature (throws InvalidSignatureException)
receipt.id()       // Get ReceiptId
receipt.cid()      // Get CIDv1 string
receipt.toBytes()  // Serialize to CBOR
```

### Type Wrappers

```java
// 32-byte receipt identifier
ReceiptId id = ReceiptId.fromBytes(bytes);
ReceiptId id = ReceiptId.fromHex("abcd...");
id.getHex()      // Hex string
id.toBytes()     // byte[]
id.isZero()      // Check if zero ID

// 32-byte public key
Author author = Author.fromBytes(bytes);
Author author = Author.fromHex("abcd...");
author.getHex()      // Hex string
author.toBytes()     // byte[]
author.verify(message, signature) // Verify signature

// 64-byte signature
Signature sig = Signature.fromBytes(bytes);
Signature sig = Signature.fromHex("abcd...");
sig.getHex()      // Hex string
sig.toBytes()     // byte[]
```

## Constraints

| Field | Limit |
|-------|-------|
| Schema | 256 bytes, ASCII only |
| Refs | 128 max, sorted, no duplicates |
| Payload | 64 KB |

## Exceptions

```java
// Schema validation
SchemaTooLongException    // Schema exceeds 256 bytes
SchemaNotAsciiException   // Schema contains non-ASCII

// Refs validation
TooManyRefsException      // More than 128 refs
RefsDuplicateException    // Duplicate refs
RefsNotSortedException    // Refs not in canonical order

// Payload validation
PayloadTooLargeException  // Payload exceeds 64KB

// Cryptographic errors
InvalidSignatureException // Signature verification failed
InvalidPublicKeyException // Invalid Ed25519 public key

// Decoding errors
DecodingException         // CBOR parsing failed
MalformedReceiptException // Invalid receipt structure
```

## Cryptographic Details

### Domain Separation

- **Signing**: `"chainge/receipt-sig/v1"` (22 bytes) prepended to content
- **ID Computation**: `"chainge/receipt-id/v1"` (21 bytes) prepended before hashing

### CBOR Key Order

Keys are sorted by their CBOR-encoded bytes (RFC 8949 canonical):
1. `refs` (4 bytes)
2. `author` (6 bytes)
3. `schema` (6 bytes, 's' > 'a')
4. `payload` (7 bytes)
5. `signature` (9 bytes)

### CIDv1 Format

```
"b" + base32lower(0x01 || 0x71 || 0x12 || 0x20 || sha256(receipt_bytes))
      CIDv1   dag-cbor sha2-256  32 bytes
```

## Testing

```bash
./gradlew test
```

The test suite includes:
- 12 unit tests for core functionality
- 10 golden vector tests ensuring cross-platform compatibility

## Requirements

- JDK 17+

## Dependencies

- BouncyCastle 1.77 (Ed25519)
- Gson 2.10.1 (test JSON parsing)

## License

MIT License - see [LICENSE](LICENSE)

## Related Implementations

- [Rust](https://github.com/ericyarmo/Kernel) (reference)
- [Swift](https://github.com/ericyarmo/Chainge-Kernel.swift)
- [TypeScript](https://github.com/ericyarmo/Chainge-Kernel.ts)
- [Go](https://github.com/ericyarmo/Chainge-Kernel.golang)
- [Python](https://github.com/ericyarmo/Chainge-Kernel.py)
- [Kotlin](https://github.com/ericyarmo/Chainge-Kernel.kotlin)
