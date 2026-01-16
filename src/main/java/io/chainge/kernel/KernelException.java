package io.chainge.kernel;

/**
 * Base exception for all Chainge Kernel errors.
 */
public class KernelException extends RuntimeException {
    public KernelException(String message) {
        super(message);
    }

    public KernelException(String message, Throwable cause) {
        super(message, cause);
    }
}

// Schema validation exceptions

class SchemaTooLongException extends KernelException {
    public SchemaTooLongException(int length) {
        super("Schema too long: " + length + " bytes (max " + Constants.MAX_SCHEMA_LEN + ")");
    }
}

class SchemaNotAsciiException extends KernelException {
    public SchemaNotAsciiException() {
        super("Schema must be ASCII only");
    }
}

// Refs validation exceptions

class TooManyRefsException extends KernelException {
    public TooManyRefsException(int count) {
        super("Too many refs: " + count + " (max " + Constants.MAX_REFS + ")");
    }
}

class RefsDuplicateException extends KernelException {
    public RefsDuplicateException() {
        super("Duplicate refs not allowed");
    }
}

class RefsNotSortedException extends KernelException {
    public RefsNotSortedException() {
        super("Refs must be sorted");
    }
}

// Payload validation exceptions

class PayloadTooLargeException extends KernelException {
    public PayloadTooLargeException(int size) {
        super("Payload too large: " + size + " bytes (max " + Constants.MAX_PAYLOAD_LEN + ")");
    }
}

// Cryptographic exceptions

class InvalidSignatureException extends KernelException {
    public InvalidSignatureException() {
        super("Invalid signature");
    }
}

class InvalidPublicKeyException extends KernelException {
    public InvalidPublicKeyException() {
        super("Invalid public key");
    }
}

// Decoding exceptions

class DecodingException extends KernelException {
    public DecodingException(String message) {
        super(message);
    }
}

class MalformedReceiptException extends KernelException {
    public MalformedReceiptException(String message) {
        super(message);
    }
}
