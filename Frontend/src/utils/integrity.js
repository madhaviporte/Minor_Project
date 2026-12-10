/**
 * SHA-256 helpers for the browser side of integrity verification.
 *
 * Web Crypto is already used for every other cryptographic step in this app, so
 * nothing new is needed: `crypto.subtle.digest("SHA-256", bytes)` gives the
 * digest, and it is converted to the same lowercase hex form the backend uses.
 *
 * Where each hash comes from:
 *   - the ORIGINAL file hash is computed here, before encryption, and sent
 *     with the upload;
 *   - the ENCRYPTED file hash is computed by the server and sent back in the
 *     `X-Content-SHA256` response header. This module re-computes it from the
 *     downloaded bytes so a damaged transfer is noticed.
 *
 * SHA-256 detects corruption and accidental modification. It does not protect
 * against a server that rewrites both a file and its stored hash.
 */

const SHA256_PATTERN = /^[0-9a-f]{64}$/;

function toBytes(input) {
    if (input instanceof Uint8Array) {
        return input;
    }

    if (input instanceof ArrayBuffer) {
        return new Uint8Array(input);
    }

    if (input && typeof input.arrayBuffer === "function") {
        // Blob or File
        return input.arrayBuffer().then((buffer) => new Uint8Array(buffer));
    }

    throw new Error("SHA-256 needs a File, Blob, ArrayBuffer or Uint8Array.");
}

/**
 * SHA-256 of a File, Blob, ArrayBuffer or Uint8Array, as lowercase hex.
 */
export async function sha256Hex(input) {
    const bytes = await toBytes(input);

    const digest = await crypto.subtle.digest("SHA-256", bytes);

    return Array.from(new Uint8Array(digest))
        .map((byte) => byte.toString(16).padStart(2, "0"))
        .join("");
}

/** True when the value looks like a SHA-256 digest in lowercase hex. */
export function isSha256Hex(value) {
    return typeof value === "string" && SHA256_PATTERN.test(value.toLowerCase());
}

/**
 * Compare two digests. Case is ignored, and a missing or malformed value never
 * counts as a match.
 */
export function hashesMatch(left, right) {
    if (!isSha256Hex(left) || !isSha256Hex(right)) {
        return false;
    }

    return left.toLowerCase() === right.toLowerCase();
}

/** Short form for the UI, e.g. "a1b2c3d4e5f6". */
export function shortHash(value) {
    if (!isSha256Hex(value)) {
        return "";
    }

    return value.toLowerCase().slice(0, 12);
}

export { SHA256_PATTERN };
