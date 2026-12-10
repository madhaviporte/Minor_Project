const crypto = require("crypto");
const fs = require("fs");

/**
 * SHA-256 helpers for file integrity verification.
 *
 * Two different hashes are used by this project, and they mean different
 * things:
 *
 *   1. the hash of the ENCRYPTED .sfs bytes - computed by the server when the
 *      upload arrives. The server can do this without any key, and the client
 *      never supplies it, so it is the trusted value used to detect a file
 *      that was corrupted or replaced in storage.
 *
 *   2. the hash of the ORIGINAL file - computed in the browser before
 *      encryption. Only the browser has the plaintext, so only the browser can
 *      check it again after decryption. It is recorded as a claim made at
 *      upload time.
 *
 * SHA-256 alone cannot protect against a server that can rewrite both a file
 * and its stored hash. It detects corruption and accidental modification, and
 * it lets the user confirm that the bytes they downloaded and decrypted are
 * the bytes that were stored.
 */

// Lowercase hex, exactly 64 characters (32 bytes).
const SHA256_PATTERN = /^[0-9a-f]{64}$/;

function isSha256Hex(value) {
    return typeof value === "string" && SHA256_PATTERN.test(value);
}

/** SHA-256 of a buffer, as lowercase hex. */
function sha256Buffer(buffer) {
    return crypto.createHash("sha256").update(buffer).digest("hex");
}

/**
 * SHA-256 of a file on disk, as lowercase hex.
 * The file is streamed, so a large file is never held in memory.
 */
function sha256File(filePath) {
    return new Promise((resolve, reject) => {
        const hash = crypto.createHash("sha256");
        const stream = fs.createReadStream(filePath);

        stream.on("error", reject);
        stream.on("data", (chunk) => hash.update(chunk));
        stream.on("end", () => resolve(hash.digest("hex")));
    });
}

/**
 * Compare two hex digests without leaking how many characters matched.
 * A value that is not a valid digest simply does not match.
 */
function sha256Equals(left, right) {
    if (!isSha256Hex(left) || !isSha256Hex(right)) {
        return false;
    }

    return crypto.timingSafeEqual(
        Buffer.from(left, "hex"),
        Buffer.from(right, "hex")
    );
}

module.exports = {
    SHA256_PATTERN,
    isSha256Hex,
    sha256Buffer,
    sha256File,
    sha256Equals
};
