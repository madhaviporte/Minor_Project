const crypto = require("crypto");

/**
 * Validation for the account key pair (Phase 2A).
 *
 * The browser generates an RSA-OAEP key pair and encrypts the private key with
 * a vault password that never leaves the browser. The server therefore only
 * ever receives two opaque strings:
 *
 *   1. the PUBLIC key  - base64 DER (SPKI), safe to store in plain text
 *   2. the PRIVATE key - an SFSK1 blob, already encrypted in the browser
 *
 * Both are checked here before anything touches the database. The server
 * cannot (and must not) open the encrypted private key: it has no password.
 *
 * SFSK1 blob layout (all lengths in bytes):
 *
 *   "SFSK1" (5) | version (1) | PBKDF2 iterations (4, big-endian)
 *   | salt (16) | iv (12) | AES-256-GCM ciphertext + 16 byte tag
 *
 * The first 10 header bytes are the AES-GCM `additionalData`, so the version
 * and iteration count cannot be changed without breaking decryption.
 */

// The JSON body limit is 10kb, and a 2048-bit SPKI key is about 400 characters
// of base64 after a normal request. These limits keep a hostile body small.
const PUBLIC_KEY_MAX_CHARS = 2000;
const PRIVATE_KEY_BLOB_MAX_CHARS = 6000;

// RSA-2048 is the documented minimum; anything smaller is refused.
const MIN_RSA_MODULUS_BITS = 2048;

const BLOB_MAGIC = "SFSK1";
const BLOB_VERSION = 1;
const BLOB_HEADER_LENGTH = 10; // "SFSK1" (5) + version (1) + iterations (4)
const SALT_LENGTH = 16;
const IV_LENGTH = 12;
const GCM_TAG_LENGTH = 16;
const BLOB_MIN_BYTES =
    BLOB_HEADER_LENGTH + SALT_LENGTH + IV_LENGTH + GCM_TAG_LENGTH;

// The browser uses 310,000 iterations. The range only rejects absurd values;
// it is not a security boundary by itself.
const MIN_ITERATIONS = 100000;
const MAX_ITERATIONS = 1000000;

// Standard base64 without line breaks.
const BASE64_PATTERN = /^[A-Za-z0-9+/]+={0,2}$/;

function fail(message) {
    return { ok: false, message };
}

/**
 * Decode base64 strictly.
 *
 * Buffer.from(text, "base64") silently skips characters it does not
 * understand, so "not-a-key!!" would decode to something instead of failing.
 * Checking the text and re-encoding catches that.
 */
function decodeBase64(value) {
    if (value.length % 4 !== 0 || !BASE64_PATTERN.test(value)) {
        return null;
    }

    const bytes = Buffer.from(value, "base64");

    return bytes.toString("base64") === value ? bytes : null;
}

/**
 * Validate the public key sent by the browser.
 *
 * Node parses the DER itself, so only a real RSA public key is accepted.
 * Returns { ok: true, values: { publicKey, modulusBits } }.
 */
function validatePublicKey(input) {
    if (typeof input !== "string" || !input.trim()) {
        return fail("The public key is required.");
    }

    const value = input.trim();

    if (value.length > PUBLIC_KEY_MAX_CHARS) {
        return fail(
            `The public key must be ${PUBLIC_KEY_MAX_CHARS} characters or fewer.`
        );
    }

    const der = decodeBase64(value);

    if (!der) {
        return fail("The public key is not valid base64.");
    }

    let key;

    try {
        key = crypto.createPublicKey({ key: der, format: "der", type: "spki" });
    } catch {
        return fail("The public key is not a valid SPKI public key.");
    }

    if (key.asymmetricKeyType !== "rsa") {
        return fail("The public key must be an RSA key.");
    }

    const modulusBits = key.asymmetricKeyDetails
        ? key.asymmetricKeyDetails.modulusLength
        : 0;

    if (!modulusBits || modulusBits < MIN_RSA_MODULUS_BITS) {
        return fail(`The RSA key must be at least ${MIN_RSA_MODULUS_BITS} bits.`);
    }

    return { ok: true, values: { publicKey: value, modulusBits } };
}

/**
 * Validate the encrypted private key blob.
 *
 * The server can only check the container: magic bytes, version, iteration
 * count and size. Whether the correct password was used is something only the
 * browser can find out.
 */
function validatePrivateKeyBlob(input) {
    if (typeof input !== "string" || !input.trim()) {
        return fail("The encrypted private key is required.");
    }

    const value = input.trim();

    if (value.length > PRIVATE_KEY_BLOB_MAX_CHARS) {
        return fail(
            `The encrypted private key must be ${PRIVATE_KEY_BLOB_MAX_CHARS} characters or fewer.`
        );
    }

    const bytes = decodeBase64(value);

    if (!bytes) {
        return fail("The encrypted private key is not valid base64.");
    }

    if (bytes.length < BLOB_MIN_BYTES) {
        return fail("The encrypted private key is too short to be valid.");
    }

    if (bytes.subarray(0, 5).toString("ascii") !== BLOB_MAGIC) {
        return fail(`The encrypted private key must start with ${BLOB_MAGIC}.`);
    }

    const version = bytes[5];

    if (version !== BLOB_VERSION) {
        return fail(`Unsupported encrypted key version (${version}).`);
    }

    const iterations = bytes.readUInt32BE(6);

    if (iterations < MIN_ITERATIONS || iterations > MAX_ITERATIONS) {
        return fail("The encrypted private key has an invalid iteration count.");
    }

    return { ok: true, values: { encryptedPrivateKey: value, iterations } };
}

/**
 * Describe a stored public key without ever exposing the private key.
 * The fingerprint is a readable SHA-256 prefix, so the user can confirm that
 * the key shown in the browser is really their own.
 */
function describePublicKey(publicKeyBase64) {
    const der = Buffer.from(publicKeyBase64, "base64");
    const digest = crypto.createHash("sha256").update(der).digest("hex").toUpperCase();

    let modulusBits = null;

    try {
        const key = crypto.createPublicKey({ key: der, format: "der", type: "spki" });
        modulusBits =
            key.asymmetricKeyDetails && key.asymmetricKeyDetails.modulusLength
                ? key.asymmetricKeyDetails.modulusLength
                : null;
    } catch {
        modulusBits = null;
    }

    return {
        // 128 bits of the digest, grouped in fours: "A1B2 C3D4 E5F6 ..."
        fingerprint: (digest.slice(0, 32).match(/.{4}/g) || []).join(" "),
        modulusBits
    };
}

module.exports = {
    validatePublicKey,
    validatePrivateKeyBlob,
    describePublicKey,
    MIN_RSA_MODULUS_BITS
};
