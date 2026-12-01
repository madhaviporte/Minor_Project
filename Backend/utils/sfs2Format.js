const crypto = require("crypto");

const config = require("../config/env");
const { sanitizeFileName } = require("./validation");

/**
 * Description of the browser's SFS2 container (Phase 2B).
 *
 *   "SFS2" | version (1) | flags (1) | original size (4, uint32)
 *   | wrapped key length (2) | name length (2) | mime length (2)
 *   | wrapped AES key | original file name (UTF-8) | MIME type (ASCII)
 *   | AES-GCM iv (12) | AES-256-GCM ciphertext + 16 byte tag
 *
 * Everything from offset 0 through the end of the MIME type is the AES-GCM
 * `additionalData`, which is why the server can check these bytes without
 * being able to decrypt anything: they are authenticated, and the browser will
 * refuse a file whose header does not match.
 *
 * The server never sees the vault password, the private key or the unwrapped
 * AES key. It only parses this public header and stores the bytes.
 *
 * Keep these values in sync with Frontend/src/utils/sfs2Format.js.
 */

const SFS2_MAGIC = "SFS2";
const SFS2_VERSION = 2;

const FIXED_PREFIX_LENGTH = 16;
const IV_LENGTH = 12;
const GCM_TAG_LENGTH = 16;

// RSA-2048 wraps the AES key into 256 bytes; 512 bytes also covers RSA-4096.
const MIN_WRAPPED_KEY_LENGTH = 256;
const MAX_WRAPPED_KEY_LENGTH = 512;

const MAX_FILE_NAME_BYTES = 255;
const MAX_MIME_BYTES = 120;

// 16 + 512 + 255 + 120 = 903, so the first 1024 bytes always hold the header.
const HEADER_READ_SIZE = 1024;

/**
 * The largest possible SFS2 container overhead:
 * 16 prefix + 512 wrapped key + 255 name + 120 MIME + 12 iv + 16 tag = 931.
 * The multipart limit is raised by this much so a real 20 MB original file is
 * not rejected because of encryption overhead.
 */
const MAX_CONTAINER_OVERHEAD =
    FIXED_PREFIX_LENGTH +
    MAX_WRAPPED_KEY_LENGTH +
    MAX_FILE_NAME_BYTES +
    MAX_MIME_BYTES +
    IV_LENGTH +
    GCM_TAG_LENGTH;

const MIN_TOTAL_LENGTH =
    FIXED_PREFIX_LENGTH +
    MIN_WRAPPED_KEY_LENGTH +
    1 +
    1 +
    IV_LENGTH +
    GCM_TAG_LENGTH;

const PRINTABLE_ASCII = /^[\x20-\x7E]+$/;
const strictTextDecoder = new TextDecoder("utf-8", { fatal: true });

function fail(message) {
    return { ok: false, message };
}

/**
 * Number of bytes in the account's RSA modulus, which is exactly how long the
 * wrapped file key must be. Returns null when the account has no usable key.
 */
function getRsaModulusBytes(publicKeyBase64) {
    if (typeof publicKeyBase64 !== "string" || !publicKeyBase64.trim()) {
        return null;
    }

    try {
        const der = Buffer.from(publicKeyBase64.trim(), "base64");
        const key = crypto.createPublicKey({ key: der, format: "der", type: "spki" });
        const modulusBits =
            key.asymmetricKeyDetails && key.asymmetricKeyDetails.modulusLength;

        return modulusBits ? Math.ceil(modulusBits / 8) : null;
    } catch {
        return null;
    }
}

/**
 * Parse and validate an SFS2 header.
 *
 * `buffer` is the start of the uploaded file (HEADER_READ_SIZE bytes or the
 * whole file when it is shorter) and `totalLength` is the real file size.
 * Every length is checked against those two numbers before anything is read,
 * so a hostile header cannot ask for a huge slice.
 *
 * Returns { ok: true, values } or { ok: false, message }.
 */
function parseSfs2Header(buffer, totalLength) {
    if (!Buffer.isBuffer(buffer) || buffer.length < FIXED_PREFIX_LENGTH) {
        return fail("The uploaded file is too small to be a valid SFS2 encrypted file.");
    }

    if (buffer.subarray(0, 4).toString("ascii") !== SFS2_MAGIC) {
        return fail("The uploaded file does not start with the SFS2 header.");
    }

    if (buffer[4] !== SFS2_VERSION) {
        return fail(`Unsupported encrypted file version (${buffer[4]}).`);
    }

    if (buffer[5] !== 0) {
        return fail("The uploaded encrypted file uses unsupported options.");
    }

    if (!Number.isInteger(totalLength) || totalLength < MIN_TOTAL_LENGTH) {
        return fail("The uploaded encrypted file is corrupted or truncated.");
    }

    const originalSize = buffer.readUInt32BE(6);
    const wrappedKeyLength = buffer.readUInt16BE(10);
    const nameLength = buffer.readUInt16BE(12);
    const mimeLength = buffer.readUInt16BE(14);

    if (
        wrappedKeyLength < MIN_WRAPPED_KEY_LENGTH ||
        wrappedKeyLength > MAX_WRAPPED_KEY_LENGTH
    ) {
        return fail("The uploaded encrypted file has an invalid wrapped key length.");
    }

    if (nameLength < 1 || nameLength > MAX_FILE_NAME_BYTES) {
        return fail("The uploaded encrypted file has an invalid file name length.");
    }

    if (mimeLength < 1 || mimeLength > MAX_MIME_BYTES) {
        return fail("The uploaded encrypted file has an invalid file type length.");
    }

    const aadLength =
        FIXED_PREFIX_LENGTH + wrappedKeyLength + nameLength + mimeLength;

    if (buffer.length < aadLength + IV_LENGTH) {
        return fail("The uploaded encrypted file is corrupted or truncated.");
    }

    // AES-GCM does not pad, so this identity is exact. A file whose header
    // claims a different size has been modified or was built incorrectly.
    if (totalLength !== aadLength + IV_LENGTH + originalSize + GCM_TAG_LENGTH) {
        return fail(
            "The uploaded encrypted file is corrupted or truncated (its length does not match its header)."
        );
    }

    if (originalSize > config.maxFileSize) {
        return fail(
            `The original file must be ${Math.round(
                config.maxFileSize / (1024 * 1024)
            )} MB or smaller.`
        );
    }

    let fileName;
    let mimeType;

    try {
        fileName = strictTextDecoder.decode(
            buffer.subarray(
                FIXED_PREFIX_LENGTH + wrappedKeyLength,
                FIXED_PREFIX_LENGTH + wrappedKeyLength + nameLength
            )
        );
        mimeType = buffer
            .subarray(aadLength - mimeLength, aadLength)
            .toString("ascii");
    } catch {
        return fail("The uploaded encrypted file has a header that is not valid text.");
    }

    if (!fileName || sanitizeFileName(fileName) !== fileName) {
        return fail("The uploaded encrypted file has an invalid stored file name.");
    }

    if (!PRINTABLE_ASCII.test(mimeType)) {
        return fail("The uploaded encrypted file has an invalid stored file type.");
    }

    return {
        ok: true,
        values: {
            version: buffer[4],
            originalSize,
            wrappedKeyLength,
            fileName,
            mimeType,
            aadLength
        }
    };
}

module.exports = {
    SFS2_MAGIC,
    SFS2_VERSION,
    FIXED_PREFIX_LENGTH,
    IV_LENGTH,
    GCM_TAG_LENGTH,
    HEADER_READ_SIZE,
    MIN_WRAPPED_KEY_LENGTH,
    MAX_WRAPPED_KEY_LENGTH,
    MAX_FILE_NAME_BYTES,
    MAX_MIME_BYTES,
    MAX_CONTAINER_OVERHEAD,
    MIN_TOTAL_LENGTH,
    getRsaModulusBytes,
    parseSfs2Header
};
