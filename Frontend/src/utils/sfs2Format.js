/**
 * The SFS2 container: hybrid (RSA-OAEP + AES-256-GCM) encrypted files.
 *
 * This is the Phase 2B format. The older SFS1 format (password only, see
 * fileEncryption.js) is untouched and still decrypts exactly as before.
 *
 * Layout of one SFS2 file, all lengths in bytes:
 *
 *   offset  size  field
 *   0       4     magic "SFS2"
 *   4       1     format version (2)
 *   5       1     flags (always 0)
 *   6       4     original file size (uint32, big-endian)
 *   10      2     wrapped key length W (uint16)
 *   12      2     file name length N (uint16)
 *   14      2     MIME type length M (uint16)
 *   16      W     AES-256 file key, wrapped with the user's RSA public key
 *   16+W    N     original file name (UTF-8)
 *   16+W+N  M     MIME type (printable ASCII)
 *   ...     12    AES-GCM iv
 *   ...     -     AES-256-GCM ciphertext + 16 byte authentication tag
 *
 * Everything from offset 0 through the end of the MIME type is passed to
 * AES-GCM as `additionalData`:
 *
 *   AAD_LENGTH = 16 + W + N + M
 *
 * so the version, the original size, the wrapped key, the file name and the
 * MIME type are all authenticated. Changing any stored header byte makes
 * decryption fail instead of returning different content under a different
 * name.
 *
 * The ciphertext length always equals the original file size (AES-GCM does not
 * pad), which gives an exact total-length check:
 *
 *   totalLength === AAD_LENGTH + IV_LENGTH + originalSize + GCM_TAG_LENGTH
 *
 * Keep these values in sync with Backend/utils/sfs2Format.js.
 */

const SFS2_MAGIC = "SFS2";
const SFS2_VERSION = 2;
const SFS1_MAGIC = "SFS1";

const FIXED_PREFIX_LENGTH = 16;
const IV_LENGTH = 12;
const GCM_TAG_LENGTH = 16;
const GCM_TAG_LENGTH_BITS = 128;

// The app creates RSA-2048 keys, which wrap the AES key into 256 bytes.
// 512 bytes also covers an RSA-4096 key, and the server refuses a wrapped key
// length that does not match the account's own public key anyway.
const WRAPPED_KEY_LENGTH_2048 = 256;
const MIN_WRAPPED_KEY_LENGTH = 256;
const MAX_WRAPPED_KEY_LENGTH = 512;

const MAX_FILE_NAME_BYTES = 255;
const MAX_MIME_BYTES = 120;
const MAX_ORIGINAL_SIZE = 20 * 1024 * 1024;

/**
 * The most bytes an SFS2 container can add to a 20 MB original file:
 * 16 prefix + 512 wrapped key + 255 name + 120 MIME + 12 iv + 16 tag = 931.
 * The upload limit is raised by exactly this much so a valid 20 MB original
 * file is never rejected because of encryption overhead.
 */
const MAX_CONTAINER_OVERHEAD =
    FIXED_PREFIX_LENGTH +
    MAX_WRAPPED_KEY_LENGTH +
    MAX_FILE_NAME_BYTES +
    MAX_MIME_BYTES +
    IV_LENGTH +
    GCM_TAG_LENGTH;

// Same rules as Backend/utils/validation.js, so the name written into the
// header is exactly the name the server stores. If they ever differ, the
// upload is rejected as a metadata mismatch - so keep these in sync.
const UNSAFE_FILE_NAME_CHARS = "<>:\"|?*";
const PRINTABLE_ASCII = /^[\x20-\x7E]+$/;

/** Control characters are replaced with a space, like the server does. */
function isControlCharacter(codePoint) {
    return codePoint <= 0x1f || codePoint === 0x7f;
}

function stripControlCharacters(value) {
    let cleaned = "";

    for (const character of value) {
        cleaned += isControlCharacter(character.codePointAt(0)) ? " " : character;
    }

    return cleaned;
}

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();
const strictTextDecoder = new TextDecoder("utf-8", { fatal: true });

/** Keep only a plain base name, the same way the server does. */
export function sanitizeFileName(value) {
    if (typeof value !== "string") {
        return "";
    }

    const baseName = value.split(/[\\/]/).pop() || "";
    let unsafeRemoved = "";

    for (const character of stripControlCharacters(baseName)) {
        unsafeRemoved += UNSAFE_FILE_NAME_CHARS.includes(character)
            ? " "
            : character;
    }

    const cleaned = unsafeRemoved
        .replace(/\s+/g, " ")
        .trim()
        .slice(0, 255);

    if (!cleaned || cleaned === "." || cleaned === "..") {
        return "";
    }

    return cleaned;
}

/** Normalise a MIME type exactly like the server does. */
export function sanitizeMimeType(value) {
    const raw = typeof value === "string" ? value : "";

    let printable = "";

    for (const character of raw) {
        if (!isControlCharacter(character.codePointAt(0))) {
            printable += character;
        }
    }

    return printable.trim().slice(0, 120) || "application/octet-stream";
}

function readUint32BE(bytes, offset) {
    return (
        bytes[offset] * 0x1000000 +
        (bytes[offset + 1] << 16) +
        (bytes[offset + 2] << 8) +
        bytes[offset + 3]
    );
}

/**
 * Which container is this? "sfs2", "sfs1" (current password format),
 * "legacy" (the very old header-less format, decrypt only) or "unknown".
 */
export function detectSfsFormat(bytes) {
    if (!bytes || bytes.length < 4) {
        return "unknown";
    }

    const magic = textDecoder.decode(bytes.subarray(0, 4));

    if (magic === SFS2_MAGIC) {
        return "sfs2";
    }

    if (magic === SFS1_MAGIC) {
        return "sfs1";
    }

    return "legacy";
}

/**
 * Build the authenticated SFS2 header for one file.
 *
 * Returns { aad, fileName, mimeType, originalSize }: `aad` is the header block
 * that is both written at the start of the file and used as AES-GCM AAD.
 */
export function buildSfs2Header({
    wrappedKey,
    fileName,
    mimeType,
    originalSize
}) {
    const safeName = sanitizeFileName(fileName);
    if (!safeName) {
        throw new Error("A valid file name is required to encrypt this file.");
    }

    const safeMime = sanitizeMimeType(mimeType);
    const nameBytes = textEncoder.encode(safeName);
    const mimeBytes = textEncoder.encode(safeMime);

    if (nameBytes.length > MAX_FILE_NAME_BYTES) {
        throw new Error(
            "This file name is too long to store inside the encrypted file. Please rename the file and try again."
        );
    }

    if (mimeBytes.length > MAX_MIME_BYTES) {
        throw new Error("This file type name is too long to store inside the encrypted file.");
    }

    if (
        !Number.isInteger(originalSize) ||
        originalSize < 0 ||
        originalSize > MAX_ORIGINAL_SIZE
    ) {
        throw new Error(
            `The file must be ${MAX_ORIGINAL_SIZE / (1024 * 1024)} MB or smaller.`
        );
    }

    if (
        !(wrappedKey instanceof Uint8Array) ||
        wrappedKey.length < MIN_WRAPPED_KEY_LENGTH ||
        wrappedKey.length > MAX_WRAPPED_KEY_LENGTH
    ) {
        throw new Error("The wrapped file key has an unexpected length.");
    }

    const aadLength =
        FIXED_PREFIX_LENGTH + wrappedKey.length + nameBytes.length + mimeBytes.length;
    const aad = new Uint8Array(aadLength);
    const view = new DataView(aad.buffer);

    aad.set(textEncoder.encode(SFS2_MAGIC), 0);
    aad[4] = SFS2_VERSION;
    aad[5] = 0;
    view.setUint32(6, originalSize, false);
    view.setUint16(10, wrappedKey.length, false);
    view.setUint16(12, nameBytes.length, false);
    view.setUint16(14, mimeBytes.length, false);

    aad.set(wrappedKey, FIXED_PREFIX_LENGTH);
    aad.set(nameBytes, FIXED_PREFIX_LENGTH + wrappedKey.length);
    aad.set(
        mimeBytes,
        FIXED_PREFIX_LENGTH + wrappedKey.length + nameBytes.length
    );

    return {
        aad,
        fileName: safeName,
        mimeType: safeMime,
        originalSize
    };
}

/**
 * Read and validate the SFS2 header.
 *
 * Every length is checked against the file's real size *before* any slice is
 * taken, so a hostile header cannot ask for a huge allocation. Throws a short,
 * safe message when the container is damaged, truncated or not SFS2 at all.
 *
 * `bytes` must hold at least the whole header (the first 1024 bytes are always
 * enough: 16 + 512 + 255 + 120 = 903). `totalLength` is the real file size and
 * is used for the exact length check.
 */
export function parseSfs2Header(bytes, totalLength = bytes ? bytes.length : 0) {
    const minimumLength =
        FIXED_PREFIX_LENGTH + MIN_WRAPPED_KEY_LENGTH + 1 + 1 + IV_LENGTH + GCM_TAG_LENGTH;

    if (!bytes || bytes.length < FIXED_PREFIX_LENGTH) {
        throw new Error("This encrypted file is too small to be a valid SFS2 file.");
    }

    if (detectSfsFormat(bytes) !== "sfs2") {
        throw new Error("This file does not start with the SFS2 header.");
    }

    const version = bytes[4];
    if (version !== SFS2_VERSION) {
        throw new Error(`Unsupported SFS2 file version (${version}).`);
    }

    if (bytes[5] !== 0) {
        throw new Error("This encrypted file uses unsupported options.");
    }

    if (totalLength < minimumLength) {
        throw new Error("This encrypted file is corrupted or truncated.");
    }

    const originalSize = readUint32BE(bytes, 6);
    const wrappedKeyLength = (bytes[10] << 8) | bytes[11];
    const nameLength = (bytes[12] << 8) | bytes[13];
    const mimeLength = (bytes[14] << 8) | bytes[15];

    if (
        wrappedKeyLength < MIN_WRAPPED_KEY_LENGTH ||
        wrappedKeyLength > MAX_WRAPPED_KEY_LENGTH
    ) {
        throw new Error("This encrypted file has an invalid wrapped key length.");
    }

    if (nameLength < 1 || nameLength > MAX_FILE_NAME_BYTES) {
        throw new Error("This encrypted file has an invalid file name length.");
    }

    if (mimeLength < 1 || mimeLength > MAX_MIME_BYTES) {
        throw new Error("This encrypted file has an invalid file type length.");
    }

    const aadLength =
        FIXED_PREFIX_LENGTH + wrappedKeyLength + nameLength + mimeLength;

    // Check the requested header fits in the bytes we actually have before
    // slicing anything out of them.
    if (bytes.length < aadLength + IV_LENGTH) {
        throw new Error("This encrypted file is corrupted or truncated.");
    }

    if (
        totalLength !== aadLength + IV_LENGTH + originalSize + GCM_TAG_LENGTH
    ) {
        throw new Error(
            "This encrypted file is corrupted or truncated (its length does not match its header)."
        );
    }

    if (originalSize > MAX_ORIGINAL_SIZE) {
        throw new Error(
            `This encrypted file is larger than the ${MAX_ORIGINAL_SIZE / (1024 * 1024)} MB limit.`
        );
    }

    let fileName;
    let mimeType;

    try {
        fileName = strictTextDecoder.decode(
            bytes.subarray(FIXED_PREFIX_LENGTH + wrappedKeyLength, FIXED_PREFIX_LENGTH + wrappedKeyLength + nameLength)
        );
        mimeType = textDecoder.decode(
            bytes.subarray(aadLength - mimeLength, aadLength)
        );
    } catch {
        throw new Error("This encrypted file has a header that is not valid text.");
    }

    if (!fileName || sanitizeFileName(fileName) !== fileName) {
        throw new Error("This encrypted file has an invalid stored file name.");
    }

    if (!PRINTABLE_ASCII.test(mimeType)) {
        throw new Error("This encrypted file has an invalid stored file type.");
    }

    return {
        version,
        originalSize,
        wrappedKeyLength,
        fileName,
        mimeType,
        aadLength,
        ivOffset: aadLength,
        ciphertextOffset: aadLength + IV_LENGTH
    };
}

export {
    SFS2_MAGIC,
    SFS2_VERSION,
    FIXED_PREFIX_LENGTH,
    IV_LENGTH,
    GCM_TAG_LENGTH,
    GCM_TAG_LENGTH_BITS,
    WRAPPED_KEY_LENGTH_2048,
    MIN_WRAPPED_KEY_LENGTH,
    MAX_WRAPPED_KEY_LENGTH,
    MAX_FILE_NAME_BYTES,
    MAX_MIME_BYTES,
    MAX_ORIGINAL_SIZE,
    MAX_CONTAINER_OVERHEAD
};
