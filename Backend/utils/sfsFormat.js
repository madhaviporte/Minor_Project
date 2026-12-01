/**
 * Description of the browser-side .sfs file format.
 *
 * The browser writes this header before the encrypted bytes:
 *
 *   "SFS1" | version (1 byte) | name length (2 bytes, big-endian)
 *   | original file name (UTF-8) | salt (16) | iv (12) | ciphertext + GCM tag
 *
 * The server cannot decrypt anything, it only checks that an uploaded file
 * really starts with this header.
 *
 * Keep these values in sync with Frontend/src/utils/fileEncryption.js.
 *
 * Phase 2B added a second container, SFS2 (see utils/sfs2Format.js). Both are
 * recognised here so the upload middleware can pick the right check.
 */

const SFS_MAGIC = "SFS1";
const SFS2_MAGIC = "SFS2";
const SFS_VERSION = 1;
const FIXED_HEADER_SIZE = 7;

const SALT_SIZE = 16;
const IV_SIZE = 12;
const GCM_TAG_SIZE = 16;
const MAX_FILE_NAME_BYTES = 255;

// Smallest possible valid file: header + salt + iv + empty payload + tag.
const MIN_ENCRYPTED_FILE_SIZE =
    FIXED_HEADER_SIZE + SALT_SIZE + IV_SIZE + GCM_TAG_SIZE;

/**
 * @param {Buffer} buffer first bytes of the uploaded file (7 bytes is enough)
 */
function hasValidSfsHeader(buffer) {
    if (!buffer || buffer.length < FIXED_HEADER_SIZE) {
        return false;
    }

    if (buffer.subarray(0, 4).toString("ascii") !== SFS_MAGIC) {
        return false;
    }

    if (buffer[4] !== SFS_VERSION) {
        return false;
    }

    const nameLength = buffer.readUInt16BE(5);
    return nameLength <= MAX_FILE_NAME_BYTES;
}

/**
 * Which container does this start of a file belong to?
 *
 *   "sfs2"    hybrid encrypted (Phase 2B)
 *   "sfs1"    password encrypted with a header
 *   "legacy"  the very old header-less format (decrypt only, never uploaded)
 *   "unknown" too short to tell
 *
 * @param {Buffer} buffer first bytes of the uploaded file (4 is enough)
 */
function detectSfsFormat(buffer) {
    if (!buffer || buffer.length < 4) {
        return "unknown";
    }

    const magic = buffer.subarray(0, 4).toString("ascii");

    if (magic === SFS2_MAGIC) {
        return "sfs2";
    }

    if (magic === SFS_MAGIC) {
        return "sfs1";
    }

    return "legacy";
}

module.exports = {
    SFS_MAGIC,
    SFS2_MAGIC,
    detectSfsFormat,
    SFS_VERSION,
    FIXED_HEADER_SIZE,
    SALT_SIZE,
    IV_SIZE,
    GCM_TAG_SIZE,
    MAX_FILE_NAME_BYTES,
    MIN_ENCRYPTED_FILE_SIZE,
    hasValidSfsHeader
};
