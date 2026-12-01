const fs = require("fs/promises");

const {
    FIXED_HEADER_SIZE,
    MIN_ENCRYPTED_FILE_SIZE,
    hasValidSfsHeader,
    detectSfsFormat
} = require("../utils/sfsFormat");
const {
    HEADER_READ_SIZE,
    getRsaModulusBytes,
    parseSfs2Header
} = require("../utils/sfs2Format");
const { validateUploadMetadata } = require("../utils/validation");
const { removeUploadedTempFile } = require("../services/storageService");

/**
 * Read the first bytes of an uploaded file and confirm it is really an .sfs
 * file written by our frontend. The extension proves nothing, so an invalid
 * upload is deleted here and never becomes part of the stored files.
 *
 * Two containers are accepted:
 *
 *   SFS1  password based, checked exactly as before (7 byte header).
 *   SFS2  hybrid encrypted. Its header is authenticated by AES-GCM, and it
 *         carries the original name, MIME type and size, so those are compared
 *         with the (already sanitised) multipart metadata before the file is
 *         stored. A file whose header disagrees with its record is rejected.
 *
 * The server still cannot decrypt anything: it only reads this public header.
 */

const INVALID_MESSAGE =
    "The uploaded file is not a valid encrypted .sfs file. Encrypt it with this app before uploading.";

async function readStart(filePath, length) {
    const handle = await fs.open(filePath, "r");

    try {
        const buffer = Buffer.alloc(length);
        const { bytesRead } = await handle.read(buffer, 0, length, 0);

        return buffer.subarray(0, bytesRead);
    } finally {
        await handle.close();
    }
}

/** SFS1: unchanged 7 byte header check. */
function checkSfs1(file, head) {
    if (file.size < MIN_ENCRYPTED_FILE_SIZE || head.length < FIXED_HEADER_SIZE) {
        return { ok: false, message: INVALID_MESSAGE };
    }

    if (!hasValidSfsHeader(head.subarray(0, FIXED_HEADER_SIZE))) {
        return { ok: false, message: INVALID_MESSAGE };
    }

    return { ok: true };
}

/**
 * SFS2: validate the container, then require the authenticated header to match
 * the metadata that will be stored next to it.
 */
function checkSfs2(req, head) {
    const metadata = validateUploadMetadata(req.body, req.file.size);

    if (!metadata.ok) {
        return { ok: false, message: metadata.message };
    }

    const parsed = parseSfs2Header(head, req.file.size);

    if (!parsed.ok) {
        return parsed;
    }

    const modulusBytes = getRsaModulusBytes(req.user && req.user.publicKey);

    if (!modulusBytes) {
        return {
            ok: false,
            message:
                "This file is encrypted to a key pair, but your account has none. Create your key pair before uploading it."
        };
    }

    // RSA-OAEP output is exactly as long as the modulus, so a different length
    // means the file key was wrapped for somebody else's key.
    if (parsed.values.wrappedKeyLength !== modulusBytes) {
        return {
            ok: false,
            message:
                "This encrypted file was not wrapped with this account's public key, so it cannot be stored here."
        };
    }

    const { originalName, fileSize, mimeType } = metadata.values;

    if (
        parsed.values.fileName !== originalName ||
        parsed.values.originalSize !== fileSize ||
        parsed.values.mimeType !== mimeType
    ) {
        return {
            ok: false,
            message:
                "The encrypted file's header does not match the uploaded file name, type or size. Encrypt the file again with this app and upload that copy."
        };
    }

    return { ok: true };
}

async function inspectUpload(req) {
    const head = await readStart(
        req.file.path,
        Math.min(HEADER_READ_SIZE, Math.max(req.file.size, 1))
    );

    const format = detectSfsFormat(head);

    if (format === "sfs1") {
        return checkSfs1(req.file, head);
    }

    if (format === "sfs2") {
        return checkSfs2(req, head);
    }

    // Files with no magic bytes are the very old header-less format. They can
    // still be decrypted in the browser, but they cannot be uploaded.
    return { ok: false, message: INVALID_MESSAGE };
}

module.exports = async function validateEncryptedFile(req, res, next) {
    if (!req.file) {
        return next();
    }

    let result;

    try {
        result = await inspectUpload(req);
    } catch {
        result = { ok: false, message: INVALID_MESSAGE };
    }

    if (!result.ok) {
        // Multer already saved the file, so remove it again - including when
        // the header and the upload metadata disagree.
        await removeUploadedTempFile(req.file.path);

        return res.status(400).json({ message: result.message });
    }

    next();
};
