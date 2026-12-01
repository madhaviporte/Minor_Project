/**
 * One entry point for decrypting any stored .sfs file.
 *
 * Two formats exist and both must keep working:
 *
 *   SFS2          hybrid encryption: RSA-wrapped AES key, no password needed,
 *                 decrypted with the private key held by KeyProvider.
 *   SFS1          password based (current format), decrypted by
 *                 fileEncryption.js exactly as before.
 *   SFS1-legacy   the very old header-less files, also handled by
 *                 fileEncryption.js exactly as before.
 *
 * fileEncryption.js is imported here and not modified, so the SFS1 path keeps
 * its existing behaviour and error messages. The metadata comparison below only
 * ever runs for SFS2.
 */

import { decryptFile } from "./fileEncryption.js";
import { decryptFileSfs2 } from "./sfs2Encryption.js";
import { detectSfsFormat, parseSfs2Header } from "./sfs2Format.js";

export const FORMAT_SFS2 = "SFS2";
export const FORMAT_SFS1 = "SFS1";
export const FORMAT_SFS1_LEGACY = "SFS1-legacy";

function describeFormat(detected) {
    if (detected === "sfs2") return FORMAT_SFS2;
    if (detected === "sfs1") return FORMAT_SFS1;
    return FORMAT_SFS1_LEGACY;
}

const PASSWORD_REQUIRED = "PASSWORD_REQUIRED";
const METADATA_MISMATCH =
    "This file's encrypted header does not match its stored record (name, type or size), so it was not decrypted. The file may have been tampered with.";

function mismatchError() {
    const error = new Error(METADATA_MISMATCH);
    error.code = "METADATA_MISMATCH";
    return error;
}

/**
 * Compare the authenticated SFS2 header against the metadata the server has
 * stored for this file.
 *
 * The field names are the real ones from Backend/models/File.js and
 * File.toPublicJSON(): originalName, mimeType and fileSize (the *original*
 * size, not the encrypted size). Only the fields that were actually supplied
 * are compared, so a locally selected file (no server record) is still
 * decryptable.
 */
export function assertMetadataMatches(header, expected) {
    if (!expected) {
        return;
    }

    if (
        typeof expected.originalName === "string" &&
        expected.originalName !== header.fileName
    ) {
        throw mismatchError();
    }

    if (
        typeof expected.mimeType === "string" &&
        expected.mimeType !== header.mimeType
    ) {
        throw mismatchError();
    }

    if (
        expected.fileSize !== undefined &&
        expected.fileSize !== null &&
        Number(expected.fileSize) !== header.originalSize
    ) {
        throw mismatchError();
    }
}

/**
 * Look at a file without decrypting it: which format is it, and (for SFS2)
 * what does its authenticated header say?
 *
 * Used by the UI to decide whether a password is needed before downloading or
 * decrypting anything.
 */
export async function inspectEncryptedFile(encryptedFile) {
    const head = new Uint8Array(
        await encryptedFile.slice(0, 1024).arrayBuffer()
    );
    const detected = detectSfsFormat(head);

    return {
        format: describeFormat(detected),
        header: detected === "sfs2" ? parseSfs2Header(head, encryptedFile.size) : null
    };
}

/**
 * Decrypt a .sfs file of either format.
 *
 *   options.password          SFS1 password (ignored for SFS2)
 *   options.privateKey        unlocked non-extractable RSA key (SFS2 only)
 *   options.expectedMetadata  { originalName, mimeType, fileSize } from the
 *                             server record, checked against the SFS2 header
 *
 * Returns { data, fileName, mimeType, originalSize, format }.
 */
export async function decryptStoredFile(encryptedFile, options = {}) {
    const bytes = new Uint8Array(await encryptedFile.arrayBuffer());
    const detected = detectSfsFormat(bytes);

    if (detected === "sfs2") {
        const result = await decryptFileSfs2(bytes, options.privateKey);

        assertMetadataMatches(result, options.expectedMetadata);

        return { ...result, format: FORMAT_SFS2 };
    }

    // SFS1 (with or without header): unchanged password path.
    if (!options.password) {
        const error = new Error(
            "Please enter the password used to encrypt this file."
        );
        error.code = PASSWORD_REQUIRED;
        throw error;
    }

    const result = await decryptFile(encryptedFile, options.password);

    return {
        data: result.data,
        fileName: result.fileName,
        mimeType: null,
        originalSize: null,
        format: describeFormat(detected)
    };
}
