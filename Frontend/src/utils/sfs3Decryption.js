/**
 * Recipient-side decryption of a shared file (Phase 6, Part 5).
 *
 * The sender's browser (see sfs3Share.js) made an 81-byte SFS3 payload with the
 * file's AES key inside it and encrypted that payload with the RECIPIENT's RSA
 * public key. This module does the opposite, for the recipient:
 *
 *   1. fetch the share (the server checks it is active and belongs to us),
 *   2. download the stored ciphertext and check its SHA-256,
 *   3. open the envelope with the recipient's unlocked private key,
 *   4. check every field in the payload (length, magic, version, file id, hash),
 *   5. decrypt the unchanged SFS2 ciphertext with the recovered AES key,
 *   6. check the original file's SHA-256, then save it.
 *
 * Nothing secret goes to the server: not the vault password, not the private
 * key, not the recovered AES key. The server only stores the opaque envelope
 * and the unchanged ciphertext.
 *
 * The SFS2 container is read with sfs2Format.js and decrypted with AES-GCM
 * exactly as sfs2Encryption.js does it, but using the key recovered from the
 * envelope instead of the recipient's RSA key. sfs2Encryption.js and
 * fileEncryption.js are not modified, so SFS1 and SFS2 decryption keep their
 * existing behaviour.
 */

import { detectSfsFormat, parseSfs2Header } from "./sfs2Format.js";
import {
    AES_KEY_BYTES,
    SFS3_PAYLOAD_BYTES,
    parseSfs3Payload
} from "./sfs3Share.js";
import { hashesMatch, isSha256Hex, sha256Hex, shortHash } from "./integrity.js";
import { withVaultKey } from "./vaultSession.js";
import { downloadFile } from "./downloadFile.js";
import { assertMetadataMatches } from "./fileDecryption.js";

const RSA_ALGORITHM = { name: "RSA-OAEP", hash: "SHA-256" };
const AES_KEY_ALGORITHM = { name: "AES-GCM", length: 256 };
const GCM_TAG_LENGTH_BITS = 128;
const IV_LENGTH = 12;

const SHARE_INACTIVE_MESSAGE =
    "This share is no longer active, so the file was not decrypted.";
const SHARE_UNAVAILABLE_MESSAGE =
    "This share could not be found. It may have been revoked, or it does not belong to this account.";

function base64ToBytes(text) {
    const binary = atob(text);
    const bytes = new Uint8Array(binary.length);

    for (let index = 0; index < binary.length; index += 1) {
        bytes[index] = binary.charCodeAt(index);
    }

    return bytes;
}

function toBytes(input) {
    if (input instanceof Uint8Array) {
        return input;
    }

    return new Uint8Array(input);
}

/**
 * Check that the bytes we downloaded are exactly the bytes the server hashed.
 *
 * The hash comes with the download (X-Content-SHA256). A file with no stored
 * hash is refused, because there is then no trusted value to compare with.
 */
export async function verifyCiphertext(encryptedBytes, encryptedSha256) {
    if (!(encryptedBytes instanceof Uint8Array) || encryptedBytes.length === 0) {
        throw new Error("The shared encrypted file is empty or could not be read.");
    }

    const actual = await sha256Hex(encryptedBytes);

    if (!isSha256Hex(encryptedSha256) || !hashesMatch(actual, encryptedSha256)) {
        throw new Error(
            "The downloaded shared file failed its SHA-256 check, so it was not decrypted."
        );
    }

    return actual;
}

/**
 * Open one SFS3 envelope and check everything inside it.
 *
 * `privateKey` is the recipient's unlocked, non-extractable RSA key (the one
 * KeyProvider holds). It stays in this browser.
 *
 * Returns { fileId, encryptedSha256, fileKey }. `fileKey` is a COPY of the raw
 * AES key and must be cleared by the caller (`fileKey.fill(0)`) when it is no
 * longer needed. The temporary 81-byte payload buffer is cleared here in a
 * finally block.
 */
export async function openSfs3Envelope({
    sfs3Key,
    privateKey,
    expectedFileId,
    encryptedSha256
}) {
    if (!privateKey) {
        throw new Error(
            "Unlock your key vault first: your private key is needed to open this share."
        );
    }

    if (typeof sfs3Key !== "string" || !sfs3Key.trim()) {
        throw new Error("This share has no share key, so the file cannot be decrypted.");
    }

    let envelope;

    try {
        envelope = base64ToBytes(sfs3Key.trim());
    } catch {
        throw new Error("The share key is not valid base64, so it cannot be opened.");
    }

    // An RSA-OAEP ciphertext is exactly as long as the recipient's modulus.
    const expectedLength = Math.ceil(privateKey.algorithm.modulusLength / 8);

    if (envelope.length !== expectedLength) {
        throw new Error(
            "The share key has the wrong length for this account's key pair, so it cannot be opened."
        );
    }

    let payload;

    try {
        payload = new Uint8Array(
            await crypto.subtle.decrypt(RSA_ALGORITHM, privateKey, envelope)
        );
    } catch {
        throw new Error(
            "This share key was not encrypted for this account's key pair, so it cannot be opened."
        );
    } finally {
        envelope.fill(0);
    }

    try {
        // parseSfs3Payload checks the exact 81-byte length, the magic and the
        // version before any field is used.
        if (payload.length !== SFS3_PAYLOAD_BYTES) {
            throw new Error(
                `An SFS3 payload must be exactly ${SFS3_PAYLOAD_BYTES} bytes.`
            );
        }

        const parsed = parseSfs3Payload(payload);

        if (expectedFileId && parsed.fileId !== String(expectedFileId).toLowerCase()) {
            throw new Error(
                "The share key belongs to a different file, so the file was not decrypted."
            );
        }

        if (!isSha256Hex(encryptedSha256) || !hashesMatch(parsed.encryptedSha256, encryptedSha256)) {
            throw new Error(
                "The share key does not match this encrypted file, so it was not decrypted."
            );
        }

        return parsed;
    } finally {
        // The payload held the raw AES key: clear it whatever happens.
        payload.fill(0);
    }
}

/**
 * Decrypt SFS2 bytes with a raw 32-byte AES key.
 *
 * This mirrors the AES-GCM step in sfs2Encryption.js: the authenticated header
 * is passed as additional data, so a modified header or ciphertext makes the
 * tag check fail instead of returning wrong content.
 */
async function decryptSfs2WithFileKey(encryptedBytes, fileKey) {
    if (!(fileKey instanceof Uint8Array) || fileKey.length !== AES_KEY_BYTES) {
        throw new Error("The recovered file key has an unexpected length.");
    }

    const header = parseSfs2Header(encryptedBytes, encryptedBytes.length);
    const aesKey = await crypto.subtle.importKey(
        "raw",
        fileKey,
        AES_KEY_ALGORITHM,
        false,
        ["decrypt"]
    );

    try {
        const data = await crypto.subtle.decrypt(
            {
                name: "AES-GCM",
                iv: encryptedBytes.slice(header.ivOffset, header.ivOffset + IV_LENGTH),
                additionalData: encryptedBytes.slice(0, header.aadLength),
                tagLength: GCM_TAG_LENGTH_BITS
            },
            aesKey,
            encryptedBytes.slice(header.ciphertextOffset)
        );

        return {
            data,
            fileName: header.fileName,
            mimeType: header.mimeType,
            originalSize: header.originalSize
        };
    } catch {
        throw new Error(
            "This shared file failed its authentication check. It was modified, or the share key does not belong to it."
        );
    }
}

/**
 * Decrypt one shared file and save it.
 *
 * input:
 *   share              the share from GET /api/shares/:shareId
 *   encryptedBytes     the downloaded SFS2 ciphertext
 *   encryptedSha256    the SHA-256 the server reported for those bytes
 *   privateKey         the recipient's unlocked RSA key
 *   expectedFileId     optional; must match the share's file id
 *   save               optional saver (default: the normal browser download)
 *
 * Returns { data, fileName, mimeType, originalSize, format, encryptedSha256,
 * originalSha256 }. Nothing is saved if any check fails.
 */
export async function decryptSharedFile({
    share,
    encryptedBytes,
    encryptedSha256,
    privateKey,
    expectedFileId,
    save = downloadFile
}) {
    if (!share || typeof share !== "object") {
        throw new Error(SHARE_UNAVAILABLE_MESSAGE);
    }

    if (share.status && share.status !== "active") {
        throw new Error(SHARE_INACTIVE_MESSAGE);
    }

    const fileId = String(expectedFileId || share.fileId || "").toLowerCase();

    if (share.fileId && fileId !== String(share.fileId).toLowerCase()) {
        throw new Error(
            "The requested file does not match this share, so the file was not decrypted."
        );
    }

    const bytes = toBytes(encryptedBytes);

    // 1. The ciphertext must be what the server hashed before anything else.
    const ciphertextSha256 = await verifyCiphertext(bytes, encryptedSha256);

    if (share.encryptedSha256 && !hashesMatch(ciphertextSha256, share.encryptedSha256)) {
        throw new Error(
            "The share's file hash does not match the downloaded ciphertext, so the file was not decrypted."
        );
    }

    // 2. Only an SFS2 container has the authenticated header this code needs.
    if (detectSfsFormat(bytes) !== "sfs2") {
        throw new Error(
            "This shared file is not in the hybrid SFS2 format, so it cannot be decrypted here."
        );
    }

    // 3. Open the envelope and check every field inside it.
    const opened = await openSfs3Envelope({
        sfs3Key: share.sfs3Key,
        privateKey,
        expectedFileId: fileId,
        encryptedSha256: ciphertextSha256
    });

    try {
        const result = await decryptSfs2WithFileKey(bytes, opened.fileKey);

        // The header's own name, type and size must match the stored record.
        assertMetadataMatches(result, share.file);

        // 4. End-to-end check: is this really the file the owner uploaded?
        const originalSha256 = share.file ? share.file.originalSha256 : null;
        let recoveredSha256 = null;

        if (isSha256Hex(originalSha256)) {
            recoveredSha256 = await sha256Hex(result.data);

            if (!hashesMatch(recoveredSha256, originalSha256)) {
                throw new Error(
                    `The decrypted file's SHA-256 (${shortHash(
                        recoveredSha256
                    )}...) does not match the hash recorded at upload (${shortHash(
                        originalSha256
                    )}...), so the file was not saved.`
                );
            }
        }

        const fileName = result.fileName || "shared-file";

        save(result.data, fileName);

        return {
            data: result.data,
            fileName,
            mimeType: result.mimeType,
            originalSize: result.originalSize,
            format: "SFS3",
            encryptedSha256: ciphertextSha256,
            originalSha256: recoveredSha256
        };
    } finally {
        // The recovered raw AES key does not stay in memory.
        opened.fileKey.fill(0);
    }
}

/**
 * Fetch one share and its encrypted bytes.
 *
 * The share is fetched first: the server checks that it is active and belongs
 * to the signed-in user, and answers 404 otherwise. Both fetchers can be
 * supplied by the caller, which keeps this module testable without a network.
 */
export async function fetchSharedFile(
    shareId,
    { fetchShare, downloadShare } = {}
) {
    const getShare =
        fetchShare || (await import("../services/shareService.js")).getReceivedShare;
    const getBytes =
        downloadShare ||
        (await import("../services/shareService.js")).downloadSharedFileWithIntegrity;

    const body = await getShare(shareId);
    const share = body && body.share;

    if (!share || !share.shareId) {
        throw new Error(SHARE_UNAVAILABLE_MESSAGE);
    }

    if (share.status !== "active") {
        throw new Error(SHARE_INACTIVE_MESSAGE);
    }

    if (!share.fileId) {
        throw new Error("This share's file no longer exists, so it was not decrypted.");
    }

    const downloaded = await getBytes(shareId);

    if (!downloaded || !downloaded.blob) {
        throw new Error(SHARE_UNAVAILABLE_MESSAGE);
    }

    const bytes = new Uint8Array(await downloaded.blob.arrayBuffer());

    return {
        share,
        encryptedBytes: bytes,
        encryptedSha256: (downloaded.sha256 || "").toLowerCase(),
        integrityStatus: (downloaded.status || "unknown").toLowerCase()
    };
}

/**
 * The whole recipient operation, with a one-shot vault unlock.
 *
 * This is the existing security pattern (see vaultSession.js): the password
 * unlocks the private key for this one file, and the vault is locked again in a
 * finally block whether the file decrypts or not. The password, the private key
 * and the recovered AES key never leave the browser.
 */
export async function decryptSharedFileWithVault({
    shareId,
    password,
    unlock,
    lock,
    fetchShare,
    downloadShare,
    save = downloadFile
}) {
    // Network work happens before the password is used: a revoked share must
    // not even ask for the vault password.
    const { share, encryptedBytes, encryptedSha256 } = await fetchSharedFile(
        shareId,
        { fetchShare, downloadShare }
    );

    // Cheap checks before unlocking: a damaged download is refused here.
    await verifyCiphertext(encryptedBytes, encryptedSha256);

    if (detectSfsFormat(encryptedBytes) !== "sfs2") {
        throw new Error(
            "This shared file is not in the hybrid SFS2 format, so it cannot be decrypted here."
        );
    }

    return withVaultKey({
        password,
        unlock,
        lock,
        task: (privateKey) =>
            decryptSharedFile({
                share,
                encryptedBytes,
                encryptedSha256,
                privateKey,
                save
            })
    });
}

export { SHARE_INACTIVE_MESSAGE, SHARE_UNAVAILABLE_MESSAGE };
