/**
 * Hybrid file encryption for Secure File Storage (Phase 2B, SFS2).
 *
 * Everything here runs in the browser with the Web Crypto API. Two keys are
 * involved:
 *
 *   - a fresh random AES-256-GCM key for every single file (the "file key"),
 *   - the user's RSA-OAEP public key, which wraps that file key.
 *
 * What is sent to the server: only the finished .sfs bytes, which already
 * contain the AES-wrapped key and the GCM ciphertext. The vault password, the
 * raw AES key and the private key never leave this browser.
 *
 * Decryption uses the private CryptoKey that KeyProvider already unlocked. It
 * is non-extractable and only supports "decrypt", which is exactly what is
 * needed here: RSA-OAEP unwraps the file key, then AES-GCM decrypts the file.
 * The unwrapped file key is imported as a non-extractable AES key and is
 * dropped when the function returns.
 */

import {
    FIXED_PREFIX_LENGTH,
    GCM_TAG_LENGTH_BITS,
    IV_LENGTH,
    MAX_ORIGINAL_SIZE,
    buildSfs2Header,
    parseSfs2Header,
    sanitizeFileName,
    sanitizeMimeType
} from "./sfs2Format.js";

const RSA_ALGORITHM = { name: "RSA-OAEP", hash: "SHA-256" };
const AES_KEY_ALGORITHM = { name: "AES-GCM", length: 256 };

function base64ToBytes(text) {
    const binary = atob(text);
    const bytes = new Uint8Array(binary.length);

    for (let index = 0; index < binary.length; index += 1) {
        bytes[index] = binary.charCodeAt(index);
    }

    return bytes;
}

/**
 * Turn the stored base64 SPKI public key into a CryptoKey that can wrap the
 * per-file AES key. The public key is public, so it can live in page memory.
 */
async function importPublicKey(publicKeyBase64) {
    if (typeof publicKeyBase64 !== "string" || !publicKeyBase64.trim()) {
        throw new Error(
            "This account has no public key yet. Create your key pair before uploading with hybrid encryption."
        );
    }

    try {
        return await crypto.subtle.importKey(
            "spki",
            base64ToBytes(publicKeyBase64.trim()),
            RSA_ALGORITHM,
            false,
            ["encrypt"]
        );
    } catch {
        throw new Error("The stored public key could not be read in this browser.");
    }
}

/**
 * Encrypt one file as SFS2.
 *
 * Returns { bytes, fileName, mimeType, originalSize }. `fileName` and
 * `mimeType` are the sanitised values that were written into the authenticated
 * header - the caller must send exactly those as the upload metadata, or the
 * server will reject the upload as a mismatch.
 */
export async function encryptFileSfs2(file, publicKeyBase64, options = {}) {
    if (!file) {
        throw new Error("Please select a file to encrypt.");
    }

    const originalSize = file.size;

    if (originalSize > MAX_ORIGINAL_SIZE) {
        throw new Error(
            `The file must be ${MAX_ORIGINAL_SIZE / (1024 * 1024)} MB or smaller.`
        );
    }

    const fileName = sanitizeFileName(options.fileName || file.name);
    const mimeType = sanitizeMimeType(options.mimeType || file.type);

    const publicKey = await importPublicKey(publicKeyBase64);
    const fileData = await file.arrayBuffer();

    // A brand new file key for this file only, and a fresh iv: never reused.
    const fileKey = await crypto.subtle.generateKey(AES_KEY_ALGORITHM, true, [
        "encrypt"
    ]);

    const rawKey = new Uint8Array(await crypto.subtle.exportKey("raw", fileKey));
    let wrappedKey;

    try {
        wrappedKey = new Uint8Array(
            await crypto.subtle.encrypt(RSA_ALGORITHM, publicKey, rawKey)
        );
    } finally {
        // The raw key bytes are no longer needed once they are wrapped.
        rawKey.fill(0);
    }

    const header = buildSfs2Header({
        wrappedKey,
        fileName,
        mimeType,
        originalSize: fileData.byteLength
    });

    const iv = crypto.getRandomValues(new Uint8Array(IV_LENGTH));

    const ciphertext = await crypto.subtle.encrypt(
        {
            name: "AES-GCM",
            iv,
            additionalData: header.aad,
            tagLength: GCM_TAG_LENGTH_BITS
        },
        fileKey,
        fileData
    );

    const bytes = new Uint8Array(
        header.aad.length + IV_LENGTH + ciphertext.byteLength
    );

    bytes.set(header.aad, 0);
    bytes.set(iv, header.aad.length);
    bytes.set(new Uint8Array(ciphertext), header.aad.length + IV_LENGTH);

    return {
        bytes,
        fileName: header.fileName,
        mimeType: header.mimeType,
        originalSize: header.originalSize
    };
}

/**
 * Decrypt one SFS2 file with the unlocked private key.
 *
 * Returns { data, fileName, mimeType, originalSize }. Any tampering with the
 * header, the wrapped key or the ciphertext makes the RSA-OAEP unwrap or the
 * GCM tag check fail, so no wrong data is ever returned.
 */
export async function decryptFileSfs2(bytes, privateKey) {
    if (!privateKey) {
        throw new Error(
            "This file is encrypted to your key pair (SFS2). Unlock your key vault to decrypt it."
        );
    }

    const header = parseSfs2Header(bytes, bytes.length);

    const wrappedKey = bytes.slice(
        FIXED_PREFIX_LENGTH,
        FIXED_PREFIX_LENGTH + header.wrappedKeyLength
    );

    let rawKey;

    try {
        rawKey = new Uint8Array(
            await crypto.subtle.decrypt(RSA_ALGORITHM, privateKey, wrappedKey)
        );
    } catch {
        throw new Error(
            "This file was not encrypted for this account's key pair, or it has been modified."
        );
    }

    const fileKey = await crypto.subtle.importKey(
        "raw",
        rawKey,
        AES_KEY_ALGORITHM,
        false,
        ["decrypt"]
    );

    rawKey.fill(0);

    const iv = bytes.slice(header.ivOffset, header.ivOffset + IV_LENGTH);
    const ciphertext = bytes.slice(header.ciphertextOffset);

    let data;

    try {
        data = await crypto.subtle.decrypt(
            {
                name: "AES-GCM",
                iv,
                additionalData: bytes.slice(0, header.aadLength),
                tagLength: GCM_TAG_LENGTH_BITS
            },
            fileKey,
            ciphertext
        );
    } catch {
        throw new Error(
            "This file failed its integrity check. It was modified, or it belongs to a different encryption key."
        );
    }

    return {
        data,
        fileName: header.fileName,
        mimeType: header.mimeType,
        originalSize: header.originalSize
    };
}
