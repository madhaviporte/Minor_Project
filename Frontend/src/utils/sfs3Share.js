/**
 * SFS3 sharing envelopes (Phase 6, Part 4).
 *
 * When a user shares an SFS2 file, the encrypted file itself never changes.
 * Its AES-256 "file key" is already wrapped with the OWNER's RSA public key
 * inside the SFS2 header. To let a second person open it, the owner's browser:
 *
 *   1. downloads the same encrypted bytes the owner would download,
 *   2. checks the ciphertext SHA-256 (the hash the server stored at upload),
 *   3. unwraps the file key with the owner's own private key,
 *   4. writes a small 81-byte message that describes the share,
 *   5. encrypts that message with the RECIPIENT's RSA public key,
 *   6. sends only the base64 of step 5 to the server.
 *
 * The 81-byte message (before RSA encryption):
 *
 *   offset  size  field
 *   0       4     magic "SFS3"
 *   4       1     version (1)
 *   5       12    raw bytes of the MongoDB file id
 *   17      32    SHA-256 of the encrypted file, as raw bytes
 *   49      32    the raw AES-256 file key
 *
 * The server stores the RSA-encrypted envelope and can never read it. The raw
 * AES key, the private key and the vault password never leave the browser.
 *
 * Keep SFS3_PAYLOAD_BYTES in sync with Backend/utils/shareValidation.js.
 * This module does NOT change the SFS1 or SFS2 file formats.
 */

import { detectSfsFormat, parseSfs2Header } from "./sfs2Format.js";
import { hashesMatch, isSha256Hex, sha256Hex } from "./integrity.js";
import { withVaultKey } from "./vaultSession.js";

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

const RSA_ALGORITHM = { name: "RSA-OAEP", hash: "SHA-256" };

const SFS3_MAGIC = "SFS3";
const SFS3_VERSION = 1;

const MAGIC_BYTES = 4;
const VERSION_BYTES = 1;
const FILE_ID_BYTES = 12;
const SHA256_BYTES = 32;
const AES_KEY_BYTES = 32;

const SFS3_PAYLOAD_BYTES =
    MAGIC_BYTES + VERSION_BYTES + FILE_ID_BYTES + SHA256_BYTES + AES_KEY_BYTES; // 81

const OFFSET_VERSION = MAGIC_BYTES;
const OFFSET_FILE_ID = OFFSET_VERSION + VERSION_BYTES; // 5
const OFFSET_SHA256 = OFFSET_FILE_ID + FILE_ID_BYTES; // 17
const OFFSET_AES_KEY = OFFSET_SHA256 + SHA256_BYTES; // 49

// Same sizes as the SFS2 header, where the file key is wrapped.
const SFS2_WRAPPED_KEY_OFFSET = 16;

const OBJECT_ID_PATTERN = /^[0-9a-fA-F]{24}$/;

function bytesToBase64(bytes) {
    let binary = "";

    for (let index = 0; index < bytes.length; index += 1) {
        binary += String.fromCharCode(bytes[index]);
    }

    return btoa(binary);
}

function base64ToBytes(text) {
    const binary = atob(text);
    const bytes = new Uint8Array(binary.length);

    for (let index = 0; index < binary.length; index += 1) {
        bytes[index] = binary.charCodeAt(index);
    }

    return bytes;
}

/** "6f1c...a3" -> 12 raw bytes. Throws for anything else. */
export function objectIdToBytes(fileId) {
    if (typeof fileId !== "string" || !OBJECT_ID_PATTERN.test(fileId)) {
        throw new Error("A valid 24-character file id is required to share a file.");
    }

    const bytes = new Uint8Array(FILE_ID_BYTES);

    for (let index = 0; index < FILE_ID_BYTES; index += 1) {
        bytes[index] = Number.parseInt(fileId.slice(index * 2, index * 2 + 2), 16);
    }

    return bytes;
}

/** A lowercase hex SHA-256 -> 32 raw bytes. Throws for anything else. */
export function sha256ToBytes(value) {
    if (!isSha256Hex(value)) {
        throw new Error("A valid SHA-256 hash is required to share a file.");
    }

    const hex = value.toLowerCase();
    const bytes = new Uint8Array(SHA256_BYTES);

    for (let index = 0; index < SHA256_BYTES; index += 1) {
        bytes[index] = Number.parseInt(hex.slice(index * 2, index * 2 + 2), 16);
    }

    return bytes;
}

/** 32 raw bytes -> lowercase hex. */
function bytesToHex(bytes) {
    return Array.from(bytes)
        .map((byte) => byte.toString(16).padStart(2, "0"))
        .join("");
}

/**
 * Build the exact 81-byte payload that goes inside the RSA envelope.
 *
 * Returns a new Uint8Array, which contains the raw AES key. The caller must
 * clear it with `fill(0)` as soon as it is encrypted.
 */
export function buildSfs3Payload({ fileId, encryptedSha256, fileKey }) {
    if (!(fileKey instanceof Uint8Array) || fileKey.length !== AES_KEY_BYTES) {
        throw new Error("The file key must be exactly 32 bytes.");
    }

    const idBytes = objectIdToBytes(fileId);
    const hashBytes = sha256ToBytes(encryptedSha256);

    const payload = new Uint8Array(SFS3_PAYLOAD_BYTES);

    payload.set(textEncoder.encode(SFS3_MAGIC), 0);
    payload[OFFSET_VERSION] = SFS3_VERSION;
    payload.set(idBytes, OFFSET_FILE_ID);
    payload.set(hashBytes, OFFSET_SHA256);
    payload.set(fileKey, OFFSET_AES_KEY);

    return payload;
}

/**
 * Read an 81-byte SFS3 payload back.
 *
 * Part 4 does not decrypt shared files yet, so this is used by the tests (and
 * by the recipient code when it is written). The returned `fileKey` is a copy,
 * so the caller can clear it without touching the payload.
 */
export function parseSfs3Payload(payload) {
    if (!(payload instanceof Uint8Array) || payload.length !== SFS3_PAYLOAD_BYTES) {
        throw new Error(`An SFS3 payload must be exactly ${SFS3_PAYLOAD_BYTES} bytes.`);
    }

    const magic = textDecoder.decode(payload.subarray(0, MAGIC_BYTES));

    if (magic !== SFS3_MAGIC) {
        throw new Error("This payload does not start with the SFS3 magic.");
    }

    const version = payload[OFFSET_VERSION];

    if (version !== SFS3_VERSION) {
        throw new Error(`Unsupported SFS3 payload version (${version}).`);
    }

    return {
        version,
        fileId: bytesToHex(payload.subarray(OFFSET_FILE_ID, OFFSET_SHA256)),
        encryptedSha256: bytesToHex(
            payload.subarray(OFFSET_SHA256, OFFSET_AES_KEY)
        ),
        fileKey: payload.slice(OFFSET_AES_KEY, OFFSET_AES_KEY + AES_KEY_BYTES)
    };
}

/** Turn the recipient's stored base64 SPKI key into a CryptoKey. */
async function importRecipientKey(publicKeyBase64) {
    if (typeof publicKeyBase64 !== "string" || !publicKeyBase64.trim()) {
        throw new Error(
            "The recipient has no public key, so a share key cannot be made for them."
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
        throw new Error("The recipient's public key could not be read in this browser.");
    }
}

/**
 * Download one stored file for sharing and check its ciphertext SHA-256.
 *
 * Uses the normal integrity-verified download call, so the bytes are the same
 * ones the owner downloads. Returns { bytes, sha256 }. A file with no stored
 * hash (an old upload) cannot be verified, so it is refused instead of shared
 * with an unverified key.
 */
export async function downloadEncryptedFileForSharing(fileId, download) {
    // Loaded only when the caller does not supply its own downloader, so this
    // module can also be tested without a browser or a network.
    const fetchFile =
        download ||
        (await import("../services/fileService.js"))
            .downloadEncryptedFileWithIntegrity;

    const { blob, sha256, status } = await fetchFile(fileId);

    if (status !== "verified" || !isSha256Hex(sha256)) {
        throw new Error(
            "This file has no verified SHA-256 record, so it cannot be shared safely."
        );
    }

    const bytes = new Uint8Array(await blob.arrayBuffer());
    const actual = await sha256Hex(bytes);

    if (!hashesMatch(actual, sha256)) {
        throw new Error(
            "The downloaded encrypted file failed its SHA-256 check, so no share key was made."
        );
    }

    return { bytes, sha256: actual };
}

/**
 * Make an SFS3 envelope for one recipient.
 *
 * input:
 *   fileId                    MongoDB file id (24 hex characters)
 *   encryptedSha256           SHA-256 of the encrypted bytes, from the file record
 *   encryptedBytes            the downloaded SFS2 container
 *   privateKey                the owner's unlocked, non-extractable RSA key
 *   recipientPublicKeyBase64  the recipient's stored public key (base64 SPKI)
 *
 * returns { sfs3Key, fileId, encryptedSha256 }: `sfs3Key` is standard base64
 * and exactly as long as the recipient's RSA modulus. Nothing secret is in it
 * for anyone except the recipient.
 */
export async function createSfs3Envelope({
    fileId,
    encryptedSha256,
    encryptedBytes,
    privateKey,
    recipientPublicKeyBase64
}) {
    if (!(encryptedBytes instanceof Uint8Array) || encryptedBytes.length === 0) {
        throw new Error("The encrypted file is required to share it.");
    }

    if (!privateKey) {
        throw new Error(
            "Unlock your key vault first: your private key is needed to share this file."
        );
    }

    if (!isSha256Hex(encryptedSha256)) {
        throw new Error("A valid SHA-256 hash is required to share a file.");
    }

    // The id is checked before any key work, so a bad request fails early.
    objectIdToBytes(fileId);

    // 1. The bytes must be exactly what the server said it stored.
    const actual = await sha256Hex(encryptedBytes);

    if (!hashesMatch(actual, encryptedSha256)) {
        throw new Error(
            "The encrypted file failed its SHA-256 check, so no share key was made."
        );
    }

    // 2. Only SFS2 files carry a wrapped file key that we can recover.
    if (detectSfsFormat(encryptedBytes) !== "sfs2") {
        throw new Error("Only files encrypted with the hybrid format (SFS2) can be shared.");
    }

    const header = parseSfs2Header(encryptedBytes, encryptedBytes.length);

    // 3. Fail before touching the owner's private key if the recipient's key is
    // unusable.
    const recipientKey = await importRecipientKey(recipientPublicKeyBase64);
    const expectedEnvelopeBytes = Math.ceil(recipientKey.algorithm.modulusLength / 8);

    const wrappedKey = encryptedBytes.slice(
        SFS2_WRAPPED_KEY_OFFSET,
        SFS2_WRAPPED_KEY_OFFSET + header.wrappedKeyLength
    );

    let rawKey;

    try {
        rawKey = new Uint8Array(
            await crypto.subtle.decrypt(RSA_ALGORITHM, privateKey, wrappedKey)
        );
    } catch {
        throw new Error(
            "This file was not encrypted for this account's key pair, so its key cannot be recovered."
        );
    }

    if (rawKey.length !== AES_KEY_BYTES) {
        rawKey.fill(0);
        throw new Error("The recovered file key has an unexpected length.");
    }

    let payload = null;

    try {
        payload = buildSfs3Payload({
            fileId,
            encryptedSha256: actual,
            fileKey: rawKey
        });

        const envelope = new Uint8Array(
            await crypto.subtle.encrypt(RSA_ALGORITHM, recipientKey, payload)
        );

        // The envelope must match the recipient's modulus, or the server would
        // reject it and it could never be opened.
        if (envelope.length !== expectedEnvelopeBytes) {
            throw new Error(
                "The share key has an unexpected length for this recipient's key."
            );
        }

        return {
            sfs3Key: bytesToBase64(envelope),
            fileId: fileId.toLowerCase(),
            encryptedSha256: actual
        };
    } finally {
        // Clear the two buffers that held the raw AES key.
        if (payload) {
            payload.fill(0);
        }

        rawKey.fill(0);
    }
}

/**
 * The same operation as `createSfs3Envelope`, but with a one-shot vault
 * unlock.
 *
 * This matches the existing security pattern (see vaultSession.js): the user
 * types the vault password, the private key is used for this one task, and it
 * is removed from memory again whether the share succeeds or fails. The
 * password never goes to the server.
 */
export async function createSfs3EnvelopeWithVault({
    password,
    unlock,
    lock,
    ...input
}) {
    return withVaultKey({
        password,
        unlock,
        lock,
        task: (privateKey) => createSfs3Envelope({ ...input, privateKey })
    });
}

export {
    SFS3_MAGIC,
    SFS3_VERSION,
    SFS3_PAYLOAD_BYTES,
    FILE_ID_BYTES,
    SHA256_BYTES,
    AES_KEY_BYTES,
    OFFSET_FILE_ID,
    OFFSET_SHA256,
    OFFSET_AES_KEY
};
