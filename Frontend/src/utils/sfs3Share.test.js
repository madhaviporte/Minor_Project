/**
 * Tests for the SFS3 sharing envelope.
 *
 * They run in Node (v20+) with the same Web Crypto API the browser uses:
 *   npm test
 *
 * No network is used: the download helper is given a small stand-in, and the
 * RSA keys are the same kind the app creates.
 */
import test from "node:test";
import assert from "node:assert/strict";

import {
    AES_KEY_BYTES,
    OFFSET_AES_KEY,
    OFFSET_FILE_ID,
    OFFSET_SHA256,
    SFS3_MAGIC,
    SFS3_PAYLOAD_BYTES,
    SFS3_VERSION,
    buildSfs3Payload,
    createSfs3Envelope,
    createSfs3EnvelopeWithVault,
    downloadEncryptedFileForSharing,
    objectIdToBytes,
    parseSfs3Payload,
    sha256ToBytes
} from "./sfs3Share.js";
import { encryptFileSfs2 } from "./sfs2Encryption.js";
import { encryptFile } from "./fileEncryption.js";
import { parseSfs2Header } from "./sfs2Format.js";
import { sha256Hex } from "./integrity.js";

const textDecoder = new TextDecoder();

const FILE_ID = "64b7f0c2a1d3e4f5a6b7c8d9";
const SAMPLE_SHA256 =
    "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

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

function makeKeyBytes() {
    const key = new Uint8Array(AES_KEY_BYTES);

    for (let index = 0; index < AES_KEY_BYTES; index += 1) {
        key[index] = index;
    }

    return key;
}

/**
 * An account key pair shaped like the real one: public key as base64 SPKI and
 * the private key re-imported as a non-extractable "decrypt" key, exactly what
 * KeyProvider holds after unlocking.
 */
async function makeAccountKeys(modulusLength = 2048) {
    const pair = await crypto.subtle.generateKey(
        {
            name: "RSA-OAEP",
            modulusLength,
            publicExponent: new Uint8Array([1, 0, 1]),
            hash: "SHA-256"
        },
        true,
        ["encrypt", "decrypt"]
    );

    const spki = await crypto.subtle.exportKey("spki", pair.publicKey);
    const pkcs8 = await crypto.subtle.exportKey("pkcs8", pair.privateKey);

    const privateKey = await crypto.subtle.importKey(
        "pkcs8",
        pkcs8,
        { name: "RSA-OAEP", hash: "SHA-256" },
        false,
        ["decrypt"]
    );

    return { publicKeyBase64: bytesToBase64(new Uint8Array(spki)), privateKey };
}

/** Encrypt a small file for the owner, like the upload flow does. */
async function makeStoredSfs2(owner, text = "shared secret", name = "shared.txt") {
    const encrypted = await encryptFileSfs2(
        new File([text], name, { type: "text/plain" }),
        owner.publicKeyBase64
    );

    return { bytes: encrypted.bytes, sha256: await sha256Hex(encrypted.bytes) };
}

test("the payload is exactly 81 bytes with the SFS3 magic and version", () => {
    const payload = buildSfs3Payload({
        fileId: FILE_ID,
        encryptedSha256: SAMPLE_SHA256,
        fileKey: makeKeyBytes()
    });

    assert.equal(SFS3_PAYLOAD_BYTES, 81);
    assert.equal(payload.length, 81);
    assert.equal(textDecoder.decode(payload.subarray(0, 4)), SFS3_MAGIC);
    assert.equal(SFS3_MAGIC, "SFS3");
    assert.equal(payload[4], SFS3_VERSION);
    assert.equal(SFS3_VERSION, 1);
});

test("the payload holds the raw file id, the hash and the AES key in the right places", () => {
    const fileKey = makeKeyBytes();

    const payload = buildSfs3Payload({
        fileId: FILE_ID,
        encryptedSha256: SAMPLE_SHA256,
        fileKey
    });

    // File id: 12 raw ObjectId bytes, not the 24 ASCII characters.
    assert.deepEqual(payload.slice(OFFSET_FILE_ID, OFFSET_FILE_ID + 12), objectIdToBytes(FILE_ID));
    assert.equal(OFFSET_FILE_ID, 5);
    assert.deepEqual(
        payload.slice(5, 17),
        new Uint8Array([
            0x64, 0xb7, 0xf0, 0xc2, 0xa1, 0xd3, 0xe4, 0xf5, 0xa6, 0xb7, 0xc8, 0xd9
        ])
    );

    // Hash: 32 raw bytes, not the 64 hex characters.
    assert.deepEqual(payload.slice(OFFSET_SHA256, OFFSET_SHA256 + 32), sha256ToBytes(SAMPLE_SHA256));
    assert.equal(OFFSET_SHA256, 17);

    // AES key: the 32 raw bytes.
    assert.deepEqual(payload.slice(OFFSET_AES_KEY), fileKey);
    assert.equal(OFFSET_AES_KEY, 49);
    assert.equal(OFFSET_AES_KEY + AES_KEY_BYTES, 81);
});

test("the AES key is never stored as text in the payload", () => {
    const payload = buildSfs3Payload({
        fileId: FILE_ID,
        encryptedSha256: SAMPLE_SHA256,
        fileKey: makeKeyBytes()
    });

    // Only the magic is readable text; everything else is raw bytes.
    assert.equal(textDecoder.decode(payload).includes(FILE_ID), false);
    assert.equal(textDecoder.decode(payload).includes(SAMPLE_SHA256), false);
});

test("an invalid file id is rejected", () => {
    for (const fileId of ["", "xyz", FILE_ID.slice(0, 23), `${FILE_ID}0`, 42, null]) {
        assert.throws(
            () =>
                buildSfs3Payload({
                    fileId,
                    encryptedSha256: SAMPLE_SHA256,
                    fileKey: makeKeyBytes()
                }),
            /valid 24-character file id/
        );
    }
});

test("an invalid SHA-256 is rejected", () => {
    for (const hash of ["", "abc", SAMPLE_SHA256.slice(0, 63), `${SAMPLE_SHA256}0`, "z".repeat(64), null]) {
        assert.throws(
            () =>
                buildSfs3Payload({
                    fileId: FILE_ID,
                    encryptedSha256: hash,
                    fileKey: makeKeyBytes()
                }),
            /valid SHA-256 hash/
        );
    }
});

test("a file key that is not 32 bytes is rejected", () => {
    for (const fileKey of [new Uint8Array(31), new Uint8Array(33), null, "0".repeat(32)]) {
        assert.throws(
            () =>
                buildSfs3Payload({
                    fileId: FILE_ID,
                    encryptedSha256: SAMPLE_SHA256,
                    fileKey
                }),
            /exactly 32 bytes/
        );
    }
});

test("the payload reads back with the same id, hash and key", () => {
    const fileKey = makeKeyBytes();
    const payload = buildSfs3Payload({
        fileId: FILE_ID.toUpperCase(),
        encryptedSha256: SAMPLE_SHA256.toUpperCase(),
        fileKey
    });

    const parsed = parseSfs3Payload(payload);

    assert.equal(parsed.version, 1);
    assert.equal(parsed.fileId, FILE_ID);
    assert.equal(parsed.encryptedSha256, SAMPLE_SHA256);
    assert.deepEqual(parsed.fileKey, fileKey);
});

test("a payload with a wrong magic, version or length is refused", () => {
    const payload = buildSfs3Payload({
        fileId: FILE_ID,
        encryptedSha256: SAMPLE_SHA256,
        fileKey: makeKeyBytes()
    });

    const wrongMagic = new Uint8Array(payload);
    wrongMagic[0] = 0x00;
    assert.throws(() => parseSfs3Payload(wrongMagic), /SFS3 magic/);

    const wrongVersion = new Uint8Array(payload);
    wrongVersion[4] = 2;
    assert.throws(() => parseSfs3Payload(wrongVersion), /version/);

    assert.throws(() => parseSfs3Payload(payload.slice(0, 80)), /81 bytes/);
    assert.throws(() => parseSfs3Payload(new Uint8Array(82)), /81 bytes/);
});

test("the envelope is standard base64, as long as the recipient RSA modulus", async () => {
    const owner = await makeAccountKeys();
    const recipient = await makeAccountKeys();
    const stored = await makeStoredSfs2(owner);

    const result = await createSfs3Envelope({
        fileId: FILE_ID,
        encryptedSha256: stored.sha256,
        encryptedBytes: stored.bytes,
        privateKey: owner.privateKey,
        recipientPublicKeyBase64: recipient.publicKeyBase64
    });

    assert.match(result.sfs3Key, /^[A-Za-z0-9+/]+={0,2}$/);
    assert.equal(base64ToBytes(result.sfs3Key).length, 256, "RSA-2048 envelope");
    assert.equal(result.fileId, FILE_ID);
    assert.equal(result.encryptedSha256, stored.sha256);

    // Nothing else is returned: no raw key, no private key.
    assert.deepEqual(Object.keys(result).sort(), [
        "encryptedSha256",
        "fileId",
        "sfs3Key"
    ]);

    // A larger key makes a larger envelope.
    const bigRecipient = await makeAccountKeys(4096);
    const big = await createSfs3Envelope({
        fileId: FILE_ID,
        encryptedSha256: stored.sha256,
        encryptedBytes: stored.bytes,
        privateKey: owner.privateKey,
        recipientPublicKeyBase64: bigRecipient.publicKeyBase64
    });

    assert.equal(base64ToBytes(big.sfs3Key).length, 512, "RSA-4096 envelope");
});

test("the recipient can open the envelope and recover the real file key", async () => {
    const owner = await makeAccountKeys();
    const recipient = await makeAccountKeys();

    const plaintext = "top secret contents for the recipient";
    const stored = await makeStoredSfs2(owner, plaintext, "report.txt");

    const result = await createSfs3Envelope({
        fileId: FILE_ID,
        encryptedSha256: stored.sha256,
        encryptedBytes: stored.bytes,
        privateKey: owner.privateKey,
        recipientPublicKeyBase64: recipient.publicKeyBase64
    });

    // Only the recipient's private key can open the envelope.
    const opened = new Uint8Array(
        await crypto.subtle.decrypt(
            { name: "RSA-OAEP" },
            recipient.privateKey,
            base64ToBytes(result.sfs3Key)
        )
    );

    const parsed = parseSfs3Payload(opened);

    assert.equal(parsed.fileId, FILE_ID);
    assert.equal(parsed.encryptedSha256, stored.sha256);
    assert.equal(parsed.fileKey.length, 32);

    // Prove the recovered key really is the file's AES key: decrypt the SFS2
    // ciphertext with it, the same way the recipient will later.
    const header = parseSfs2Header(stored.bytes, stored.bytes.length);
    const aesKey = await crypto.subtle.importKey(
        "raw",
        parsed.fileKey,
        { name: "AES-GCM", length: 256 },
        false,
        ["decrypt"]
    );

    const decrypted = await crypto.subtle.decrypt(
        {
            name: "AES-GCM",
            iv: stored.bytes.slice(header.ivOffset, header.ivOffset + 12),
            additionalData: stored.bytes.slice(0, header.aadLength),
            tagLength: 128
        },
        aesKey,
        stored.bytes.slice(header.ciphertextOffset)
    );

    assert.equal(textDecoder.decode(decrypted), plaintext);

    parsed.fileKey.fill(0);
    opened.fill(0);
});

test("a different recipient key cannot open the envelope", async () => {
    const owner = await makeAccountKeys();
    const recipient = await makeAccountKeys();
    const other = await makeAccountKeys();
    const stored = await makeStoredSfs2(owner);

    const result = await createSfs3Envelope({
        fileId: FILE_ID,
        encryptedSha256: stored.sha256,
        encryptedBytes: stored.bytes,
        privateKey: owner.privateKey,
        recipientPublicKeyBase64: recipient.publicKeyBase64
    });

    await assert.rejects(() =>
        crypto.subtle.decrypt(
            { name: "RSA-OAEP" },
            other.privateKey,
            base64ToBytes(result.sfs3Key)
        )
    );
});

test("a modified encrypted file is refused before any key is made", async () => {
    const owner = await makeAccountKeys();
    const recipient = await makeAccountKeys();
    const stored = await makeStoredSfs2(owner);

    const tampered = new Uint8Array(stored.bytes);
    tampered[tampered.length - 1] ^= 0x01;

    await assert.rejects(
        () =>
            createSfs3Envelope({
                fileId: FILE_ID,
                encryptedSha256: stored.sha256,
                encryptedBytes: tampered,
                privateKey: owner.privateKey,
                recipientPublicKeyBase64: recipient.publicKeyBase64
            }),
        /SHA-256 check/
    );
});

test("a missing or wrong file id and hash are rejected by the envelope builder", async () => {
    const owner = await makeAccountKeys();
    const recipient = await makeAccountKeys();
    const stored = await makeStoredSfs2(owner);

    const base = {
        fileId: FILE_ID,
        encryptedSha256: stored.sha256,
        encryptedBytes: stored.bytes,
        privateKey: owner.privateKey,
        recipientPublicKeyBase64: recipient.publicKeyBase64
    };

    await assert.rejects(
        () => createSfs3Envelope({ ...base, fileId: "not-an-id" }),
        /24-character file id/
    );
    await assert.rejects(
        () => createSfs3Envelope({ ...base, encryptedSha256: "abc" }),
        /SHA-256 hash/
    );
    await assert.rejects(
        () => createSfs3Envelope({ ...base, privateKey: null }),
        /Unlock your key vault/
    );
    await assert.rejects(
        () => createSfs3Envelope({ ...base, recipientPublicKeyBase64: "" }),
        /no public key/
    );
});

test("only SFS2 files can be shared", async () => {
    const owner = await makeAccountKeys();
    const recipient = await makeAccountKeys();

    const sfs1 = await encryptFile(new File(["old data"], "old.txt"), "password123");
    const sfs1Sha256 = await sha256Hex(sfs1);

    await assert.rejects(
        () =>
            createSfs3Envelope({
                fileId: FILE_ID,
                encryptedSha256: sfs1Sha256,
                encryptedBytes: sfs1,
                privateKey: owner.privateKey,
                recipientPublicKeyBase64: recipient.publicKeyBase64
            }),
        /Only files encrypted with the hybrid format/
    );
});

test("the download helper checks the ciphertext hash before sharing", async () => {
    const bytes = new Uint8Array([1, 2, 3, 4, 5]);
    const sha256 = await sha256Hex(bytes);

    const good = await downloadEncryptedFileForSharing(FILE_ID, async () => ({
        blob: new Blob([bytes]),
        sha256,
        status: "verified"
    }));

    assert.deepEqual(good.bytes, bytes);
    assert.equal(good.sha256, sha256);

    await assert.rejects(
        () =>
            downloadEncryptedFileForSharing(FILE_ID, async () => ({
                blob: new Blob([bytes]),
                sha256: SAMPLE_SHA256,
                status: "verified"
            })),
        /failed its SHA-256 check/
    );

    // Files uploaded before hashes were recorded have no trusted baseline.
    await assert.rejects(
        () =>
            downloadEncryptedFileForSharing(FILE_ID, async () => ({
                blob: new Blob([bytes]),
                sha256: "",
                status: "unverified"
            })),
        /no verified SHA-256 record/
    );
});

test("the encrypted bytes and the input are not changed by sharing", async () => {
    const owner = await makeAccountKeys();
    const recipient = await makeAccountKeys();
    const stored = await makeStoredSfs2(owner);
    const before = new Uint8Array(stored.bytes);

    await createSfs3Envelope({
        fileId: FILE_ID,
        encryptedSha256: stored.sha256,
        encryptedBytes: stored.bytes,
        privateKey: owner.privateKey,
        recipientPublicKeyBase64: recipient.publicKeyBase64
    });

    // Clearing temporary buffers must never touch the downloaded file.
    assert.deepEqual(stored.bytes, before);
    assert.equal(textDecoder.decode(stored.bytes.subarray(0, 4)), "SFS2");
});

/** A stand-in for KeyProvider: `held` is what memory holds after unlock. */
function makeVault(privateKey, password = "vault-password-123") {
    const vault = {
        held: null,
        unlock: async (value) => {
            if (value !== password) {
                throw new Error("Wrong vault password.");
            }

            vault.held = privateKey;
            return privateKey;
        },
        lock: () => {
            vault.held = null;
        }
    };

    return vault;
}

test("sharing can unlock the vault for one task and locks it again", async () => {
    const owner = await makeAccountKeys();
    const recipient = await makeAccountKeys();
    const stored = await makeStoredSfs2(owner);
    const vault = makeVault(owner.privateKey);

    const result = await createSfs3EnvelopeWithVault({
        password: "vault-password-123",
        unlock: vault.unlock,
        lock: vault.lock,
        fileId: FILE_ID,
        encryptedSha256: stored.sha256,
        encryptedBytes: stored.bytes,
        recipientPublicKeyBase64: recipient.publicKeyBase64
    });

    assert.match(result.sfs3Key, /^[A-Za-z0-9+/]+={0,2}$/);
    assert.equal(vault.held, null, "the private key must not stay in memory");
});

test("the vault is locked again even when sharing fails", async () => {
    const owner = await makeAccountKeys();
    const recipient = await makeAccountKeys();
    const stored = await makeStoredSfs2(owner);
    const vault = makeVault(owner.privateKey);

    await assert.rejects(
        () =>
            createSfs3EnvelopeWithVault({
                password: "vault-password-123",
                unlock: vault.unlock,
                lock: vault.lock,
                fileId: FILE_ID,
                encryptedSha256: SAMPLE_SHA256, // not the file's real hash
                encryptedBytes: stored.bytes,
                recipientPublicKeyBase64: recipient.publicKeyBase64
            }),
        /SHA-256 check/
    );

    assert.equal(vault.held, null);
});
