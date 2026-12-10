/**
 * Tests for recipient-side SFS3 decryption (Phase 6, Part 5).
 *
 * They run in Node (v20+) with the same Web Crypto API the browser uses:
 *   npm test
 *
 * No network is used: the share fetch, the ciphertext download and the save
 * step are small stand-ins. The RSA keys are the same kind the app creates.
 */
import test from "node:test";
import assert from "node:assert/strict";

import {
    decryptSharedFile,
    decryptSharedFileWithVault,
    fetchSharedFile,
    openSfs3Envelope,
    verifyCiphertext
} from "./sfs3Decryption.js";
import {
    buildSfs3Payload,
    createSfs3Envelope,
    objectIdToBytes,
    sha256ToBytes
} from "./sfs3Share.js";
import { encryptFileSfs2 } from "./sfs2Encryption.js";
import { sha256Hex } from "./integrity.js";

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

const FILE_ID = "64b7f0c2a1d3e4f5a6b7c8d9";
const OTHER_FILE_ID = "64b7f0c2a1d3e4f5a6b7c8da";
const SHARE_ID = "66c1f0c2a1d3e4f5a6b7c8d9";
const OTHER_SHA256 =
    "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

const RSA_ALGORITHM = { name: "RSA-OAEP", hash: "SHA-256" };

function bytesToBase64(bytes) {
    let binary = "";

    for (let index = 0; index < bytes.length; index += 1) {
        binary += String.fromCharCode(bytes[index]);
    }

    return btoa(binary);
}

/** An account key pair shaped like the real one after unlocking. */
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
        RSA_ALGORITHM,
        false,
        ["decrypt"]
    );

    return {
        publicKey: pair.publicKey,
        publicKeyBase64: bytesToBase64(new Uint8Array(spki)),
        privateKey
    };
}

/**
 * The state a real recipient has: the owner's uploaded SFS2 file, the share row
 * the server would return, and the recipient's own private key.
 */
async function makeFixture({ plaintext = "shared secret", name = "shared.txt" } = {}) {
    const owner = await makeAccountKeys();
    const recipient = await makeAccountKeys();

    const encrypted = await encryptFileSfs2(
        new File([plaintext], name, { type: "text/plain" }),
        owner.publicKeyBase64
    );

    const encryptedSha256 = await sha256Hex(encrypted.bytes);
    const originalSha256 = await sha256Hex(textEncoder.encode(plaintext));

    const envelope = await createSfs3Envelope({
        fileId: FILE_ID,
        encryptedSha256,
        encryptedBytes: encrypted.bytes,
        privateKey: owner.privateKey,
        recipientPublicKeyBase64: recipient.publicKeyBase64
    });

    const share = {
        shareId: SHARE_ID,
        fileId: FILE_ID,
        status: "active",
        sfs3Key: envelope.sfs3Key,
        file: {
            fileId: FILE_ID,
            originalName: encrypted.fileName,
            mimeType: encrypted.mimeType,
            fileSize: encrypted.originalSize,
            encryptedSha256,
            originalSha256
        }
    };

    return {
        owner,
        recipient,
        bytes: encrypted.bytes,
        encryptedSha256,
        originalSha256,
        share,
        plaintext
    };
}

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

/** What the share service would return for a good share. */
function makeFetchers(fixture, overrides = {}) {
    return {
        fetchShare: async () => ({ share: fixture.share, ...overrides.share }),
        downloadShare: async () => ({
            blob: new Blob([fixture.bytes]),
            sha256: fixture.encryptedSha256,
            status: "verified"
        }),
        ...overrides.fetchers
    };
}

/** Encrypt a hand-made 81-byte payload for the recipient, like the server holds. */
async function sealPayload(recipient, payload) {
    const envelope = await crypto.subtle.encrypt(
        RSA_ALGORITHM,
        recipient.publicKey,
        payload
    );

    return bytesToBase64(new Uint8Array(envelope));
}

/** A key that is not the file's key, to force an AES-GCM failure. */
function wrongKey() {
    const key = new Uint8Array(32);

    for (let index = 0; index < 32; index += 1) {
        key[index] = 0xff - index;
    }

    return key;
}

test("the valid recipient decrypts the shared file and saves it", async () => {
    const fixture = await makeFixture({
        plaintext: "quarterly numbers, do not leak",
        name: "numbers.txt"
    });

    const saved = [];
    const vault = makeVault(fixture.recipient.privateKey);

    const result = await decryptSharedFileWithVault({
        shareId: SHARE_ID,
        password: "vault-password-123",
        unlock: vault.unlock,
        lock: vault.lock,
        ...makeFetchers(fixture),
        save: (data, fileName) => saved.push({ data, fileName })
    });

    assert.equal(textDecoder.decode(result.data), "quarterly numbers, do not leak");
    assert.equal(result.fileName, "numbers.txt");
    assert.equal(result.format, "SFS3");
    assert.equal(result.encryptedSha256, fixture.encryptedSha256);
    assert.equal(result.originalSha256, fixture.originalSha256);

    assert.equal(saved.length, 1);
    assert.equal(saved[0].fileName, "numbers.txt");
    assert.equal(textDecoder.decode(saved[0].data), "quarterly numbers, do not leak");

    // The vault is locked again after the file was decrypted.
    assert.equal(vault.held, null);
});

test("a wrong recipient private key cannot open the envelope", async () => {
    const fixture = await makeFixture();
    const stranger = await makeAccountKeys();

    await assert.rejects(
        () =>
            decryptSharedFile({
                share: fixture.share,
                encryptedBytes: fixture.bytes,
                encryptedSha256: fixture.encryptedSha256,
                privateKey: stranger.privateKey,
                save: () => {
                    throw new Error("must not save");
                }
            }),
        /was not encrypted for this account's key pair/
    );
});

test("the vault is locked again when decryption fails", async () => {
    const fixture = await makeFixture();
    const stranger = await makeAccountKeys();
    const vault = makeVault(stranger.privateKey);

    await assert.rejects(
        () =>
            decryptSharedFileWithVault({
                shareId: SHARE_ID,
                password: "vault-password-123",
                unlock: vault.unlock,
                lock: vault.lock,
                ...makeFetchers(fixture),
                save: () => {
                    throw new Error("must not save");
                }
            }),
        /was not encrypted for this account's key pair/
    );

    assert.equal(vault.held, null);
});

test("an envelope that is not 81 bytes after opening is refused", async () => {
    const fixture = await makeFixture();
    const payload = buildSfs3Payload({
        fileId: FILE_ID,
        encryptedSha256: fixture.encryptedSha256,
        fileKey: wrongKey()
    });

    const share = {
        ...fixture.share,
        sfs3Key: await sealPayload(fixture.recipient, payload.slice(0, 80))
    };

    await assert.rejects(
        () =>
            decryptSharedFile({
                share,
                encryptedBytes: fixture.bytes,
                encryptedSha256: fixture.encryptedSha256,
                privateKey: fixture.recipient.privateKey,
                save: () => {}
            }),
        /exactly 81 bytes/
    );
});

test("an envelope with a wrong magic or version is refused", async () => {
    const fixture = await makeFixture();

    const goodPayload = buildSfs3Payload({
        fileId: FILE_ID,
        encryptedSha256: fixture.encryptedSha256,
        fileKey: wrongKey()
    });

    const wrongMagic = new Uint8Array(goodPayload);
    wrongMagic[0] = 0x00;

    const wrongVersion = new Uint8Array(goodPayload);
    wrongVersion[4] = 9;

    for (const [payload, pattern] of [
        [wrongMagic, /SFS3 magic/],
        [wrongVersion, /version/]
    ]) {
        const share = {
            ...fixture.share,
            sfs3Key: await sealPayload(fixture.recipient, payload)
        };

        await assert.rejects(
            () =>
                decryptSharedFile({
                    share,
                    encryptedBytes: fixture.bytes,
                    encryptedSha256: fixture.encryptedSha256,
                    privateKey: fixture.recipient.privateKey,
                    save: () => {}
                }),
            pattern
        );
    }
});

test("a share key for a different file id is refused", async () => {
    const fixture = await makeFixture();

    const envelope = await createSfs3Envelope({
        fileId: OTHER_FILE_ID,
        encryptedSha256: fixture.encryptedSha256,
        encryptedBytes: fixture.bytes,
        privateKey: fixture.owner.privateKey,
        recipientPublicKeyBase64: fixture.recipient.publicKeyBase64
    });

    await assert.rejects(
        () =>
            decryptSharedFile({
                share: { ...fixture.share, sfs3Key: envelope.sfs3Key },
                encryptedBytes: fixture.bytes,
                encryptedSha256: fixture.encryptedSha256,
                privateKey: fixture.recipient.privateKey,
                save: () => {}
            }),
        /belongs to a different file/
    );
});

test("a share key with a different ciphertext hash is refused", async () => {
    const fixture = await makeFixture();

    // The sender helper refuses a wrong hash itself, so the envelope is built
    // by hand here to imitate a hostile server.
    const payload = buildSfs3Payload({
        fileId: FILE_ID,
        encryptedSha256: OTHER_SHA256,
        fileKey: wrongKey()
    });
    const sealed = await sealPayload(fixture.recipient, payload);

    await assert.rejects(
        () =>
            decryptSharedFile({
                share: { ...fixture.share, sfs3Key: sealed },
                encryptedBytes: fixture.bytes,
                encryptedSha256: fixture.encryptedSha256,
                privateKey: fixture.recipient.privateKey,
                save: () => {}
            }),
        /does not match this encrypted file/
    );
});

test("tampered ciphertext fails before any key is opened", async () => {
    const fixture = await makeFixture();
    const tampered = new Uint8Array(fixture.bytes);
    tampered[tampered.length - 1] ^= 0x01;

    await assert.rejects(
        () => verifyCiphertext(tampered, fixture.encryptedSha256),
        /failed its SHA-256 check/
    );

    await assert.rejects(
        () =>
            decryptSharedFile({
                share: fixture.share,
                encryptedBytes: tampered,
                encryptedSha256: fixture.encryptedSha256,
                privateKey: fixture.recipient.privateKey,
                save: () => {}
            }),
        /failed its SHA-256 check/
    );
});

test("another file with the same hash but a wrong AES key fails AES-GCM", async () => {
    const fixture = await makeFixture();

    const payload = buildSfs3Payload({
        fileId: FILE_ID,
        encryptedSha256: fixture.encryptedSha256,
        fileKey: wrongKey()
    });

    const sealed = await sealPayload(fixture.recipient, payload);

    await assert.rejects(
        () =>
            decryptSharedFile({
                share: { ...fixture.share, sfs3Key: sealed },
                encryptedBytes: fixture.bytes,
                encryptedSha256: fixture.encryptedSha256,
                privateKey: fixture.recipient.privateKey,
                save: () => {}
            }),
        /failed its authentication check/
    );
});

test("a recovered file whose original SHA-256 does not match is not saved", async () => {
    const fixture = await makeFixture();

    const saved = [];

    await assert.rejects(
        () =>
            decryptSharedFile({
                share: {
                    ...fixture.share,
                    file: { ...fixture.share.file, originalSha256: OTHER_SHA256 }
                },
                encryptedBytes: fixture.bytes,
                encryptedSha256: fixture.encryptedSha256,
                privateKey: fixture.recipient.privateKey,
                save: (data, name) => saved.push({ data, name })
            }),
        /does not match the hash recorded at upload/
    );

    assert.equal(saved.length, 0);
});

test("an inactive share is not decrypted", async () => {
    const fixture = await makeFixture();
    const saved = [];

    await assert.rejects(
        () =>
            decryptSharedFile({
                share: { ...fixture.share, status: "revoked" },
                encryptedBytes: fixture.bytes,
                encryptedSha256: fixture.encryptedSha256,
                privateKey: fixture.recipient.privateKey,
                save: (data, name) => saved.push({ data, name })
            }),
        /no longer active/
    );

    assert.equal(saved.length, 0);
});

test("a revoked or other user's share is refused by the backend and never unlocked", async () => {
    const fixture = await makeFixture();
    const vault = makeVault(fixture.recipient.privateKey);
    let unlockCalls = 0;

    const notFound = new Error("Share not found.");
    notFound.status = 404;

    await assert.rejects(
        () =>
            decryptSharedFileWithVault({
                shareId: SHARE_ID,
                password: "vault-password-123",
                unlock: (password) => {
                    unlockCalls += 1;
                    return vault.unlock(password);
                },
                lock: vault.lock,
                fetchShare: async () => {
                    throw notFound;
                },
                downloadShare: async () => {
                    throw new Error("must not download");
                },
                save: () => {}
            }),
        /Share not found/
    );

    // No password was used for a share the server would not return.
    assert.equal(unlockCalls, 0);
    assert.equal(vault.held, null);
});

test("a share whose download fails is refused before unlocking", async () => {
    const fixture = await makeFixture();
    const vault = makeVault(fixture.recipient.privateKey);

    await assert.rejects(
        () =>
            decryptSharedFileWithVault({
                shareId: SHARE_ID,
                password: "vault-password-123",
                unlock: vault.unlock,
                lock: vault.lock,
                fetchShare: async () => ({ share: fixture.share }),
                downloadShare: async () => {
                    throw new Error("Download failed (HTTP 500).");
                },
                save: () => {}
            }),
        /HTTP 500/
    );

    assert.equal(vault.held, null);
});

test("fetchSharedFile checks the share before downloading it", async () => {
    const fixture = await makeFixture();
    let downloaded = 0;

    const good = await fetchSharedFile(SHARE_ID, {
        fetchShare: async () => ({ share: fixture.share }),
        downloadShare: async () => {
            downloaded += 1;
            return {
                blob: new Blob([fixture.bytes]),
                sha256: fixture.encryptedSha256,
                status: "verified"
            };
        }
    });

    assert.equal(good.share.shareId, SHARE_ID);
    assert.equal(good.encryptedBytes.length, fixture.bytes.length);
    assert.equal(good.encryptedSha256, fixture.encryptedSha256);
    assert.equal(downloaded, 1);

    await assert.rejects(
        () =>
            fetchSharedFile(SHARE_ID, {
                fetchShare: async () => ({ share: { ...fixture.share, status: "revoked" } }),
                downloadShare: async () => {
                    throw new Error("must not download");
                }
            }),
        /no longer active/
    );

    await assert.rejects(
        () =>
            fetchSharedFile(SHARE_ID, {
                fetchShare: async () => ({ message: "ok" }),
                downloadShare: async () => {
                    throw new Error("must not download");
                }
            }),
        /could not be found/
    );
});

test("openSfs3Envelope returns the file id, hash and a 32-byte file key", async () => {
    const fixture = await makeFixture();

    const opened = await openSfs3Envelope({
        sfs3Key: fixture.share.sfs3Key,
        privateKey: fixture.recipient.privateKey,
        expectedFileId: FILE_ID,
        encryptedSha256: fixture.encryptedSha256
    });

    assert.equal(opened.fileId, FILE_ID);
    assert.equal(opened.encryptedSha256, fixture.encryptedSha256);
    assert.equal(opened.fileKey.length, 32);

    opened.fileKey.fill(0);
});

test("an envelope of the wrong length or invalid base64 is refused", async () => {
    const fixture = await makeFixture();
    const payload = buildSfs3Payload({
        fileId: FILE_ID,
        encryptedSha256: fixture.encryptedSha256,
        fileKey: wrongKey()
    });

    await assert.rejects(
        () =>
            openSfs3Envelope({
                sfs3Key: bytesToBase64(payload), // 81 bytes, not an RSA block
                privateKey: fixture.recipient.privateKey,
                expectedFileId: FILE_ID,
                encryptedSha256: fixture.encryptedSha256
            }),
        /wrong length for this account's key pair/
    );

    await assert.rejects(
        () =>
            openSfs3Envelope({
                sfs3Key: "not base64!!",
                privateKey: fixture.recipient.privateKey,
                expectedFileId: FILE_ID,
                encryptedSha256: fixture.encryptedSha256
            }),
        /not valid base64/
    );
});

test("the payload built for the test holds the raw id, not its text", () => {
    // Guards against a future change that would make the file id encoding
    // inconsistent between the sender and the recipient.
    const fileKey = wrongKey();
    const payload = buildSfs3Payload({
        fileId: FILE_ID,
        encryptedSha256: OTHER_SHA256,
        fileKey
    });

    assert.deepEqual(payload.slice(5, 17), objectIdToBytes(FILE_ID));
    assert.deepEqual(payload.slice(17, 49), sha256ToBytes(OTHER_SHA256));
    assert.deepEqual(payload.slice(49), fileKey);
});
