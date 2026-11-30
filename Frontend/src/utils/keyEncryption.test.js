/**
 * Tests for the vault key encryption helpers (Phase 2A).
 *
 * They run in Node with the same Web Crypto API the browser uses:
 *   npm test
 */
import test from "node:test";
import assert from "node:assert/strict";
import { createPublicKey } from "node:crypto";

import {
    generateKeyPair,
    exportPublicKey,
    encryptPrivateKey,
    decryptPrivateKey,
    PBKDF2_ITERATIONS,
    VAULT_VERSION,
    HEADER_LENGTH,
    SALT_LENGTH,
    IV_LENGTH
} from "./keyEncryption.js";

const VAULT_PASSWORD = "my-vault-password-2026";
const encoder = new TextEncoder();
const decoder = new TextDecoder();

function base64ToBytes(text) {
    const binary = atob(text);
    const bytes = new Uint8Array(binary.length);

    for (let index = 0; index < binary.length; index += 1) {
        bytes[index] = binary.charCodeAt(index);
    }

    return bytes;
}

function bytesToBase64(bytes) {
    return btoa(String.fromCharCode(...bytes));
}

/** Build a blob with a chosen header field, for the negative tests. */
function craftBlob({ magic = "SFSK1", version = 1, iterations = PBKDF2_ITERATIONS } = {}) {
    const bytes = new Uint8Array(60);

    bytes.set(encoder.encode(magic), 0);
    bytes[5] = version;
    new DataView(bytes.buffer).setUint32(6, iterations, false);

    return bytesToBase64(bytes);
}

test("generates a real RSA-OAEP 2048-bit key pair", async () => {
    const { publicKey, privateKey } = await generateKeyPair();
    const exported = await exportPublicKey(publicKey);

    const parsed = createPublicKey({
        key: base64ToBytes(exported),
        format: "der",
        type: "spki"
    });

    assert.equal(parsed.asymmetricKeyType, "rsa");
    assert.equal(parsed.asymmetricKeyDetails.modulusLength, 2048);
    assert.equal(privateKey.algorithm.name, "RSA-OAEP");
    assert.match(exported, /^[A-Za-z0-9+/]+={0,2}$/);
});

test("the vault password unlocks a private key that decrypts again", async () => {
    const { publicKey, privateKey } = await generateKeyPair();

    const blob = await encryptPrivateKey(privateKey, VAULT_PASSWORD);
    const unlocked = await decryptPrivateKey(blob, VAULT_PASSWORD);

    const message = encoder.encode("confidential payload for Phase 2B");

    const ciphertext = await crypto.subtle.encrypt(
        { name: "RSA-OAEP" },
        publicKey,
        message
    );

    const decrypted = await crypto.subtle.decrypt(
        { name: "RSA-OAEP" },
        unlocked,
        ciphertext
    );

    assert.equal(decoder.decode(decrypted), "confidential payload for Phase 2B");
});

test("an unlocked private key cannot be exported from the page", async () => {
    const { privateKey } = await generateKeyPair();
    const blob = await encryptPrivateKey(privateKey, VAULT_PASSWORD);
    const unlocked = await decryptPrivateKey(blob, VAULT_PASSWORD);

    assert.equal(unlocked.extractable, false, "must stay non-extractable");
    assert.deepEqual(unlocked.usages, ["decrypt"]);

    await assert.rejects(() => crypto.subtle.exportKey("pkcs8", unlocked));
});

test("writes an SFSK1 header with the version and iteration count", async () => {
    const { privateKey } = await generateKeyPair();
    const blob = await encryptPrivateKey(privateKey, VAULT_PASSWORD);

    const bytes = base64ToBytes(blob);

    assert.equal(decoder.decode(bytes.subarray(0, 5)), "SFSK1");
    assert.equal(bytes[5], VAULT_VERSION);
    assert.equal(
        new DataView(bytes.buffer).getUint32(6, false),
        PBKDF2_ITERATIONS
    );

    // 2048-bit PKCS#8 is about 1218 bytes, plus header, salt, iv and tag.
    const payloadLength =
        bytes.length - HEADER_LENGTH - SALT_LENGTH - IV_LENGTH - 16;
    assert.ok(payloadLength > 1000, "the encrypted payload should hold the key");
    assert.ok(payloadLength < 1400);
});

test("uses a fresh salt and IV for every blob", async () => {
    const { privateKey } = await generateKeyPair();

    const first = base64ToBytes(await encryptPrivateKey(privateKey, VAULT_PASSWORD));
    const second = base64ToBytes(await encryptPrivateKey(privateKey, VAULT_PASSWORD));

    const firstSalt = first.subarray(HEADER_LENGTH, HEADER_LENGTH + SALT_LENGTH);
    const secondSalt = second.subarray(HEADER_LENGTH, HEADER_LENGTH + SALT_LENGTH);

    assert.notDeepEqual(firstSalt, secondSalt);
    assert.notDeepEqual(
        first.subarray(HEADER_LENGTH + SALT_LENGTH, HEADER_LENGTH + SALT_LENGTH + IV_LENGTH),
        second.subarray(HEADER_LENGTH + SALT_LENGTH, HEADER_LENGTH + SALT_LENGTH + IV_LENGTH)
    );
});

test("the blob does not contain the vault password or the raw key", async () => {
    const { privateKey } = await generateKeyPair();
    const pkcs8 = new Uint8Array(await crypto.subtle.exportKey("pkcs8", privateKey));
    const blob = await encryptPrivateKey(privateKey, VAULT_PASSWORD);

    assert.equal(blob.includes(VAULT_PASSWORD), false);
    assert.equal(blob.includes(bytesToBase64(pkcs8).slice(0, 40)), false);
});

test("rejects a wrong vault password", async () => {
    const { privateKey } = await generateKeyPair();
    const blob = await encryptPrivateKey(privateKey, VAULT_PASSWORD);

    await assert.rejects(
        () => decryptPrivateKey(blob, "wrong-vault-password"),
        /Wrong vault password/
    );
});

test("rejects a modified blob", async () => {
    const { privateKey } = await generateKeyPair();
    const original = base64ToBytes(await encryptPrivateKey(privateKey, VAULT_PASSWORD));

    // Flip a byte inside the salt: the derived key changes, so GCM fails.
    const saltTampered = new Uint8Array(original);
    saltTampered[HEADER_LENGTH] ^= 0xff;

    await assert.rejects(
        () => decryptPrivateKey(bytesToBase64(saltTampered), VAULT_PASSWORD),
        /Wrong vault password/
    );

    // Flip a byte inside the ciphertext.
    const bodyTampered = new Uint8Array(original);
    bodyTampered[bodyTampered.length - 1] ^= 0xff;

    await assert.rejects(
        () => decryptPrivateKey(bytesToBase64(bodyTampered), VAULT_PASSWORD),
        /Wrong vault password/
    );
});

test("refuses a short vault password when creating keys", async () => {
    const { privateKey } = await generateKeyPair();

    await assert.rejects(
        () => encryptPrivateKey(privateKey, "short"),
        /at least 8 characters/
    );
});

test("rejects values that are not valid SFSK1 blobs", async () => {
    await assert.rejects(() => decryptPrivateKey("", VAULT_PASSWORD), /no encrypted key/);
    await assert.rejects(
        () => decryptPrivateKey("not base64 !!", VAULT_PASSWORD),
        /not valid base64/
    );
    await assert.rejects(
        () => decryptPrivateKey(bytesToBase64(new Uint8Array(20)), VAULT_PASSWORD),
        /too short/
    );
    await assert.rejects(
        () => decryptPrivateKey(craftBlob({ magic: "SFSX1" }), VAULT_PASSWORD),
        /not an SFSK1 blob/
    );
    await assert.rejects(
        () => decryptPrivateKey(craftBlob({ version: 9 }), VAULT_PASSWORD),
        /Unsupported key blob version/
    );
    await assert.rejects(
        () => decryptPrivateKey(craftBlob({ iterations: 1000 }), VAULT_PASSWORD),
        /invalid iteration count/
    );
});

test("rejects an empty vault password when unlocking", async () => {
    const { privateKey } = await generateKeyPair();
    const blob = await encryptPrivateKey(privateKey, VAULT_PASSWORD);

    await assert.rejects(() => decryptPrivateKey(blob, ""), /enter your vault password/);
});
