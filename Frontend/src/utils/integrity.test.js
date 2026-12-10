/**
 * Tests for the browser-side SHA-256 helpers and the integrity flow they are
 * used in.
 *
 * They run in Node with the same Web Crypto API the browser uses:
 *   npm test
 */
import test from "node:test";
import assert from "node:assert/strict";

import {
    SHA256_PATTERN,
    hashesMatch,
    isSha256Hex,
    sha256Hex,
    shortHash
} from "./integrity.js";
import { encryptFile } from "./fileEncryption.js";
import { decryptStoredFile } from "./fileDecryption.js";
import { encryptFileSfs2, decryptFileSfs2 } from "./sfs2Encryption.js";

const encoder = new TextEncoder();

// A SHA-256 test vector every implementation must reproduce.
const ABC_SHA256 = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

function bytesToBase64(bytes) {
    let binary = "";

    for (let index = 0; index < bytes.length; index += 1) {
        binary += String.fromCharCode(bytes[index]);
    }

    return btoa(binary);
}

async function makeAccountKeys() {
    const pair = await crypto.subtle.generateKey(
        {
            name: "RSA-OAEP",
            modulusLength: 2048,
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

test("sha256Hex matches the published SHA-256 test vector", async () => {
    assert.equal(await sha256Hex(encoder.encode("abc")), ABC_SHA256);
    assert.equal(await sha256Hex(encoder.encode("")), "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
});

test("Files, Blobs, ArrayBuffers and Uint8Arrays hash to the same value", async () => {
    const bytes = encoder.encode("same bytes, four inputs");
    const expected = await sha256Hex(bytes);

    assert.equal(await sha256Hex(new Uint8Array(bytes)), expected);
    assert.equal(await sha256Hex(bytes.buffer), expected);
    assert.equal(await sha256Hex(new Blob([bytes])), expected);
    assert.equal(await sha256Hex(new File([bytes], "note.txt")), expected);
    assert.match(expected, SHA256_PATTERN);
});

test("one changed byte produces a different hash", async () => {
    const original = encoder.encode("integrity matters");
    const changed = encoder.encode("integrity matterz");

    const first = await sha256Hex(original);
    const second = await sha256Hex(changed);

    assert.notEqual(first, second);
    assert.equal(hashesMatch(first, second), false);
    assert.equal(hashesMatch(first, first), true);
});

test("hash comparison is case-insensitive and never matches a missing value", () => {
    const upper = ABC_SHA256.toUpperCase();

    assert.equal(hashesMatch(ABC_SHA256, upper), true);
    assert.equal(hashesMatch(ABC_SHA256, ABC_SHA256.slice(0, 63)), false);
    assert.equal(hashesMatch(ABC_SHA256, null), false);
    assert.equal(hashesMatch(null, null), false);
    assert.equal(hashesMatch("", ""), false);
    assert.equal(hashesMatch("zz".repeat(32), "zz".repeat(32)), false);

    assert.equal(isSha256Hex(ABC_SHA256), true);
    assert.equal(isSha256Hex(upper), true);
    assert.equal(isSha256Hex("abc"), false);
    assert.equal(isSha256Hex(undefined), false);

    assert.equal(shortHash(ABC_SHA256), ABC_SHA256.slice(0, 12));
    assert.equal(shortHash("nope"), "");
});

test("an unsupported input is rejected with a clear message", async () => {
    await assert.rejects(
        () => sha256Hex(42),
        /SHA-256 needs a File, Blob, ArrayBuffer or Uint8Array/
    );
});

test("SFS1 round trip: the recovered plaintext keeps the original hash", async () => {
    const original = new File([encoder.encode("Recover me exactly. \u00e9\u4f60\u597d")], "notes.txt", {
        type: "text/plain"
    });
    const password = "correct horse battery staple";

    // Step 1: hash the original BEFORE encryption, as UploadPanel does.
    const originalSha256 = await sha256Hex(original);

    // Step 2: encrypt, then hash the ciphertext the way the server will.
    const encryptedBytes = await encryptFile(original, password);
    const encryptedSha256 = await sha256Hex(encryptedBytes);

    assert.notEqual(encryptedSha256, originalSha256);

    // Step 3: decrypt, then compare the recovered file with the original hash.
    const result = await decryptStoredFile(
        new File([encryptedBytes], "notes.txt.sfs"),
        { password }
    );
    const recoveredSha256 = await sha256Hex(result.data);

    assert.equal(hashesMatch(recoveredSha256, originalSha256), true);
});

test("SFS2 round trip: wrapped-key encryption keeps the original hash", async () => {
    const keys = await makeAccountKeys();
    const original = new File([encoder.encode("Hybrid payload for integrity")], "hybrid.pdf", {
        type: "application/pdf"
    });

    const originalSha256 = await sha256Hex(original);

    const encrypted = await encryptFileSfs2(original, keys.publicKeyBase64);
    const encryptedSha256 = await sha256Hex(encrypted.bytes);

    assert.notEqual(encryptedSha256, originalSha256);

    const result = await decryptFileSfs2(encrypted.bytes, keys.privateKey);

    assert.equal(hashesMatch(await sha256Hex(result.data), originalSha256), true);
});

test("a single flipped bit in the ciphertext is caught by the hash check", async () => {
    const original = new File([encoder.encode("detect me")], "detect.txt");
    const encryptedBytes = await encryptFile(original, "password123");

    const expected = await sha256Hex(encryptedBytes);

    const tampered = new Uint8Array(encryptedBytes);
    tampered[tampered.length - 1] ^= 0x01;

    assert.equal(hashesMatch(await sha256Hex(tampered), expected), false);
});
