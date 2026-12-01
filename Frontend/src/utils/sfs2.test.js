/**
 * Tests for the SFS2 hybrid encryption helpers and the decryption dispatcher.
 *
 * They run in Node (v20+) with the same Web Crypto API the browser uses:
 *   npm test
 */
import test from "node:test";
import assert from "node:assert/strict";

import { encryptFile } from "./fileEncryption.js";
import {
    FORMAT_SFS1,
    FORMAT_SFS1_LEGACY,
    FORMAT_SFS2,
    decryptStoredFile,
    inspectEncryptedFile
} from "./fileDecryption.js";
import { encryptFileSfs2, decryptFileSfs2 } from "./sfs2Encryption.js";
import { detectSfsFormat, parseSfs2Header } from "./sfs2Format.js";

const textDecoder = new TextDecoder();

function bytesToBase64(bytes) {
    let binary = "";
    for (let index = 0; index < bytes.length; index += 1) {
        binary += String.fromCharCode(bytes[index]);
    }
    return btoa(binary);
}

/**
 * A key pair shaped like the real one: public key exported as base64 SPKI, and
 * the private key re-imported as a non-extractable "decrypt" key, which is what
 * KeyProvider holds after unlocking.
 */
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

function asSfsFile(bytes, name = "file.sfs") {
    return new File([bytes], name, { type: "application/octet-stream" });
}

function makeBinaryBytes(size = 4096) {
    const bytes = new Uint8Array(size);
    for (let index = 0; index < size; index += 1) {
        bytes[index] = index % 256;
    }
    return bytes;
}

// The old .sfs format: salt + iv + ciphertext, with no header at all.
async function encryptLegacyFormat(text, password) {
    const encoder = new TextEncoder();
    const salt = crypto.getRandomValues(new Uint8Array(16));
    const iv = crypto.getRandomValues(new Uint8Array(12));

    const passwordKey = await crypto.subtle.importKey(
        "raw",
        encoder.encode(password),
        "PBKDF2",
        false,
        ["deriveKey"]
    );

    const key = await crypto.subtle.deriveKey(
        { name: "PBKDF2", salt, iterations: 310000, hash: "SHA-256" },
        passwordKey,
        { name: "AES-GCM", length: 256 },
        false,
        ["encrypt"]
    );

    const ciphertext = new Uint8Array(
        await crypto.subtle.encrypt(
            { name: "AES-GCM", iv },
            key,
            encoder.encode(text)
        )
    );

    const result = new Uint8Array(16 + 12 + ciphertext.length);
    result.set(salt, 0);
    result.set(iv, 16);
    result.set(ciphertext, 28);
    return result;
}

test("SFS2 round-trips a text file with its name, type and size", async () => {
    const keys = await makeAccountKeys();
    const original = "Secure File Storage hybrid test\n".repeat(100);

    const result = await encryptFileSfs2(
        new File([original], "notes.txt", { type: "text/plain" }),
        keys.publicKeyBase64
    );

    assert.equal(textDecoder.decode(result.bytes.subarray(0, 4)), "SFS2");
    assert.equal(result.bytes[4], 2, "format version");
    assert.equal(result.fileName, "notes.txt");
    assert.equal(result.mimeType, "text/plain");
    assert.equal(result.originalSize, original.length);

    const decrypted = await decryptFileSfs2(result.bytes, keys.privateKey);

    assert.equal(textDecoder.decode(decrypted.data), original);
    assert.equal(decrypted.fileName, "notes.txt");
    assert.equal(decrypted.mimeType, "text/plain");
    assert.equal(decrypted.originalSize, original.length);
});

test("SFS2 round-trips binary data byte for byte and keeps its exact length", async () => {
    const keys = await makeAccountKeys();
    const originalBytes = makeBinaryBytes(4096);

    const result = await encryptFileSfs2(
        new File([originalBytes], "sample.bin", {
            type: "application/octet-stream"
        }),
        keys.publicKeyBase64
    );

    const header = parseSfs2Header(result.bytes, result.bytes.length);

    // total = header + iv + ciphertext(=originalSize) + tag
    assert.equal(
        result.bytes.length,
        header.aadLength + 12 + originalBytes.length + 16
    );
    assert.equal(header.wrappedKeyLength, 256, "RSA-2048 wrapped key");

    const decrypted = await decryptFileSfs2(result.bytes, keys.privateKey);
    assert.deepEqual(new Uint8Array(decrypted.data), originalBytes);
});

test("every file gets a fresh AES key and iv", async () => {
    const keys = await makeAccountKeys();
    const file = new File(["same content"], "a.txt", { type: "text/plain" });

    const first = await encryptFileSfs2(file, keys.publicKeyBase64);
    const second = await encryptFileSfs2(file, keys.publicKeyBase64);

    const firstHeader = parseSfs2Header(first.bytes, first.bytes.length);
    const secondHeader = parseSfs2Header(second.bytes, second.bytes.length);

    const firstWrapped = first.bytes.slice(16, 16 + 256);
    const secondWrapped = second.bytes.slice(16, 16 + 256);

    const firstIv = first.bytes.slice(firstHeader.ivOffset, firstHeader.ivOffset + 12);
    const secondIv = second.bytes.slice(secondHeader.ivOffset, secondHeader.ivOffset + 12);

    assert.notDeepEqual(firstWrapped, secondWrapped);
    assert.notDeepEqual(firstIv, secondIv);
});

test("never stores the plaintext in the SFS2 container", async () => {
    const keys = await makeAccountKeys();
    const secret = "EXAM ANSWER KEY - TOP SECRET - SFS2";

    const result = await encryptFileSfs2(
        new File([secret], "secret.txt", { type: "text/plain" }),
        keys.publicKeyBase64
    );

    assert.equal(textDecoder.decode(result.bytes).includes(secret), false);
});

test("the stored file name is sanitised exactly like the server does", async () => {
    const keys = await makeAccountKeys();

    const result = await encryptFileSfs2(
        new File(["data"], "../../etc/passwd"),
        keys.publicKeyBase64
    );

    assert.equal(result.fileName, "passwd");
    assert.equal(result.mimeType, "application/octet-stream");
});

test("long file names are capped at 255 bytes like the server does", async () => {
    const keys = await makeAccountKeys();
    const longName = `${"a".repeat(300)}.txt`;

    // The server cuts the stored name to 255 characters, so does the header.
    const shortened = await encryptFileSfs2(
        new File(["data"], longName),
        keys.publicKeyBase64
    );
    assert.equal(shortened.fileName.length, 255);

    // A name that is still longer than 255 *bytes* (multi-byte characters)
    // cannot be stored in the header, so it is refused instead of broken.
    await assert.rejects(
        () =>
            encryptFileSfs2(
                new File(["data"], `${"\u00e9".repeat(200)}.txt`),
                keys.publicKeyBase64
            ),
        /too long/
    );
});

test("fails with a clear error when the private key is wrong", async () => {
    const keys = await makeAccountKeys();
    const otherKeys = await makeAccountKeys();

    const result = await encryptFileSfs2(
        new File(["secret"], "a.txt", { type: "text/plain" }),
        keys.publicKeyBase64
    );

    await assert.rejects(
        () => decryptFileSfs2(result.bytes, otherKeys.privateKey),
        /not encrypted for this account/
    );
});

test("fails when any part of the SFS2 header was modified", async () => {
    const keys = await makeAccountKeys();

    const result = await encryptFileSfs2(
        new File(["data"], "notes.txt", { type: "text/plain" }),
        keys.publicKeyBase64
    );

    // Byte 16 + 256 is the first byte of the stored name ("n" -> "m").
    const tamperedName = new Uint8Array(result.bytes);
    tamperedName[16 + 256] = 0x6d;

    await assert.rejects(
        () => decryptFileSfs2(tamperedName, keys.privateKey),
        /integrity check|modified/
    );

    // Changing the claimed original size breaks the exact length check.
    const tamperedSize = new Uint8Array(result.bytes);
    tamperedSize[9] ^= 0x01;

    await assert.rejects(() => decryptFileSfs2(tamperedSize, keys.privateKey));
});

test("fails when the ciphertext was modified", async () => {
    const keys = await makeAccountKeys();

    const result = await encryptFileSfs2(
        new File(["data"], "notes.txt", { type: "text/plain" }),
        keys.publicKeyBase64
    );

    const tampered = new Uint8Array(result.bytes);
    tampered[tampered.length - 1] ^= 0xff;

    await assert.rejects(
        () => decryptFileSfs2(tampered, keys.privateKey),
        /integrity check/
    );
});

test("rejects truncated and over-long SFS2 containers", async () => {
    const keys = await makeAccountKeys();

    const result = await encryptFileSfs2(
        new File(["some data"], "notes.txt", { type: "text/plain" }),
        keys.publicKeyBase64
    );

    await assert.rejects(
        () => decryptFileSfs2(result.bytes.subarray(0, 100), keys.privateKey),
        /too small|corrupted|truncated/
    );

    const extended = new Uint8Array(result.bytes.length + 1);
    extended.set(result.bytes, 0);

    await assert.rejects(
        () => decryptFileSfs2(extended, keys.privateKey),
        /corrupted or truncated/
    );
});

test("detects and inspects every stored format", async () => {
    const keys = await makeAccountKeys();

    const sfs2 = await encryptFileSfs2(
        new File(["data"], "a.txt", { type: "text/plain" }),
        keys.publicKeyBase64
    );
    const sfs1 = await encryptFile(new File(["data"], "a.txt"), "password123");
    const legacy = await encryptLegacyFormat("data", "password123");

    assert.equal(detectSfsFormat(sfs2.bytes), "sfs2");
    assert.equal(detectSfsFormat(sfs1), "sfs1");
    assert.equal(detectSfsFormat(legacy), "legacy");

    const inspected = await inspectEncryptedFile(asSfsFile(sfs2.bytes));
    assert.equal(inspected.format, FORMAT_SFS2);
    assert.equal(inspected.header.fileName, "a.txt");
});

test("the dispatcher still decrypts SFS1 with its password", async () => {
    const encrypted = await encryptFile(
        new File(["password content"], "report.txt"),
        "password123"
    );

    const result = await decryptStoredFile(asSfsFile(encrypted), {
        password: "password123"
    });

    assert.equal(result.format, FORMAT_SFS1);
    assert.equal(textDecoder.decode(result.data), "password content");
    assert.equal(result.fileName, "report.txt");
});

test("the dispatcher still decrypts legacy header-less files", async () => {
    const legacy = await encryptLegacyFormat("old data", "password123");

    const result = await decryptStoredFile(asSfsFile(legacy), {
        password: "password123"
    });

    assert.equal(result.format, FORMAT_SFS1_LEGACY);
    assert.equal(textDecoder.decode(result.data), "old data");
    assert.equal(result.fileName, null);
});

test("the dispatcher decrypts SFS2 with the unlocked private key", async () => {
    const keys = await makeAccountKeys();
    const sfs2 = await encryptFileSfs2(
        new File(["hybrid content"], "report.pdf", { type: "application/pdf" }),
        keys.publicKeyBase64
    );

    const result = await decryptStoredFile(asSfsFile(sfs2.bytes), {
        privateKey: keys.privateKey,
        expectedMetadata: {
            originalName: "report.pdf",
            mimeType: "application/pdf",
            fileSize: 14
        }
    });

    assert.equal(result.format, FORMAT_SFS2);
    assert.equal(textDecoder.decode(result.data), "hybrid content");
    assert.equal(result.fileName, "report.pdf");
});

test("the dispatcher refuses a stored record that disagrees with the header", async () => {
    const keys = await makeAccountKeys();
    const sfs2 = await encryptFileSfs2(
        new File(["hybrid content"], "report.pdf", { type: "application/pdf" }),
        keys.publicKeyBase64
    );

    const file = asSfsFile(sfs2.bytes);

    await assert.rejects(
        () =>
            decryptStoredFile(file, {
                privateKey: keys.privateKey,
                expectedMetadata: {
                    originalName: "different.pdf",
                    mimeType: "application/pdf",
                    fileSize: 14
                }
            }),
        /does not match its stored record/
    );

    await assert.rejects(
        () =>
            decryptStoredFile(file, {
                privateKey: keys.privateKey,
                expectedMetadata: {
                    originalName: "report.pdf",
                    mimeType: "image/png",
                    fileSize: 14
                }
            }),
        /does not match its stored record/
    );

    await assert.rejects(
        () =>
            decryptStoredFile(file, {
                privateKey: keys.privateKey,
                expectedMetadata: {
                    originalName: "report.pdf",
                    mimeType: "application/pdf",
                    fileSize: 99
                }
            }),
        /does not match its stored record/
    );
});

test("the dispatcher asks for a key or a password when one is missing", async () => {
    const keys = await makeAccountKeys();

    const sfs2 = await encryptFileSfs2(
        new File(["data"], "a.txt", { type: "text/plain" }),
        keys.publicKeyBase64
    );
    const sfs1 = await encryptFile(new File(["data"], "a.txt"), "password123");

    await assert.rejects(
        () => decryptStoredFile(asSfsFile(sfs2.bytes), {}),
        /Unlock your key vault/
    );

    await assert.rejects(
        () => decryptStoredFile(asSfsFile(sfs1), {}),
        (error) => error.code === "PASSWORD_REQUIRED"
    );
});
