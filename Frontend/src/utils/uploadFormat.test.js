/**
 * Tests for the upload format choice (Phase 6 fix).
 *
 * They prove the two things that were wrong:
 *
 *   1. a locked vault still uploads SFS2, because only the public key is used,
 *   2. a newly uploaded PDF is really an SFS2 container and can go straight
 *      into the existing sharing flow (SFS3 envelope).
 *
 * Runs in Node with the same Web Crypto API the browser uses. No network.
 */
import test from "node:test";
import assert from "node:assert/strict";

import { hybridUploadAvailable, shouldUploadHybrid } from "./uploadFormat.js";
import { encryptFileSfs2 } from "./sfs2Encryption.js";
import { detectSfsFormat, parseSfs2Header } from "./sfs2Format.js";
import { assertSfs2ForSharing, shareBlockReason } from "./shareFlow.js";
import { createSfs3Envelope } from "./sfs3Share.js";
import { generateKeyPair, exportPublicKey } from "./keyEncryption.js";
import { sha256Hex } from "./integrity.js";

const FILE_ID = "64b7f0c2a1d3e4f5a6b7c8d9";
const PDF_BYTES = new TextEncoder().encode(
    "%PDF-1.7\n1 0 obj\n<< /Type /Catalog >>\nendobj\ntrailer\n<< /Root 1 0 R >>\n%%EOF\n"
);

/** An account key pair: stored public key (base64 SPKI) plus the private key. */
async function makeAccount() {
    const pair = await generateKeyPair();

    return {
        publicKey: await exportPublicKey(pair.publicKey),
        privateKey: pair.privateKey
    };
}

/* ---------------- The format decision ---------------- */

test("a locked vault with a stored public key still uploads SFS2", () => {
    // This is the regression: the old code asked for "unlocked" and fell back
    // to password based SFS1, which the share dialog then refused.
    const keys = { keyStatus: "locked", metadata: { publicKey: "spki-base64" } };

    assert.equal(hybridUploadAvailable(keys), true);
    assert.equal(shouldUploadHybrid(keys), true);
});

test("an unlocked vault uploads SFS2", () => {
    const keys = { keyStatus: "unlocked", metadata: { publicKey: "spki-base64" } };

    assert.equal(shouldUploadHybrid(keys), true);
});

test("an account with no key pair falls back to the password format", () => {
    assert.equal(
        shouldUploadHybrid({ keyStatus: "none", metadata: null }),
        false
    );

    // A status answer without a public key is not enough either.
    assert.equal(
        shouldUploadHybrid({ keyStatus: "locked", metadata: {} }),
        false
    );
});

test("the key status is not used before it is known", () => {
    assert.equal(
        shouldUploadHybrid({ keyStatus: "checking", metadata: { publicKey: "x" } }),
        false
    );
});

test("the portable password copy stays SFS1 even with a key pair", () => {
    const keys = { keyStatus: "unlocked", metadata: { publicKey: "spki-base64" } };

    assert.equal(shouldUploadHybrid({ ...keys, portableMode: true }), false);
    // The key pair is still there, so the toggle can go back to SFS2.
    assert.equal(hybridUploadAvailable(keys), true);
});

/* ---------------- A new upload is SFS2 and can be shared ---------------- */

test("a newly uploaded PDF is an SFS2 container with an RSA wrapped AES key", async () => {
    const owner = await makeAccount();
    const pdf = new File([PDF_BYTES], "report.pdf", { type: "application/pdf" });

    // Exactly what UploadPanel does when shouldUploadHybrid() is true.
    const result = await encryptFileSfs2(pdf, owner.publicKey, {
        fileName: pdf.name,
        mimeType: pdf.type
    });

    assert.equal(detectSfsFormat(result.bytes), "sfs2");
    assert.equal(new TextDecoder().decode(result.bytes.subarray(0, 4)), "SFS2");
    assert.equal(result.fileName, "report.pdf");
    assert.equal(result.mimeType, "application/pdf");
    assert.equal(result.originalSize, PDF_BYTES.length);

    const header = parseSfs2Header(result.bytes, result.bytes.length);
    // RSA-2048 wraps the 32 byte AES key into 256 bytes.
    assert.equal(header.wrappedKeyLength, 256);

    const encryptedSha256 = await sha256Hex(result.bytes);
    assert.match(encryptedSha256, /^[0-9a-f]{64}$/);
});

test("that uploaded PDF passes every share check and yields an SFS3 envelope", async () => {
    const owner = await makeAccount();
    const recipient = await makeAccount();

    const pdf = new File([PDF_BYTES], "report.pdf", { type: "application/pdf" });
    const uploaded = await encryptFileSfs2(pdf, owner.publicKey, {
        fileName: pdf.name,
        mimeType: pdf.type
    });

    // The record the server creates for this upload, as the list page sees it.
    const record = {
        fileId: FILE_ID,
        originalName: uploaded.fileName,
        encryptedSha256: await sha256Hex(uploaded.bytes)
    };

    // 1. The list-level rule allows it (a verified hash exists).
    assert.equal(shareBlockReason(record), "");

    // 2. The downloaded bytes are recognised as SFS2, not refused.
    assert.equal(detectSfsFormat(uploaded.bytes), "sfs2");
    assert.equal(assertSfs2ForSharing(uploaded.bytes), undefined);

    // 3. The existing sharing flow can wrap the file key for the recipient.
    const envelope = await createSfs3Envelope({
        fileId: record.fileId,
        encryptedSha256: record.encryptedSha256,
        encryptedBytes: uploaded.bytes,
        privateKey: owner.privateKey,
        recipientPublicKeyBase64: recipient.publicKey
    });

    assert.equal(envelope.fileId, FILE_ID);
    assert.equal(envelope.encryptedSha256, record.encryptedSha256);

    // RSA-2048 envelope: 256 bytes become 344 base64 characters.
    assert.equal(atob(envelope.sfs3Key).length, 256);
});
