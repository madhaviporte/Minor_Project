import test from "node:test";
import assert from "node:assert/strict";

import {
    assertSfs2ForSharing,
    buildShareRequest,
    createShareAction,
    incomingShareRow,
    lookupRecipientAction,
    normalizeEmail,
    outgoingShareRow,
    revokeShareAction,
    shareBlockReason,
    validateRecipientEmail
} from "./shareFlow.js";
import { encryptFileSfs2 } from "./sfs2Encryption.js";
import { encryptFile } from "./fileEncryption.js";
import { detectSfsFormat } from "./sfs2Format.js";
import { sha256Hex } from "./integrity.js";

const FILE_ID = "64b7f0c2a1d3e4f5a6b7c8d9";
const RECIPIENT_ID = "64b7f0c2a1d3e4f5a6b7c8da";
const ENCRYPTED_SHA256 =
    "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
const FINGERPRINT = "A1B2 C3D4 E5F6 7890 A1B2 C3D4 E5F6 7890";

function bytesToBase64(bytes) {
    let binary = "";

    for (let index = 0; index < bytes.length; index += 1) {
        binary += String.fromCharCode(bytes[index]);
    }

    return btoa(binary);
}

/** A recipient key pair whose public half looks like the stored one. */
async function makeRecipient() {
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

    return { publicKey: bytesToBase64(new Uint8Array(spki)), publicKeyObject: pair.publicKey };
}

/* ---------------- Share dialog: email validation ---------------- */

test("an empty email is rejected before any request", () => {
    const result = validateRecipientEmail("   ");

    assert.equal(result.ok, false);
    assert.match(result.message, /email address/i);
});

test("a malformed email is rejected", () => {
    for (const value of ["alice", "alice@", "@example.com", "a b@example.com", "alice@example"]) {
        const result = validateRecipientEmail(value);

        assert.equal(result.ok, false, `${value} should be rejected`);
        assert.match(result.message, /valid email address/i);
    }
});

test("a valid email is trimmed and lower-cased for the exact lookup", () => {
    const result = validateRecipientEmail("  Alice@Example.COM ");

    assert.equal(result.ok, true);
    assert.equal(result.email, "alice@example.com");
    assert.equal(normalizeEmail(" Bob@Site.io "), "bob@site.io");
});

/* ---------------- Recipient lookup ---------------- */

test("the lookup sends the normalised email and returns the public key data", async () => {
    const recipient = await makeRecipient();
    const seen = [];

    const result = await lookupRecipientAction({
        email: " Bob@Site.io ",
        lookup: async (email) => {
            seen.push(email);

            return {
                user: {
                    id: RECIPIENT_ID,
                    name: "Bob Stone",
                    email: "bob@site.io",
                    publicKey: recipient.publicKey,
                    fingerprint: FINGERPRINT,
                    modulusBits: 2048
                }
            };
        }
    });

    assert.deepEqual(seen, ["bob@site.io"]);
    assert.equal(result.ok, true);
    assert.equal(result.recipient.id, RECIPIENT_ID);
    assert.equal(result.recipient.name, "Bob Stone");
    assert.equal(result.recipient.email, "bob@site.io");
    assert.equal(result.recipient.fingerprint, FINGERPRINT);
    assert.equal(result.recipient.modulusBits, 2048);
    assert.equal(result.recipient.publicKey, recipient.publicKey);
});

test("an invalid email never reaches the network", async () => {
    let calls = 0;

    const result = await lookupRecipientAction({
        email: "not-an-email",
        lookup: async () => {
            calls += 1;
            return { user: null };
        }
    });

    assert.equal(result.ok, false);
    assert.equal(calls, 0);
});

test("a lookup answer without a public key is refused", async () => {
    await assert.rejects(
        () =>
            lookupRecipientAction({
                email: "bob@site.io",
                lookup: async () => ({ user: { id: RECIPIENT_ID, name: "Bob" } })
            }),
        /no encryption key/i
    );
});

test("a failed lookup is reported with its own message", async () => {
    await assert.rejects(
        () =>
            lookupRecipientAction({
                email: "bob@site.io",
                lookup: async () => {
                    throw new Error("No account with an encryption key matches that email address.");
                }
            }),
        /No account with an encryption key/
    );
});

/* ---------------- Share creation request ---------------- */

test("only fileId, recipientId and sfs3Key are posted", () => {
    const request = buildShareRequest({
        fileId: FILE_ID.toUpperCase(),
        recipientId: RECIPIENT_ID,
        sfs3Key: "  AAAA  "
    });

    assert.deepEqual(Object.keys(request).sort(), ["fileId", "recipientId", "sfs3Key"]);
    assert.equal(request.fileId, FILE_ID);
    assert.equal(request.sfs3Key, "AAAA");

    // The raw key and the password have no route into this body.
    assert.equal(request.fileKey, undefined);
    assert.equal(request.privateKey, undefined);
    assert.equal(request.password, undefined);
});

test("a bad file id, recipient id or empty envelope is refused before the request", () => {
    const valid = { fileId: FILE_ID, recipientId: RECIPIENT_ID, sfs3Key: "AAAA" };

    assert.throws(() => buildShareRequest({ ...valid, fileId: "abc" }), /file id/i);
    assert.throws(() => buildShareRequest({ ...valid, recipientId: "" }), /recipient/i);
    assert.throws(() => buildShareRequest({ ...valid, sfs3Key: "  " }), /share key/i);

    // A raw key added by mistake is dropped, not posted.
    const cleaned = buildShareRequest({ ...valid, fileKey: new Uint8Array(32) });
    assert.deepEqual(Object.keys(cleaned).sort(), ["fileId", "recipientId", "sfs3Key"]);
});

test("the share request is posted once and its server message is returned", async () => {
    const posted = [];

    const result = await createShareAction({
        file: { fileId: FILE_ID, originalName: "report.pdf" },
        recipient: { id: RECIPIENT_ID, name: "Bob Stone" },
        sfs3Key: "ENVELOPE",
        createShare: async (request) => {
            posted.push(request);

            return {
                message: "File shared successfully.",
                share: { shareId: "share-1", fileId: FILE_ID, status: "active" }
            };
        }
    });

    assert.equal(posted.length, 1);
    assert.deepEqual(posted[0], {
        fileId: FILE_ID,
        recipientId: RECIPIENT_ID,
        sfs3Key: "ENVELOPE"
    });
    assert.equal(result.shareId, "share-1");
    assert.equal(result.message, "File shared successfully.");
});

test("a rejected create call keeps the server's message", async () => {
    await assert.rejects(
        () =>
            createShareAction({
                file: { fileId: FILE_ID },
                recipient: { id: RECIPIENT_ID },
                sfs3Key: "ENVELOPE",
                createShare: async () => {
                    throw new Error("This file is already shared with that account.");
                }
            }),
        /already shared/
    );
});

/* ---------------- SFS1 and unverified files ---------------- */

test("a file without a verified SHA-256 hash cannot be shared", () => {
    const reason = shareBlockReason({
        fileId: FILE_ID,
        originalName: "old.txt",
        encryptedSha256: null
    });

    assert.match(reason, /no verified SHA-256/i);

    // The same record with a real hash is allowed through this check.
    assert.equal(
        shareBlockReason({ fileId: FILE_ID, encryptedSha256: ENCRYPTED_SHA256 }),
        ""
    );
});

test("an SFS1 container is refused with a clear message", async () => {
    // encryptFile returns the SFS1 container bytes directly.
    const bytes = await encryptFile(
        new File(["password based"], "legacy.txt", { type: "text/plain" }),
        "correct horse battery staple"
    );

    assert.equal(detectSfsFormat(bytes), "sfs1");
    assert.throws(() => assertSfs2ForSharing(bytes), /hybrid format \(SFS2\)/i);
});

test("empty bytes are refused before the format check", () => {
    assert.throws(() => assertSfs2ForSharing(new Uint8Array(0)), /could not be read/i);
});

test("an SFS2 container passes the format check", async () => {
    const recipient = await makeRecipient();
    const encrypted = await encryptFileSfs2(
        new File(["shared secret"], "shared.txt", { type: "text/plain" }),
        recipient.publicKey
    );

    assert.equal(detectSfsFormat(encrypted.bytes), "sfs2");
    assert.equal(assertSfs2ForSharing(encrypted.bytes), undefined);
    assert.equal(await sha256Hex(encrypted.bytes).then((hash) => hash.length), 64);
});

/* ---------------- Outgoing list and revoke ---------------- */

test("an outgoing row shows the file, the recipient, the date and the status", () => {
    const row = outgoingShareRow({
        shareId: "share-1",
        fileId: FILE_ID,
        status: "active",
        recipientKeyFingerprint: FINGERPRINT,
        createdAt: "2026-12-01T10:00:00.000Z",
        recipient: { id: RECIPIENT_ID, name: "Bob Stone", email: "bob@site.io" },
        file: { originalName: "report.pdf", fileSize: 2048 },
        fileAvailable: true
    });

    assert.equal(row.shareId, "share-1");
    assert.equal(row.fileName, "report.pdf");
    assert.equal(row.recipientName, "Bob Stone");
    assert.equal(row.recipientEmail, "bob@site.io");
    assert.equal(row.active, true);
    assert.equal(row.statusLabel, "Active");
    assert.equal(row.canRevoke, true);
    assert.notEqual(row.createdAt, "unknown date");
});

test("a revoked or deleted row keeps rendering without a revoke button", () => {
    const revoked = outgoingShareRow({
        shareId: "share-2",
        status: "revoked",
        createdAt: "not a date",
        recipient: null,
        file: null
    });

    assert.equal(revoked.active, false);
    assert.equal(revoked.statusLabel, "Revoked");
    assert.equal(revoked.canRevoke, false);
    assert.equal(revoked.fileName, "Deleted encrypted file");
    assert.equal(revoked.recipientEmail, "unknown address");
    assert.equal(revoked.createdAt, "unknown date");
});

test("revoking one share reports the server's message", async () => {
    const result = await revokeShareAction("share-1", {
        revoke: async (shareId) => ({
            message: "Share revoked.",
            shareId,
            revokedAt: new Date().toISOString()
        })
    });

    assert.equal(result.shareId, "share-1");
    assert.equal(result.message, "Share revoked.");
});

test("a failed revoke keeps its message for the error state", async () => {
    await assert.rejects(
        () =>
            revokeShareAction("share-1", {
                revoke: async () => {
                    throw new Error("Share not found.");
                }
            }),
        /Share not found/
    );
});

/* ---------------- Received list ---------------- */

test("an incoming row shows the sender, the file, its size and the date", () => {
    const row = incomingShareRow({
        shareId: "share-3",
        status: "active",
        createdAt: "2026-12-02T09:30:00.000Z",
        sender: { id: "owner-1", name: "Alice Patel", email: "alice@site.io" },
        file: { originalName: "notes.txt", fileSize: 512, mimeType: "text/plain" },
        fileAvailable: true
    });

    assert.equal(row.shareId, "share-3");
    assert.equal(row.senderName, "Alice Patel");
    assert.equal(row.senderEmail, "alice@site.io");
    assert.equal(row.fileName, "notes.txt");
    assert.equal(row.fileSize, 512);
    assert.equal(row.canDecrypt, true);
    assert.notEqual(row.createdAt, "unknown date");
});

test("a share whose file was deleted cannot be decrypted", () => {
    const row = incomingShareRow({
        shareId: "share-4",
        status: "active",
        createdAt: new Date().toISOString(),
        sender: null,
        file: null,
        fileAvailable: false
    });

    assert.equal(row.canDecrypt, false);
    assert.equal(row.fileName, "Unavailable file");
    assert.equal(row.senderName, "Deleted account");
});
