/**
 * Share screen helpers (Phase 6, Part 6).
 *
 * The React components in this part are deliberately thin. The decisions they
 * make - is this email valid, may this file be shared, what exactly is posted -
 * live here, in plain functions that the tests can call without a browser.
 *
 * Nothing in this module sends a secret: the share request carries only the
 * file id, the recipient id and the SFS3 envelope. The raw AES key, the private
 * key and the vault password never leave the browser.
 */

import { detectSfsFormat } from "./sfs2Format.js";
import { isSha256Hex } from "./integrity.js";

const EMAIL_PATTERN = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;
const MAX_EMAIL_CHARS = 254;
const OBJECT_ID_PATTERN = /^[0-9a-fA-F]{24}$/;

export const NO_RECIPIENT_KEY_MESSAGE =
    "That account has no encryption key, so a share cannot be made for it.";

/** Trim and lower-case an email for an exact match lookup. */
export function normalizeEmail(value) {
    return String(value ?? "").trim().toLowerCase();
}

/**
 * Check the email the sender typed before any request is made.
 *
 * Returns { ok: true, email } or { ok: false, message }. The address is checked
 * for shape only: whether the account exists is the server's answer.
 */
export function validateRecipientEmail(value) {
    const email = normalizeEmail(value);

    if (!email) {
        return { ok: false, message: "Please enter the recipient's email address." };
    }

    if (email.length > MAX_EMAIL_CHARS || !EMAIL_PATTERN.test(email)) {
        return {
            ok: false,
            message: "Please enter a valid email address, for example name@example.com."
        };
    }

    return { ok: true, email };
}

/**
 * Why a file may not be shared, as one sentence, or "" when it may be shared.
 *
 * The file record knows its ciphertext SHA-256 but not its container format, so
 * this covers the record-level rule (a verified hash must exist). The format
 * itself is checked in `assertSfs2ForSharing` as soon as the bytes arrive.
 */
export function shareBlockReason(file) {
    if (!file || !file.fileId) {
        return "This file cannot be shared.";
    }

    if (!isSha256Hex(file.encryptedSha256)) {
        return "This file has no verified SHA-256 hash, so it cannot be shared safely.";
    }

    return "";
}

/**
 * Refuse an SFS1 (password) container before the vault is unlocked.
 *
 * SFS3 shares wrap the file key of an SFS2 file, so a password-only file has no
 * key to wrap. Throws with a clear message instead of failing later.
 */
export function assertSfs2ForSharing(encryptedBytes) {
    if (!(encryptedBytes instanceof Uint8Array) || encryptedBytes.length === 0) {
        throw new Error("The encrypted file could not be read, so it was not shared.");
    }

    if (detectSfsFormat(encryptedBytes) !== "sfs2") {
        throw new Error(
            "Only files encrypted with the hybrid format (SFS2) can be shared, so this file was not shared."
        );
    }
}

/**
 * Build the exact JSON body of POST /api/shares.
 *
 * Only these three fields are allowed on purpose: the server rejects anything
 * else, and this is the point where a raw key or a password would leak if the
 * code ever tried to send one.
 */
export function buildShareRequest({ fileId, recipientId, sfs3Key }) {
    if (typeof fileId !== "string" || !OBJECT_ID_PATTERN.test(fileId)) {
        throw new Error("A valid file id is required to share a file.");
    }

    if (typeof recipientId !== "string" || !OBJECT_ID_PATTERN.test(recipientId)) {
        throw new Error("A valid recipient is required to share a file.");
    }

    if (typeof sfs3Key !== "string" || !sfs3Key.trim()) {
        throw new Error("The share key is missing, so the file was not shared.");
    }

    return {
        fileId: fileId.toLowerCase(),
        recipientId: recipientId.toLowerCase(),
        sfs3Key: sfs3Key.trim()
    };
}

/**
 * Look the recipient up and check the answer has what the browser needs.
 *
 * `lookup` is the service call, injected so this can be tested without a
 * network. Returns { ok: true, email, recipient }.
 */
export async function lookupRecipientAction({ email, lookup }) {
    const validation = validateRecipientEmail(email);

    if (!validation.ok) {
        return validation;
    }

    const body = await lookup(validation.email);
    const user = body && body.user;

    if (!user || !user.id || !user.publicKey) {
        throw new Error(NO_RECIPIENT_KEY_MESSAGE);
    }

    return {
        ok: true,
        email: validation.email,
        recipient: {
            id: String(user.id),
            name: user.name || user.email || "Recipient",
            email: user.email || validation.email,
            publicKey: user.publicKey,
            fingerprint: user.fingerprint || "",
            modulusBits: user.modulusBits || 0
        }
    };
}

/**
 * Send one share request. Returns { shareId, message }.
 *
 * `createShare` is the service call. The body is built by `buildShareRequest`,
 * so only the three allowed fields can be posted.
 */
export async function createShareAction({ file, recipient, sfs3Key, createShare }) {
    const request = buildShareRequest({
        fileId: file.fileId,
        recipientId: recipient.id,
        sfs3Key
    });

    const body = await createShare(request);

    return {
        shareId: body && body.share ? body.share.shareId : null,
        message:
            (body && body.message) || "File shared successfully."
    };
}

/** Revoke one share. Returns { shareId, message }. */
export async function revokeShareAction(shareId, { revoke }) {
    const body = await revoke(shareId);

    return {
        shareId: (body && body.shareId) || shareId,
        message: (body && body.message) || "Share revoked."
    };
}

/** A readable date for a share row. */
export function describeShareDate(value) {
    const date = new Date(value);
    return Number.isNaN(date.getTime()) ? "unknown date" : date.toLocaleString();
}

/**
 * One row of the outgoing list. Everything the component shows is decided
 * here, so a missing recipient or a deleted file cannot break the render.
 */
export function outgoingShareRow(share) {
    const recipient = share.recipient || null;
    const file = share.file || null;
    const active = share.status === "active";

    return {
        shareId: share.shareId,
        fileName: file ? file.originalName : "Deleted encrypted file",
        fileAvailable: Boolean(file) && share.fileAvailable !== false,
        recipientName: recipient ? recipient.name : "Deleted account",
        recipientEmail: recipient ? recipient.email : "unknown address",
        fingerprint: share.recipientKeyFingerprint || "",
        createdAt: describeShareDate(share.createdAt),
        active,
        statusLabel: active ? "Active" : "Revoked",
        canRevoke: active
    };
}

/** One row of the "Shared with me" list. */
export function incomingShareRow(share) {
    const sender = share.sender || null;
    const file = share.file || null;
    const available = Boolean(file) && share.fileAvailable !== false;

    return {
        shareId: share.shareId,
        senderName: sender ? sender.name : "Deleted account",
        senderEmail: sender ? sender.email : "unknown address",
        fileName: file ? file.originalName : "Unavailable file",
        fileSize: file ? file.fileSize : 0,
        mimeType: file ? file.mimeType : "",
        createdAt: describeShareDate(share.createdAt),
        available,
        canDecrypt: available && share.status === "active"
    };
}
