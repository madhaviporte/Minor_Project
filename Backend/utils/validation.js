const config = require("../config/env");
const { SHA256_PATTERN } = require("./integrity");

/**
 * Small, dependency-free input validation helpers.
 *
 * Each validator returns { ok, message, values }. The controller decides what
 * status code to send; nothing here throws.
 */

const EMAIL_PATTERN = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;
const OBJECT_ID_PATTERN = /^[0-9a-fA-F]{24}$/;
const CONTROL_CHARS = /[\u0000-\u001F\u007F]/g;
const UNSAFE_FILE_NAME_CHARS = /[\u0000-\u001F\u007F<>:"|?*]/g;

function failure(message) {
    return { ok: false, message };
}

function normalizeName(value) {
    if (typeof value !== "string") {
        return "";
    }

    return value
        .replace(CONTROL_CHARS, " ")
        .replace(/\s+/g, " ")
        .trim();
}

/**
 * Keep only a plain file name: any folder part is dropped, characters that are
 * unsafe in a download name are removed, and the length is capped.
 * Returns "" when nothing usable is left.
 */
function sanitizeFileName(value) {
    if (typeof value !== "string") {
        return "";
    }

    const baseName = value.split(/[\\/]/).pop() || "";
    const cleaned = baseName
        .replace(UNSAFE_FILE_NAME_CHARS, " ")
        .replace(/\s+/g, " ")
        .trim()
        .slice(0, 255);

    if (!cleaned || cleaned === "." || cleaned === "..") {
        return "";
    }

    return cleaned;
}

/**
 * A display name for an account created with Google Sign-In.
 *
 * Uses the Google profile name when it is usable, otherwise the part of the
 * email before "@". The result always satisfies the User model's 2-60
 * character name rule.
 */
function deriveDisplayName(profile = {}) {
    const name = normalizeName(profile.name);

    if (name.length >= 2) {
        return name.slice(0, 60);
    }

    const email = typeof profile.email === "string" ? profile.email : "";
    const localPart = normalizeName(email.split("@")[0]);
    const fallback = localPart.length >= 2 ? localPart : "Google user";

    return fallback.slice(0, 60);
}

function validateRegistration(body = {}) {
    const name = normalizeName(body.name);

    if (name.length < 2 || name.length > 60) {
        return failure("Name must be between 2 and 60 characters.");
    }

    const email =
        typeof body.email === "string" ? body.email.trim().toLowerCase() : "";

    if (!email || email.length > 254 || !EMAIL_PATTERN.test(email)) {
        return failure("Please enter a valid email address.");
    }

    const password = typeof body.password === "string" ? body.password : "";

    if (password.length < 8) {
        return failure("Password must be at least 8 characters long.");
    }

    // bcrypt only uses the first 72 bytes, so longer passwords are refused
    // instead of being silently cut.
    if (password.length > 72) {
        return failure("Password must be at most 72 characters long.");
    }

    return { ok: true, values: { name, email, password } };
}

function validateLogin(body = {}) {
    const email =
        typeof body.email === "string" ? body.email.trim().toLowerCase() : "";
    const password = typeof body.password === "string" ? body.password : "";

    if (!email || !password || email.length > 254 || password.length > 72) {
        return failure("Please enter your email and password.");
    }

    return { ok: true, values: { email, password } };
}

/**
 * Metadata the browser sends next to the encrypted file.
 *
 * The file contents and the encryption password are never part of this. Only
 * the display name, the original size and the MIME type are needed so the
 * dashboard can list and search files.
 */
function validateUploadMetadata(body = {}, encryptedFileSize = 0) {
    const originalName = sanitizeFileName(body.originalName);

    if (!originalName) {
        return failure("A valid original file name is required.");
    }

    const originalSize = Number(body.originalSize);

    if (!Number.isInteger(originalSize) || originalSize < 0) {
        return failure("A valid original file size is required.");
    }

    if (originalSize > config.maxFileSize) {
        return failure(
            `The original file must be ${Math.round(
                config.maxFileSize / (1024 * 1024)
            )} MB or smaller.`
        );
    }

    // Encryption only adds bytes (header, salt, IV, tag), so the original can
    // never be larger than what was uploaded. Rejecting this catches broken or
    // malicious clients.
    if (originalSize > encryptedFileSize) {
        return failure(
            "The original file size cannot be larger than the uploaded encrypted file."
        );
    }

    const rawMimeType = typeof body.mimeType === "string" ? body.mimeType : "";
    const mimeType =
        rawMimeType.replace(CONTROL_CHARS, "").trim().slice(0, 120) ||
        "application/octet-stream";

    return {
        ok: true,
        values: { originalName, fileSize: originalSize, mimeType }
    };
}

function isValidFileId(value) {
    return typeof value === "string" && OBJECT_ID_PATTERN.test(value);
}

/**
 * The optional SHA-256 of the ORIGINAL file, sent by the browser next to an
 * upload.
 *
 * It is optional so that older clients keep working, and so that uploading an
 * already encrypted .sfs (where no plaintext exists) is still possible. When it
 * is present it must be a real digest: a malformed value is rejected instead of
 * being stored as an unusable "hash".
 *
 * The server can never confirm this value - it never sees the plaintext - so it
 * is stored as a claim that only the browser can check after decryption.
 *
 * Returns { ok: true, value: string|null } or { ok: false, message }.
 */
function readOptionalSha256(value) {
    if (value === undefined || value === null || String(value).trim() === "") {
        return { ok: true, value: null };
    }

    const text = String(value).trim().toLowerCase();

    if (!SHA256_PATTERN.test(text)) {
        return failure(
            "The original file hash must be a SHA-256 value of 64 hexadecimal characters."
        );
    }

    return { ok: true, value: text };
}

module.exports = {
    validateRegistration,
    validateLogin,
    deriveDisplayName,
    validateUploadMetadata,
    sanitizeFileName,
    isValidFileId,
    readOptionalSha256
};
