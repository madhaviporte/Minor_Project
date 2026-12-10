const { describePublicKey } = require("./keyValidation");

/**
 * Input validation for file sharing (Phase 6).
 *
 * Two things are checked here:
 *
 *   1. the email used to look a recipient up, and
 *   2. the SFS3 key envelope the sender's browser produced.
 *
 * The server cannot read the envelope - it is RSA-OAEP encrypted for the
 * recipient - so the only things it can check are the encoding and the length.
 * The length is the useful one: an envelope must be exactly as long as the
 * recipient's RSA modulus, which is what the SFS2 upload middleware already
 * does for the file's own wrapped key.
 *
 * Every function returns { ok, message } / { ok, values } and never throws.
 */

// Same rule the User model uses for a stored email address.
const EMAIL_PATTERN = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;
const MAX_EMAIL_CHARS = 254;

// The SFS3 payload before encryption: magic(4) + version(1) + fileId(12)
// + encryptedSha256(32) + AES-256 key(32). Mirrors Frontend/src/utils/sfs3Share.js.
const SFS3_PAYLOAD_BYTES = 81;

// A 2048-bit envelope is 256 bytes / 344 base64 characters. 4096-bit keys
// would be about 950; the cap keeps a hostile body small.
const MAX_ENVELOPE_CHARS = 2000;

// Stop one file from being spread to an unbounded number of accounts.
const MAX_ACTIVE_SHARES_PER_FILE = 25;

// Standard base64 without line breaks.
const BASE64_PATTERN = /^[A-Za-z0-9+/]+={0,2}$/;
const OBJECT_ID_PATTERN = /^[0-9a-fA-F]{24}$/;

function failure(message) {
    return { ok: false, message };
}

/**
 * Decode base64 strictly.
 *
 * Buffer.from(text, "base64") silently skips characters it does not
 * understand, so "not-a-key!!" would decode to something instead of failing.
 * Checking the text and re-encoding catches that.
 */
function decodeBase64(value) {
    if (value.length % 4 !== 0 || !BASE64_PATTERN.test(value)) {
        return null;
    }

    const bytes = Buffer.from(value, "base64");

    return bytes.toString("base64") === value ? bytes : null;
}

/**
 * The `email` query parameter of GET /api/users/lookup.
 *
 * Exact address only: it is trimmed and lower-cased (the same normalisation the
 * User model applies when saving), and anything that is not a full email
 * address is rejected before the database is touched. There is no partial or
 * prefix matching, so the endpoint cannot be used to browse accounts.
 */
function validateLookupEmail(input) {
    if (typeof input !== "string") {
        return failure("Please enter the recipient's email address.");
    }

    const email = input.trim().toLowerCase();

    if (!email) {
        return failure("Please enter the recipient's email address.");
    }

    if (email.length > MAX_EMAIL_CHARS || !EMAIL_PATTERN.test(email)) {
        return failure("Please enter a valid email address.");
    }

    return { ok: true, values: { email } };
}

/**
 * The SFS3 envelope sent with a new share.
 *
 * `publicKeyBase64` is the recipient's stored public key (SPKI, base64). Its
 * modulus decides the exact envelope length, so an envelope wrapped for a
 * different key - or a truncated one - is rejected here instead of being
 * stored as a share that could never be opened.
 */
function validateSfs3Envelope(input, publicKeyBase64) {
    if (typeof input !== "string" || !input.trim()) {
        return failure("The shared key envelope is required.");
    }

    const value = input.trim();

    if (value.length > MAX_ENVELOPE_CHARS) {
        return failure(
            `The shared key envelope must be ${MAX_ENVELOPE_CHARS} characters or fewer.`
        );
    }

    const bytes = decodeBase64(value);

    if (!bytes) {
        return failure("The shared key envelope is not valid base64.");
    }

    if (typeof publicKeyBase64 !== "string" || !publicKeyBase64) {
        return failure("The recipient does not have a usable public key.");
    }

    const { modulusBits } = describePublicKey(publicKeyBase64);

    if (!modulusBits) {
        return failure("The recipient does not have a usable public key.");
    }

    const expectedBytes = Math.ceil(modulusBits / 8);

    if (bytes.length !== expectedBytes) {
        return failure(
            `The shared key envelope must be ${expectedBytes} bytes for this recipient's RSA key.`
        );
    }

    return {
        ok: true,
        values: { sfs3Key: value, modulusBits, payloadBytes: SFS3_PAYLOAD_BYTES }
    };
}

/** A 24 character hex MongoDB ObjectId, used for file and share ids. */
function isValidObjectId(value) {
    return typeof value === "string" && OBJECT_ID_PATTERN.test(value);
}

/**
 * Fields the share endpoint must never receive.
 *
 * `POST /api/shares` only needs three values: the file, the recipient and the
 * key envelope. A request that also carries a password, a private key, a raw
 * AES key or the file itself is not a request this API makes, so it is refused
 * instead of being quietly ignored - that way a client bug cannot look like a
 * successful share while the server was handed secrets it must never see.
 */
const FORBIDDEN_SHARE_FIELDS = [
    "password",
    "vaultPassword",
    "privateKey",
    "encryptedPrivateKey",
    "aesKey",
    "fileKey",
    "content",
    "plaintext"
];

/**
 * The body of POST /api/shares.
 *
 * Only the three fields a share needs are read; `ownerId` is never taken from
 * the body (it comes from the session), so sending one does nothing.
 */
function validateShareRequest(body) {
    const input = body && typeof body === "object" ? body : {};

    for (const field of FORBIDDEN_SHARE_FIELDS) {
        if (Object.prototype.hasOwnProperty.call(input, field)) {
            return failure(
                "A share request must not contain passwords, private keys or file content."
            );
        }
    }

    if (!isValidObjectId(input.fileId)) {
        return failure("Invalid file ID.");
    }

    if (!isValidObjectId(input.recipientId)) {
        return failure("Invalid recipient ID.");
    }

    if (typeof input.sfs3Key !== "string" || !input.sfs3Key.trim()) {
        return failure("The shared key envelope is required.");
    }

    const sfs3Key = input.sfs3Key.trim();

    if (sfs3Key.length > MAX_ENVELOPE_CHARS) {
        return failure(
            `The shared key envelope must be ${MAX_ENVELOPE_CHARS} characters or fewer.`
        );
    }

    return {
        ok: true,
        values: { fileId: input.fileId, recipientId: input.recipientId, sfs3Key }
    };
}

module.exports = {
    validateLookupEmail,
    validateSfs3Envelope,
    validateShareRequest,
    isValidObjectId,
    FORBIDDEN_SHARE_FIELDS,
    SFS3_PAYLOAD_BYTES,
    MAX_ACTIVE_SHARES_PER_FILE,
    MAX_ENVELOPE_CHARS
};
