import { ApiError, postJson, requestBlobDetailed, requestJson } from "./api";

/**
 * Share calls (Phase 6).
 *
 * Every one requires the session cookie. The server decides which shares belong
 * to the signed-in user: another user's share id and a revoked share both answer
 * the same 404, so this side never needs to guess.
 */

/**
 * GET /api/users/lookup?email=<exact address>
 *
 * Finds the recipient before a share is made. Resolves to
 * { user: { id, name, email, publicKey, fingerprint, modulusBits } }.
 *
 * Only an exact email address works. The server answers one 404 for "no such
 * account" and "account without a key pair", so this cannot list accounts.
 */
export function lookupRecipient(email) {
    const params = new URLSearchParams({ email: String(email).trim() });
    return requestJson(`/api/users/lookup?${params.toString()}`);
}

/**
 * POST /api/shares  { fileId, recipientId, sfs3Key }
 *
 * `sfs3Key` is the SFS3 envelope: the file's AES key, encrypted with the
 * recipient's public key. It is useless to the server and is the only key
 * material that is ever sent. The raw AES key and the private key stay in the
 * browser.
 *
 * Resolves to { message, share }.
 */
export function createShare({ fileId, recipientId, sfs3Key }) {
    return postJson("/api/shares", { fileId, recipientId, sfs3Key });
}

/** GET /api/shares/outgoing?page=&limit=  (shares the user made) */
export function getOutgoingShares({ page = 1, limit = 20 } = {}) {
    const params = new URLSearchParams({
        page: String(page),
        limit: String(limit)
    });

    return requestJson(`/api/shares/outgoing?${params.toString()}`);
}

/** GET /api/shares/received?page=&limit=  (shares the user received) */
export function getReceivedShares({ page = 1, limit = 20 } = {}) {
    const params = new URLSearchParams({
        page: String(page),
        limit: String(limit)
    });

    return requestJson(`/api/shares/received?${params.toString()}`);
}

/** DELETE /api/shares/:shareId  (owner only; the row is kept as "revoked") */
export function revokeShare(shareId) {
    return requestJson(`/api/shares/${encodeURIComponent(shareId)}`, {
        method: "DELETE"
    });
}

/**
 * GET /api/shares/:shareId
 *
 * The one response that carries the SFS3 envelope (`share.sfs3Key`). The
 * envelope is encrypted for the recipient's public key, so the server cannot
 * read it.
 *
 * Resolves to the response body { message, share }.
 */
export function getReceivedShare(shareId) {
    return requestJson(`/api/shares/${encodeURIComponent(shareId)}`);
}

/**
 * GET /api/shares/:shareId/download
 *
 * The same stored ciphertext the owner downloads, with the same integrity
 * headers the owner path sends.
 *
 * Returns { blob, sha256, status }:
 *   sha256  the SHA-256 the server computed from the stored bytes
 *   status  "verified"   the server compared it with the hash saved at upload
 *           "unverified" the file was uploaded before hashes were recorded
 */
export async function downloadSharedFileWithIntegrity(shareId) {
    const { blob, headers } = await requestBlobDetailed(
        `/api/shares/${encodeURIComponent(shareId)}/download`
    );

    return {
        blob,
        sha256: (headers.get("x-content-sha256") || "").toLowerCase(),
        status: (headers.get("x-integrity-status") || "unknown").toLowerCase()
    };
}

export { ApiError };
