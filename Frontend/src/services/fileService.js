import { requestBlob, requestJson } from "./api";

/**
 * File calls. Every one requires the session cookie, and the server decides
 * which files belong to the user - the frontend never sends a user id.
 */

/**
 * Upload one encrypted .sfs file plus the display metadata.
 *
 * Only encrypted bytes are sent. The password and the key stay in the browser.
 * The original name and size are metadata so the dashboard can list the file.
 */
export async function uploadEncryptedFile(file, metadata) {
    const formData = new FormData();

    // Field name must match upload.single("encryptedFile") on the server.
    formData.append("encryptedFile", file, `${metadata.originalName}.sfs`);
    formData.append("originalName", metadata.originalName);
    formData.append("originalSize", String(metadata.originalSize));
    formData.append(
        "mimeType",
        metadata.mimeType || "application/octet-stream"
    );

    return requestJson("/api/files/upload", {
        method: "POST",
        body: formData
    });
}

/**
 * Fetch one page of the user's files.
 * Returns { files, pagination, summary }.
 */
export async function getFiles({
    q = "",
    type = "",
    sort = "uploadDate",
    order = "desc",
    page = 1,
    limit = 20
} = {}) {
    const params = new URLSearchParams({
        sort,
        order,
        page: String(page),
        limit: String(limit)
    });

    if (q) {
        params.set("q", q);
    }

    if (type) {
        params.set("type", type);
    }

    return requestJson(`/api/files?${params.toString()}`);
}

/** Download the encrypted bytes of one stored file. */
export async function downloadEncryptedFile(fileId) {
    return requestBlob(`/api/files/${encodeURIComponent(fileId)}`);
}

/** Delete one stored file (the encrypted bytes and the database record). */
export async function deleteStoredFile(fileId) {
    return requestJson(`/api/files/${encodeURIComponent(fileId)}`, {
        method: "DELETE"
    });
}
