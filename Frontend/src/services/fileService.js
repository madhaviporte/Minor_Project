import {
    API_URL,
    ApiError,
    announceSignedOut,
    requestBlobDetailed,
    requestJson
} from "./api";

/**
 * File calls. Every one requires the session cookie, and the server decides
 * which files belong to the user - the frontend never sends a user id.
 */

function buildUploadForm(file, metadata) {
    const formData = new FormData();

    // Field name must match upload.single("encryptedFile") on the server.
    formData.append("encryptedFile", file, `${metadata.originalName}.sfs`);
    formData.append("originalName", metadata.originalName);
    formData.append("originalSize", String(metadata.originalSize));
    formData.append(
        "mimeType",
        metadata.mimeType || "application/octet-stream"
    );

    // SHA-256 of the original file, computed in the browser before encryption.
    // The server stores it but cannot verify it, so it is only compared again
    // here after decryption. Omitted when there is no plaintext (uploading an
    // existing .sfs file).
    if (metadata.originalSha256) {
        formData.append("originalSha256", metadata.originalSha256);
    }

    return formData;
}

/**
 * Upload one encrypted .sfs file plus the display metadata.
 *
 * Only encrypted bytes are sent. The password and the key stay in the browser.
 * The original name and size are metadata so the dashboard can list the file.
 *
 * XMLHttpRequest is used instead of fetch for this one call because only it
 * reports upload progress events - real bytes accepted by the browser, not a
 * timer. `withCredentials` keeps the same HttpOnly cookie behaviour as every
 * other request.
 *
 * `onProgress({ loaded, total })` is optional and is called as the body is sent.
 */
export function uploadEncryptedFile(file, metadata, onProgress) {
    const formData = buildUploadForm(file, metadata);

    return new Promise((resolve, reject) => {
        const xhr = new XMLHttpRequest();
        let lastTotal = 0;

        xhr.open("POST", `${API_URL}/api/files/upload`);
        xhr.withCredentials = true;

        if (typeof onProgress === "function") {
            xhr.upload.onprogress = (event) => {
                if (!event.lengthComputable) {
                    return;
                }

                lastTotal = event.total;
                onProgress({ loaded: event.loaded, total: event.total });
            };

            // Everything the browser could send has been handed over.
            xhr.upload.onload = () => {
                if (lastTotal > 0) {
                    onProgress({ loaded: lastTotal, total: lastTotal });
                }
            };
        }

        xhr.onload = () => {
            let body;

            try {
                body = xhr.responseText ? JSON.parse(xhr.responseText) : {};
            } catch {
                body = {};
            }

            // A 401 means the session ended; the AuthProvider logs the user out.
            announceSignedOut("/api/files/upload", { status: xhr.status });

            if (xhr.status >= 200 && xhr.status < 300) {
                resolve(body);
                return;
            }

            reject(
                new ApiError(
                    body.message || `Upload failed (HTTP ${xhr.status}).`,
                    xhr.status
                )
            );
        };

        // Network problems (offline, server stopped, DNS failure).
        xhr.onerror = () => {
            reject(
                new ApiError(
                    `Cannot reach the backend at ${API_URL}. Check your connection and try again.`,
                    0
                )
            );
        };

        xhr.onabort = () => {
            reject(new ApiError("The upload was cancelled.", 0));
        };

        xhr.ontimeout = () => {
            reject(
                new ApiError(
                    "The upload took too long and was stopped. Check your connection and try again.",
                    0
                )
            );
        };

        xhr.send(formData);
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

/**
 * Download the encrypted bytes of one stored file, with the server's integrity
 * headers.
 *
 * Returns { blob, sha256, status }:
 *   sha256  the SHA-256 the server computed from the stored bytes
 *   status  "verified"   the server compared it with the hash saved at upload
 *           "unverified" the file was uploaded before hashes were recorded
 */
export async function downloadEncryptedFileWithIntegrity(fileId) {
    const { blob, headers } = await requestBlobDetailed(
        `/api/files/${encodeURIComponent(fileId)}`
    );

    return {
        blob,
        sha256: (headers.get("x-content-sha256") || "").toLowerCase(),
        status: (headers.get("x-integrity-status") || "unknown").toLowerCase()
    };
}

/** Download the encrypted bytes of one stored file. */
export async function downloadEncryptedFile(fileId) {
    const { blob } = await downloadEncryptedFileWithIntegrity(fileId);
    return blob;
}

/** Delete one stored file (the encrypted bytes and the database record). */
export async function deleteStoredFile(fileId) {
    return requestJson(`/api/files/${encodeURIComponent(fileId)}`, {
        method: "DELETE"
    });
}
