/**
 * One place for every request to the backend.
 *
 * `credentials: "include"` is what sends the HttpOnly session cookie, so the
 * frontend never stores or reads the login token itself.
 *
 * The backend address comes from VITE_API_URL (see Frontend/.env.example).
 */
const API_URL = (import.meta.env.VITE_API_URL || "http://localhost:3000").replace(
    /\/+$/,
    ""
);

// Must match Backend/config/env.js
const MAX_UPLOAD_BYTES = 20 * 1024 * 1024;

export class ApiError extends Error {
    constructor(message, status) {
        super(message);
        this.name = "ApiError";
        this.status = status;
    }
}

/**
 * A 401 from a normal API call means the session ended. The AuthProvider
 * listens for this event and sends the user back to the login page.
 * Login and registration 401s are ignored: they just mean "wrong password".
 */
export function announceSignedOut(path, response) {
    if (response.status !== 401) {
        return;
    }

    // A 401 from a sign-in attempt means "those credentials were wrong", not
    // "the session ended", so it must not trigger the signed-out event.
    const isSignInAttempt =
        path.startsWith("/api/auth/login") ||
        path.startsWith("/api/auth/register") ||
        path.startsWith("/api/auth/google");

    if (isSignInAttempt) {
        return;
    }

    window.dispatchEvent(new Event("sfs:unauthorized"));
}

async function readJson(response) {
    const contentType = response.headers.get("content-type") || "";

    if (!contentType.includes("application/json")) {
        return {};
    }

    try {
        return await response.json();
    } catch {
        return {};
    }
}

export async function requestJson(path, options = {}) {
    let response;

    try {
        response = await fetch(`${API_URL}${path}`, {
            credentials: "include",
            ...options
        });
    } catch {
        throw new ApiError(
            `Cannot reach the backend at ${API_URL}. Is it running?`,
            0
        );
    }

    const body = await readJson(response);
    announceSignedOut(path, response);

    if (!response.ok) {
        throw new ApiError(
            body.message || `Request failed (HTTP ${response.status}).`,
            response.status
        );
    }

    return body;
}

/**
 * Fetch raw bytes (the encrypted .sfs download) plus the response headers.
 *
 * The headers matter for integrity: the server sends the SHA-256 of the bytes
 * it just read from storage, and whether a stored hash existed at all.
 * Returns { blob, headers }.
 */
export async function requestBlobDetailed(path) {
    let response;

    try {
        response = await fetch(`${API_URL}${path}`, { credentials: "include" });
    } catch {
        throw new ApiError(
            `Cannot reach the backend at ${API_URL}. Is it running?`,
            0
        );
    }

    announceSignedOut(path, response);

    if (!response.ok) {
        const body = await readJson(response);
        throw new ApiError(
            body.message || `Download failed (HTTP ${response.status}).`,
            response.status
        );
    }

    return { blob: await response.blob(), headers: response.headers };
}

/** Fetch raw bytes (the encrypted .sfs download). */
export async function requestBlob(path) {
    const { blob } = await requestBlobDetailed(path);
    return blob;
}

/** POST JSON with the usual headers. */
export function postJson(path, payload) {
    return requestJson(path, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload)
    });
}

export { API_URL, MAX_UPLOAD_BYTES };
