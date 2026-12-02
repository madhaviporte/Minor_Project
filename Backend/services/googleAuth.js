const { OAuth2Client } = require("google-auth-library");

const config = require("../config/env");

/**
 * Google Sign-In verification.
 *
 * The browser receives an ID token from Google Identity Services and posts it
 * to this API. Checking it happens in two clearly separated steps:
 *
 *   1. Fetch Google's public signing keys (a network call - it can fail or hang).
 *   2. Verify the token against those keys (local work, normally no network).
 *
 * The result records which step failed, so the controller can answer 503 for
 * "Google cannot be reached" and 401 for "this token is not valid".
 *
 * Nothing here inspects error messages, names or codes, and nothing here logs:
 * google-auth-library error messages can contain the raw ID token, so they are
 * caught and thrown away.
 */

// A hung key fetch must not leave the request open forever. gaxios (the HTTP
// client used by google-auth-library) has no default timeout.
const CERT_TIMEOUT_MS = 5000;

// The two outcomes the controller understands.
const RESULT_UNAVAILABLE = "unavailable"; // -> HTTP 503
const RESULT_INVALID = "invalid"; // -> HTTP 401

/**
 * Resolve or reject with `promise`, but reject after `timeoutMs` regardless.
 * The timeout is unref'd so a pending timer never keeps the process alive in
 * tests, and the original promise gets a no-op catch so a late rejection does
 * not become an unhandled rejection.
 */
function withTimeout(promise, timeoutMs) {
    promise.catch(() => {});

    let timer;

    const timeout = new Promise((resolve, reject) => {
        timer = setTimeout(() => {
            reject(new Error("Google certificate request timed out."));
        }, timeoutMs);

        if (typeof timer.unref === "function") {
            timer.unref();
        }
    });

    return Promise.race([promise, timeout]).finally(() => clearTimeout(timer));
}

/**
 * Build a verifier around one client id and one OAuth2Client.
 *
 * `clientId`, `client` and `timeoutMs` are injectable so the tests can run the
 * real logic with a fake client and no network access.
 */
function createGoogleAuthService({
    clientId,
    client,
    timeoutMs = CERT_TIMEOUT_MS
} = {}) {
    const expectedAudience = String(clientId || "").trim();

    /**
     * Verify one Google ID token.
     *
     * Returns one of:
     *   { ok: true, profile: { googleId, email, name } }
     *   { ok: false, reason: "unavailable" }  // key fetch failed or timed out
     *   { ok: false, reason: "invalid" }      // token or payload was rejected
     */
    async function verifyGoogleCredential(credential) {
        // Not configured: the feature is switched off, not broken.
        if (!expectedAudience) {
            return { ok: false, reason: RESULT_UNAVAILABLE };
        }

        if (typeof credential !== "string" || !credential.trim()) {
            return { ok: false, reason: RESULT_INVALID };
        }

        // ---- Phase 1: public signing keys (network) ----
        // This call never sees the token. Any failure here means Google's
        // service could not be reached, so it is an outage, not a bad token.
        try {
            await withTimeout(
                client.getFederatedSignonCertsAsync(),
                timeoutMs
            );
        } catch {
            return { ok: false, reason: RESULT_UNAVAILABLE };
        }

        // ---- Phase 2: token verification (no network) ----
        // The library checks the signature, the issuer, the audience and the
        // expiry. Everything that can fail here is about the token itself.
        let payload;

        try {
            const ticket = await client.verifyIdToken({
                idToken: credential,
                audience: expectedAudience
            });

            payload = ticket.getPayload();
        } catch {
            return { ok: false, reason: RESULT_INVALID };
        }

        if (!payload || typeof payload.sub !== "string" || !payload.sub) {
            return { ok: false, reason: RESULT_INVALID };
        }

        if (typeof payload.email !== "string" || !payload.email) {
            return { ok: false, reason: RESULT_INVALID };
        }

        // Only an address Google itself has verified may own an account.
        if (payload.email_verified !== true) {
            return { ok: false, reason: RESULT_INVALID };
        }

        return {
            ok: true,
            profile: {
                googleId: payload.sub,
                email: payload.email.trim().toLowerCase(),
                name: typeof payload.name === "string" ? payload.name : ""
            }
        };
    }

    return { verifyGoogleCredential };
}

/**
 * The one verifier the app uses. Exported as an object so the controller can be
 * tested by replacing `googleAuth.verifyGoogleCredential`.
 */
const googleAuth = createGoogleAuthService({
    clientId: config.google.clientId,
    client: new OAuth2Client(config.google.clientId)
});

module.exports = {
    createGoogleAuthService,
    googleAuth,
    withTimeout,
    CERT_TIMEOUT_MS,
    RESULT_UNAVAILABLE,
    RESULT_INVALID
};
