const config = require("../config/env");

const SAFE_METHODS = new Set(["GET", "HEAD", "OPTIONS"]);

/**
 * CSRF protection for state-changing requests.
 *
 * The session cookie is HttpOnly and SameSite, which already blocks most
 * cross-site form posts. On top of that, every POST/DELETE must come from an
 * allowed frontend origin. A browser always sends Origin on cross-origin
 * requests, so a page on another site cannot delete files or change an
 * account, even if the cookie were somehow attached.
 *
 * Requests without an Origin header (curl, server-to-server, tests) are
 * allowed: they are not made by a browser on behalf of another site.
 */
function verifyOrigin(req, res, next) {
    if (SAFE_METHODS.has(req.method)) {
        return next();
    }

    const origin = req.get("origin");

    if (!origin || config.clientOrigins.includes(origin)) {
        return next();
    }

    return res.status(403).json({
        message: "Request blocked: this origin is not allowed to change data."
    });
}

module.exports = { verifyOrigin };
