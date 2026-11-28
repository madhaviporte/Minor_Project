const User = require("../models/User");
const {
    SESSION_COOKIE,
    verifyToken,
    clearCookieOptions
} = require("../utils/authToken");

/**
 * Require a valid session for a route.
 *
 * The user id comes only from the signed JWT cookie - never from the request
 * body, query string or a header the browser controls. A missing, expired or
 * forged token is always a 401, and an account that no longer exists is
 * rejected too.
 */
async function requireAuth(req, res, next) {
    try {
        const token = req.cookies ? req.cookies[SESSION_COOKIE] : null;

        if (!token) {
            return res.status(401).json({ message: "You are not logged in." });
        }

        let payload;

        try {
            payload = verifyToken(token);
        } catch {
            res.clearCookie(SESSION_COOKIE, clearCookieOptions());
            return res
                .status(401)
                .json({ message: "Your session has expired. Please log in again." });
        }

        const user = await User.findById(payload.sub);

        if (!user) {
            res.clearCookie(SESSION_COOKIE, clearCookieOptions());
            return res
                .status(401)
                .json({ message: "Your account was not found. Please log in again." });
        }

        req.user = user;
        req.userId = user._id;
        next();
    } catch (error) {
        next(error);
    }
}

module.exports = { requireAuth };
