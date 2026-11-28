const jwt = require("jsonwebtoken");

const config = require("../config/env");

/**
 * JWT helpers.
 *
 * The token is the only thing that proves who the user is. It is delivered in
 * an HttpOnly cookie, so JavaScript on the page cannot read it.
 */

const ISSUER = "secure-file-storage";
const SESSION_COOKIE = config.cookie.name;

function createToken(userId) {
    return jwt.sign(
        { sub: userId.toString() },
        config.jwtSecret,
        {
            expiresIn: config.jwtExpiresIn,
            issuer: ISSUER
        }
    );
}

function verifyToken(token) {
    return jwt.verify(token, config.jwtSecret, { issuer: ISSUER });
}

/** Cookie options for setting the session cookie. */
function sessionCookieOptions() {
    return {
        httpOnly: true,
        secure: config.cookie.secure,
        sameSite: config.cookie.sameSite,
        path: "/",
        maxAge: config.cookie.maxAgeMs
    };
}

/**
 * Options for clearing the cookie. They must match the ones used to set it,
 * except for maxAge, or some browsers keep the old cookie.
 */
function clearCookieOptions() {
    return {
        httpOnly: true,
        secure: config.cookie.secure,
        sameSite: config.cookie.sameSite,
        path: "/"
    };
}

module.exports = {
    SESSION_COOKIE,
    createToken,
    verifyToken,
    sessionCookieOptions,
    clearCookieOptions
};
