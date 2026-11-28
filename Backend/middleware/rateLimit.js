const rateLimit = require("express-rate-limit");

/**
 * Login rate limiting.
 *
 * Successful logins are not counted, so a normal user is never locked out.
 * Repeated failures from one IP are stopped for 15 minutes.
 */
const loginLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    limit: 10,
    standardHeaders: "draft-7",
    legacyHeaders: false,
    skipSuccessfulRequests: true,
    message: {
        message: "Too many failed login attempts. Please try again in 15 minutes."
    }
});

/**
 * Registration limiting: stops one client from creating accounts in a loop.
 */
const registerLimiter = rateLimit({
    windowMs: 60 * 60 * 1000,
    limit: 20,
    standardHeaders: "draft-7",
    legacyHeaders: false,
    message: {
        message: "Too many accounts created from this address. Please try later."
    }
});

module.exports = { loginLimiter, registerLimiter };
