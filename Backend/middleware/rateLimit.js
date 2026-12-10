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

/**
 * Recipient lookup limiting (Phase 6).
 *
 * The lookup endpoint accepts only exact email addresses and answers one
 * generic 404, but without a limit it would still make a useful guessing
 * oracle. 20 lookups per hour from one IP is far more than a person sharing
 * files needs and far too few to enumerate accounts.
 */
const recipientLookupLimiter = rateLimit({
    windowMs: 60 * 60 * 1000,
    limit: 20,
    standardHeaders: "draft-7",
    legacyHeaders: false,
    message: {
        message: "Too many recipient lookups. Please try again later."
    }
});

/**
 * Share creation limiting (Phase 6).
 *
 * Every share stores an RSA envelope and grows a file's share list, so one
 * client should not be able to create them in a tight loop. 100 per hour from
 * one IP is far above normal use.
 */
const shareCreateLimiter = rateLimit({
    windowMs: 60 * 60 * 1000,
    limit: 100,
    standardHeaders: "draft-7",
    legacyHeaders: false,
    message: {
        message: "Too many shares created from this address. Please try again later."
    }
});

module.exports = {
    loginLimiter,
    registerLimiter,
    recipientLookupLimiter,
    shareCreateLimiter
};
