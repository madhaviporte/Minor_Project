const User = require("../models/User");
const { googleAuth } = require("../services/googleAuth");
const {
    SESSION_COOKIE,
    createToken,
    sessionCookieOptions,
    clearCookieOptions
} = require("../utils/authToken");
const {
    validateRegistration,
    validateLogin,
    deriveDisplayName
} = require("../utils/validation");

// Fixed, generic messages. They never contain a Google error or token detail.
const GOOGLE_UNAVAILABLE_MESSAGE =
    "Google sign-in is temporarily unavailable. Please try again later.";
const GOOGLE_FAILED_MESSAGE = "Google sign-in failed. Please try again.";
const GOOGLE_ACCOUNT_EXISTS_MESSAGE =
    "An account with this email already exists. Log in with your password instead.";
const GOOGLE_LINKED_ELSEWHERE_MESSAGE =
    "This Google account is already linked to a different account.";

/**
 * POST /api/auth/register
 */
async function register(req, res, next) {
    try {
        const result = validateRegistration(req.body);

        if (!result.ok) {
            return res.status(400).json({ message: result.message });
        }

        const { name, email, password } = result.values;

        // Friendly duplicate check. The unique index below is the real guard
        // against two simultaneous registrations.
        const existingUser = await User.findOne({ email });

        if (existingUser) {
            return res
                .status(409)
                .json({ message: "An account with this email already exists." });
        }

        const user = await User.create({ name, email, password });

        res.cookie(SESSION_COOKIE, createToken(user._id), sessionCookieOptions());

        return res.status(201).json({
            message: "Account created.",
            user: user.toPublicJSON()
        });
    } catch (error) {
        if (error && error.code === 11000) {
            return res
                .status(409)
                .json({ message: "An account with this email already exists." });
        }

        return next(error);
    }
}

/**
 * POST /api/auth/login
 *
 * Wrong email and wrong password get the same message, so the response cannot
 * be used to find out which emails are registered.
 */
async function login(req, res, next) {
    try {
        const result = validateLogin(req.body);

        if (!result.ok) {
            return res.status(400).json({ message: result.message });
        }

        const { email, password } = result.values;

        const user = await User.findOne({ email }).select("+password");

        // A Google-only account has no password, so it can never be entered
        // here. The same generic message keeps the response from revealing
        // which kind of account the email belongs to.
        if (!user || !user.password || !(await user.verifyPassword(password))) {
            return res
                .status(401)
                .json({ message: "Incorrect email or password." });
        }

        res.cookie(SESSION_COOKIE, createToken(user._id), sessionCookieOptions());

        return res.status(200).json({
            message: "Logged in.",
            user: user.toPublicJSON()
        });
    } catch (error) {
        return next(error);
    }
}

/**
 * POST /api/auth/google
 *
 * The browser sends the ID token it received from Google Identity Services.
 * The token is checked in memory and never stored.
 *
 * An account that already uses the same verified email is linked, not
 * duplicated: Google has confirmed that the address (email_verified) belongs
 * to the person signing in. Only `googleId` is written - the password hash,
 * files and key pair are left untouched, so the account keeps working with its
 * password.
 *
 * Responses:
 *   400  no credential in the request
 *   401  the token (or its payload) is not acceptable
 *   409  the email or the Google account already belongs to another account
 *   503  Google's signing keys could not be fetched (or Google is not configured)
 *   200  logged in with the existing session cookie
 */
async function googleLogin(req, res) {
    const credential =
        req.body && typeof req.body.credential === "string"
            ? req.body.credential.trim()
            : "";

    if (!credential) {
        return res
            .status(400)
            .json({ message: "A Google credential is required." });
    }

    let result;

    try {
        result = await googleAuth.verifyGoogleCredential(credential);
    } catch {
        // The service is written not to throw. If that ever changes, the raw
        // Google error must not reach the central error handler, which logs
        // err.message and could print token details.
        console.error("Google sign-in unavailable");
        return res.status(503).json({ message: GOOGLE_UNAVAILABLE_MESSAGE });
    }

    if (!result || !result.ok) {
        if (result && result.reason === "unavailable") {
            console.error("Google sign-in unavailable");
            return res.status(503).json({ message: GOOGLE_UNAVAILABLE_MESSAGE });
        }

        return res.status(401).json({ message: GOOGLE_FAILED_MESSAGE });
    }

    try {
        const { googleId, email, name } = result.profile;

        // 1. A returning Google user.
        let user = await User.findOne({ googleId });

        if (!user) {
            // 2. An account that already uses this email, for example one made
            // with a password. The service has already required Google's
            // email_verified claim, so the address belongs to the person
            // signing in and the Google id is linked to that account rather
            // than creating a second account for the same person.
            const existing = await User.findOne({ email });

            if (existing) {
                // That email is already tied to a different Google account, so
                // this one must not take it over.
                if (existing.googleId) {
                    return res
                        .status(409)
                        .json({ message: GOOGLE_LINKED_ELSEWHERE_MESSAGE });
                }

                try {
                    // Only googleId is written: save() sends just the modified
                    // path, so the password hash, the encrypted key pair and
                    // every other field stay exactly as they are.
                    existing.googleId = googleId;
                    user = await existing.save();
                } catch (error) {
                    if (!error || error.code !== 11000) {
                        throw error;
                    }

                    // Two sign-ins raced and another request linked an account
                    // first. Only the same email may be accepted here.
                    const linked = await User.findOne({ googleId });

                    if (!linked || linked.email !== email) {
                        return res
                            .status(409)
                            .json({ message: GOOGLE_LINKED_ELSEWHERE_MESSAGE });
                    }

                    user = linked;
                }
            } else {
                // 3. A brand new account. It has no password at all.
                try {
                    user = await User.create({
                        name: deriveDisplayName({ name, email }),
                        email,
                        googleId
                    });
                } catch (error) {
                    if (!error || error.code !== 11000) {
                        throw error;
                    }

                    // Two sign-ins raced: the same Google account was just
                    // created, or the email was taken in the meantime.
                    user = await User.findOne({ googleId });

                    if (!user) {
                        return res
                            .status(409)
                            .json({ message: GOOGLE_ACCOUNT_EXISTS_MESSAGE });
                    }
                }
            }
        }

        res.cookie(SESSION_COOKIE, createToken(user._id), sessionCookieOptions());

        return res.status(200).json({
            message: "Logged in.",
            user: user.toPublicJSON()
        });
    } catch (error) {
        console.error("Google sign-in failed:", error.message);
        return res
            .status(500)
            .json({ message: "Something went wrong on the server." });
    }
}

/**
 * POST /api/auth/logout
 *
 * The cookie is cleared. Tokens are stateless, so the browser is what forgets
 * the session; the cookie is HttpOnly, so this endpoint is the only way to
 * remove it.
 */
async function logout(req, res) {
    res.clearCookie(SESSION_COOKIE, clearCookieOptions());
    return res.status(200).json({ message: "Logged out." });
}

/**
 * GET /api/auth/me
 */
async function me(req, res) {
    return res.status(200).json({ user: req.user.toPublicJSON() });
}

module.exports = { register, login, googleLogin, logout, me };
