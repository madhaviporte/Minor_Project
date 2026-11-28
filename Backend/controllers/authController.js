const User = require("../models/User");
const {
    SESSION_COOKIE,
    createToken,
    sessionCookieOptions,
    clearCookieOptions
} = require("../utils/authToken");
const { validateRegistration, validateLogin } = require("../utils/validation");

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

        if (!user || !(await user.verifyPassword(password))) {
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

module.exports = { register, login, logout, me };
