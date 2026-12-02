const express = require("express");

const {
    register,
    login,
    googleLogin,
    logout,
    me
} = require("../controllers/authController");
const { requireAuth } = require("../middleware/auth");
const { loginLimiter, registerLimiter } = require("../middleware/rateLimit");

const router = express.Router();

// POST /api/auth/register
router.post("/register", registerLimiter, register);

// POST /api/auth/login
router.post("/login", loginLimiter, login);

// POST /api/auth/google  (Google Identity Services ID token)
// The same limiter as a password login, so repeated bad tokens are throttled.
router.post("/google", loginLimiter, googleLogin);

// POST /api/auth/logout
router.post("/logout", logout);

// GET /api/auth/me  (used by the frontend to restore the session on reload)
router.get("/me", requireAuth, me);

module.exports = router;
