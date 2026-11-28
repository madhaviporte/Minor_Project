const express = require("express");

const { register, login, logout, me } = require("../controllers/authController");
const { requireAuth } = require("../middleware/auth");
const { loginLimiter, registerLimiter } = require("../middleware/rateLimit");

const router = express.Router();

// POST /api/auth/register
router.post("/register", registerLimiter, register);

// POST /api/auth/login
router.post("/login", loginLimiter, login);

// POST /api/auth/logout
router.post("/logout", logout);

// GET /api/auth/me  (used by the frontend to restore the session on reload)
router.get("/me", requireAuth, me);

module.exports = router;
