const express = require("express");

const { requireAuth } = require("../middleware/auth");
const { recipientLookupLimiter } = require("../middleware/rateLimit");
const { lookupRecipient } = require("../controllers/userController");

const router = express.Router();

// Only a signed-in user may look another account up.
router.use(requireAuth);

// GET /api/users/lookup?email=<exact address>
// Rate-limited: repeated guesses from one client are stopped.
router.get("/lookup", recipientLookupLimiter, lookupRecipient);

module.exports = router;
