const express = require("express");

const { requireAuth } = require("../middleware/auth");
const {
    getKeyStatus,
    saveKeyPair,
    getEncryptedPrivateKey
} = require("../controllers/keyController");

const router = express.Router();

// Every key route belongs to the logged-in user. The user id always comes from
// the verified session cookie, never from the request body.
router.use(requireAuth);

// GET /api/keys/me  (does this account have a key pair?)
router.get("/me", getKeyStatus);

// POST /api/keys  ({ publicKey, encryptedPrivateKey })
router.post("/", saveKeyPair);

// GET /api/keys/me/private-key  (the encrypted blob, never the plain key)
router.get("/me/private-key", getEncryptedPrivateKey);

module.exports = router;
