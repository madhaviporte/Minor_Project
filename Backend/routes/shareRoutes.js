const express = require("express");

const { requireAuth } = require("../middleware/auth");
const { shareCreateLimiter } = require("../middleware/rateLimit");
const {
    createShare,
    listReceivedShares,
    listOutgoingShares,
    getReceivedShare,
    downloadSharedFile,
    revokeShare
} = require("../controllers/shareController");

const router = express.Router();

// A share is always made by, and listed for, the signed-in user.
router.use(requireAuth);

// POST /api/shares  { fileId, recipientId, sfs3Key }
router.post("/", shareCreateLimiter, createShare);

// GET /api/shares/received?page=&limit=  (shares this user received)
router.get("/received", listReceivedShares);

// GET /api/shares/outgoing?fileId=&page=&limit=  (shares this user made)
router.get("/outgoing", listOutgoingShares);

// The static paths above must stay before "/:shareId".
// GET /api/shares/:shareId  (detail + SFS3 envelope, recipient only)
router.get("/:shareId", getReceivedShare);

// GET /api/shares/:shareId/download  (same integrity gate as the owner path)
router.get("/:shareId/download", downloadSharedFile);

// DELETE /api/shares/:shareId  (owner revokes; the row is kept)
router.delete("/:shareId", revokeShare);

module.exports = router;
