const express = require("express");

const { upload } = require("../config/upload");
const validateEncryptedFile = require("../middleware/validateEncryptedFile");
const { requireAuth } = require("../middleware/auth");
const {
    uploadFile,
    listFiles,
    downloadFile,
    deleteFile
} = require("../controllers/fileController");

const router = express.Router();

// Every file route requires a logged-in user. Ownership is then checked in the
// controller against req.userId, which comes from the verified session.
router.use(requireAuth);

// POST /api/files/upload  (multipart form-data, field name: encryptedFile)
router.post(
    "/upload",
    upload.single("encryptedFile"),
    validateEncryptedFile,
    uploadFile
);

// GET /api/files?q=&sort=&order=&page=&limit=
router.get("/", listFiles);

// GET /api/files/:fileId  (downloads one encrypted file owned by the user)
router.get("/:fileId", downloadFile);

// DELETE /api/files/:fileId  (deletes one encrypted file owned by the user)
router.delete("/:fileId", deleteFile);

module.exports = router;
