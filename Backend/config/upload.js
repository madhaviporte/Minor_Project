const crypto = require("crypto");
const fs = require("fs");
const multer = require("multer");

const config = require("./env");
const { MAX_CONTAINER_OVERHEAD } = require("../utils/sfs2Format");

// Where committed encrypted .sfs files live (local driver). Configurable
// through STORAGE_DIR. With STORAGE_DRIVER=s3 this folder is not used for the
// stored bytes at all - see services/storageService.js.
const UPLOAD_DIR = config.storageDir;

// Multer writes every incoming file here first. Nothing in this folder is a
// stored file: the storage driver commits it (rename on disk, upload to S3) and
// the caller removes the temporary copy afterwards.
const UPLOAD_TEMP_DIR = config.uploadTempDir;

// The original file limit stays 20 MB. An encrypted copy is always a little
// larger, so the multipart limit allows exactly the largest SFS2 container
// overhead (header, wrapped key, name, MIME type, iv and tag) on top of it.
// A real 20 MB file is therefore never rejected because of encryption.
const MAX_FILE_SIZE = config.maxFileSize;
const MAX_ENCRYPTED_FILE_SIZE = MAX_FILE_SIZE + MAX_CONTAINER_OVERHEAD;

// The multipart field name the frontend uses.
const UPLOAD_FIELD_NAME = "encryptedFile";

// Create the upload folders on startup so a fresh clone works immediately.
fs.mkdirSync(UPLOAD_TEMP_DIR, { recursive: true });

if (config.storageDriver === "local") {
    fs.mkdirSync(UPLOAD_DIR, { recursive: true });
}

const storage = multer.diskStorage({
    destination: (req, file, cb) => {
        cb(null, UPLOAD_TEMP_DIR);
    },

    // The client file name is never used on disk: it gets a random UUID.
    // This avoids path traversal and name collisions.
    filename: (req, file, cb) => {
        cb(null, `${crypto.randomUUID()}.sfs`);
    }
});

function fileFilter(req, file, cb) {
    // The extension check is only a first filter. The real check (the "SFS1" or
    // "SFS2" header written by the browser) happens in
    // middleware/validateEncryptedFile.js.
    const extension = require("path").extname(file.originalname || "").toLowerCase();

    if (extension !== ".sfs") {
        const error = new Error("Only encrypted .sfs files are allowed.");
        error.status = 400;
        return cb(error);
    }

    cb(null, true);
}

const upload = multer({
    storage,
    fileFilter,
    limits: {
        fileSize: MAX_ENCRYPTED_FILE_SIZE,
        files: 1
    }
});

module.exports = {
    upload,
    UPLOAD_DIR,
    UPLOAD_TEMP_DIR,
    MAX_FILE_SIZE,
    MAX_ENCRYPTED_FILE_SIZE,
    UPLOAD_FIELD_NAME
};
