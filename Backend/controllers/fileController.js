const File = require("../models/File");
const Share = require("../models/Share");
const {
    isValidFileId,
    validateUploadMetadata,
    readOptionalSha256
} = require("../utils/validation");
const { sha256File, sha256Equals } = require("../utils/integrity");
const {
    saveUploadedFile,
    sendStoredFile,
    removeStoredFile,
    removeUploadedTempFile,
    storedFileExists,
    hashStoredFile
} = require("../services/storageService");
const { recordActivity } = require("../services/activityService");

/**
 * All file operations are scoped to `req.userId`, which is set from the
 * verified session cookie. A userId sent by the browser is never used, and
 * every query filters on the owner.
 */

const SORT_FIELDS = new Set(["uploadDate", "fileSize", "originalName"]);
const DEFAULT_LIMIT = 20;
const MAX_LIMIT = 100;

// File-type filter used by the dashboard. Only the extension of the stored
// display name is used; the encrypted file is never opened.
const FILE_TYPE_FILTERS = {
    pdf: ["pdf"],
    images: ["jpg", "jpeg", "png", "gif", "webp", "bmp", "svg"],
    text: ["txt", "md", "log", "csv"],
    documents: ["pdf", "doc", "docx", "odt", "rtf", "ppt", "pptx", "xls", "xlsx", "ods"],
    audio: ["mp3", "wav", "m4a", "ogg"],
    video: ["mp4", "mov", "webm", "avi", "mkv"],
    archives: ["zip", "rar", "7z", "tar", "gz"]
};

function escapeRegex(value) {
    return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

/**
 * POST /api/files/upload
 *
 * Multer has already saved the encrypted bytes to a temporary file and
 * middleware/validateEncryptedFile.js has checked the container header (SFS1
 * password format, or SFS2 hybrid format whose header must match the metadata).
 * This commits those bytes to the configured storage driver and stores the
 * metadata.
 */
async function uploadFile(req, res, next) {
    if (!req.file) {
        return res.status(400).json({ message: "Please select an encrypted file." });
    }

    // Multer's temporary copy is removed before any response is sent, so a
    // client (or a later request) never sees a leftover temp file.
    const tempPath = req.file.path;

    try {
        const metadata = validateUploadMetadata(req.body, req.file.size);

        if (!metadata.ok) {
            await removeUploadedTempFile(tempPath);
            return res.status(400).json({ message: metadata.message });
        }

        // SHA-256 of the original file, computed in the browser before
        // encryption. Optional, and never trusted by the server: it is stored
        // so the browser can compare it again after decryption.
        const originalHash = readOptionalSha256(req.body && req.body.originalSha256);

        if (!originalHash.ok) {
            await removeUploadedTempFile(tempPath);
            return res.status(400).json({ message: originalHash.message });
        }

        // SHA-256 of the encrypted bytes, computed here from the file the
        // server actually received. The browser never sends this value, so it
        // is the trusted baseline for every later download.
        const encryptedSha256 = await sha256File(req.file.path);

        // Hand the already-validated encrypted container to the storage driver:
        // a move into the storage folder on disk, or an upload to the private
        // bucket. Only these encrypted bytes are ever stored.
        await saveUploadedFile(req.file.path, req.file.filename);

        let record;

        try {
            record = await File.create({
                userId: req.userId,
                originalName: metadata.values.originalName,
                storedName: req.file.filename,
                fileSize: metadata.values.fileSize,
                encryptedFileSize: req.file.size,
                mimeType: metadata.values.mimeType,
                encryptedSha256,
                originalSha256: originalHash.value,
                uploadDate: new Date()
            });
        } catch (error) {
            // No metadata was stored, so the bytes must not stay behind either.
            // Without this the file could never be listed, downloaded or deleted.
            await removeStoredFile(req.file.filename);
            throw error;
        }

        // Both upload flows (encrypt-then-upload and an existing .sfs file)
        // reach this point, so this one row covers them both. Only the display
        // name is recorded - never the bytes or the password.
        await recordActivity({
            userId: req.userId,
            type: "upload",
            fileName: record.originalName
        });

        // The temporary copy is never needed once the upload succeeded. A
        // missing file is fine here.
        await removeUploadedTempFile(tempPath);

        return res.status(201).json({
            message: "Encrypted file uploaded successfully.",
            file: record.toPublicJSON()
        });
    } catch (error) {
        // Clean up before the error handler writes the response, not after it.
        await removeUploadedTempFile(tempPath);
        return next(error);
    }
}

/**
 * GET /api/files?q=&sort=&order=&page=&limit=
 *
 * Lists only the logged-in user's files, with search, sorting and pagination.
 * The summary (file count and storage used) covers all of the user's files,
 * not just the current page.
 */
async function listFiles(req, res, next) {
    try {
        const search = typeof req.query.q === "string" ? req.query.q.trim() : "";
        const sortField = SORT_FIELDS.has(req.query.sort)
            ? req.query.sort
            : "uploadDate";
        const sortDirection = req.query.order === "asc" ? 1 : -1;

        const parsedPage = Number.parseInt(req.query.page, 10);
        const parsedLimit = Number.parseInt(req.query.limit, 10);

        const page = Number.isFinite(parsedPage) && parsedPage > 0 ? parsedPage : 1;
        const limit =
            Number.isFinite(parsedLimit) && parsedLimit > 0
                ? Math.min(parsedLimit, MAX_LIMIT)
                : DEFAULT_LIMIT;

        const typeKey =
            typeof req.query.type === "string"
                ? req.query.type.trim().toLowerCase()
                : "";
        const extensions = FILE_TYPE_FILTERS[typeKey];

        const conditions = [{ userId: req.userId }];

        if (search) {
            // A RegExp (not a $regex object) keeps working with Mongoose's
            // sanitizeFilter option, and the input is escaped first.
            conditions.push({
                originalName: new RegExp(escapeRegex(search.slice(0, 100)), "i")
            });
        }

        if (extensions) {
            conditions.push({
                originalName: new RegExp(`\\.(${extensions.join("|")})$`, "i")
            });
        }

        const filter = conditions.length === 1 ? conditions[0] : { $and: conditions };

        const [records, total, summaryRows] = await Promise.all([
            File.find(filter)
                .sort({ [sortField]: sortDirection, _id: sortDirection })
                .skip((page - 1) * limit)
                .limit(limit),

            File.countDocuments(filter),

            File.aggregate([
                { $match: { userId: req.userId } },
                {
                    $group: {
                        _id: null,
                        totalFiles: { $sum: 1 },
                        totalOriginalSize: { $sum: "$fileSize" },
                        totalEncryptedSize: { $sum: "$encryptedFileSize" }
                    }
                }
            ])
        ]);

        const summaryRow = summaryRows[0] || {
            totalFiles: 0,
            totalOriginalSize: 0,
            totalEncryptedSize: 0
        };

        return res.status(200).json({
            message: "Files fetched successfully.",
            files: records.map((record) => record.toPublicJSON()),
            pagination: {
                page,
                limit,
                total,
                totalPages: Math.max(1, Math.ceil(total / limit))
            },
            summary: {
                totalFiles: summaryRow.totalFiles,
                totalOriginalSize: summaryRow.totalOriginalSize,
                totalEncryptedSize: summaryRow.totalEncryptedSize
            }
        });
    } catch (error) {
        return next(error);
    }
}

/**
 * GET /api/files/:fileId
 *
 * Sends one encrypted file back to its owner.
 * Someone else's file is reported as "not found", so the response cannot be
 * used to confirm that a file id exists.
 */
async function downloadFile(req, res, next) {
    try {
        if (!isValidFileId(req.params.fileId)) {
            return res.status(400).json({ message: "Invalid file ID." });
        }

        const record = await File.findOne({
            _id: req.params.fileId,
            userId: req.userId
        });

        if (!record) {
            return res.status(404).json({ message: "File not found." });
        }

        if (!(await storedFileExists(record.storedName))) {
            return res.status(404).json({
                message: "File not found in storage. It may have been removed."
            });
        }

        // Integrity check before a single byte is sent.
        //
        // The hash is recomputed from the bytes as they are stored right now
        // and compared with the hash saved when the file was uploaded. A
        // mismatch means the stored object was corrupted or replaced, so the
        // download is refused instead of handing over damaged bytes.
        //
        // Records created before this feature have no saved hash. They stay
        // downloadable, and the browser is told the file is "unverified".
        const actualSha256 = await hashStoredFile(record.storedName);
        const hasStoredHash = Boolean(record.encryptedSha256);

        if (hasStoredHash && !sha256Equals(actualSha256, record.encryptedSha256)) {
            return res.status(500).json({
                message:
                    "The stored file failed its SHA-256 integrity check, so it was not downloaded. It may have been corrupted or modified in storage."
            });
        }

        // The browser reads these to repeat the check on the bytes it received
        // and to know whether a stored baseline existed at all.
        res.set("X-Content-SHA256", actualSha256);
        res.set("X-Integrity-Status", hasStoredHash ? "verified" : "unverified");

        // Recorded before the bytes are streamed: the download has already
        // passed every ownership and storage check at this point.
        await recordActivity({
            userId: req.userId,
            type: "download",
            fileName: record.originalName
        });

        // Encrypted bytes are always sent as a generic binary attachment.
        // The download name is the original name plus .sfs, so the user can
        // tell their files apart on disk. The storage driver streams the bytes
        // (local disk or S3) - the browser never talks to the bucket directly.
        await sendStoredFile(res, record.storedName, `${record.originalName}.sfs`);
    } catch (error) {
        next(error);
    }
}

/**
 * DELETE /api/files/:fileId
 *
 * Removes the stored encrypted file and its metadata, but only for its owner.
 */
async function deleteFile(req, res, next) {
    try {
        if (!isValidFileId(req.params.fileId)) {
            return res.status(400).json({ message: "Invalid file ID." });
        }

        const record = await File.findOne({
            _id: req.params.fileId,
            userId: req.userId
        });

        if (!record) {
            return res.status(404).json({ message: "File not found." });
        }

        // Remove the bytes first: if that fails, the metadata stays, so the
        // file is still listable instead of silently disappearing.
        await removeStoredFile(record.storedName);

        await File.deleteOne({ _id: record._id, userId: req.userId });

        // Sharing (Phase 6): every grant now points at bytes that no longer
        // exist. Revoking instead of deleting keeps the sender's history, and
        // it takes the file out of every recipient list and download path.
        await Share.updateMany(
            { fileId: record._id, status: "active" },
            { $set: { status: "revoked", revokedAt: new Date() } }
        );

        await recordActivity({
            userId: req.userId,
            type: "delete",
            fileName: record.originalName
        });

        return res.status(200).json({
            message: "Encrypted file deleted.",
            fileId: record._id.toString()
        });
    } catch (error) {
        return next(error);
    }
}

module.exports = { uploadFile, listFiles, downloadFile, deleteFile };
