const File = require("../models/File");
const {
    isValidFileId,
    validateUploadMetadata
} = require("../utils/validation");
const {
    resolveStoredPath,
    removeStoredFile,
    removeUploadedTempFile,
    storedFileExists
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
 * Multer has already saved the encrypted bytes and
 * middleware/validateEncryptedFile.js has checked the container header (SFS1
 * password format, or SFS2 hybrid format whose header must match the metadata).
 * This stores the metadata and returns it.
 */
async function uploadFile(req, res, next) {
    if (!req.file) {
        return res.status(400).json({ message: "Please select an encrypted file." });
    }

    try {
        const metadata = validateUploadMetadata(req.body, req.file.size);

        if (!metadata.ok) {
            // A rejected upload must not stay on disk.
            await removeUploadedTempFile(req.file.path);
            return res.status(400).json({ message: metadata.message });
        }

        const record = await File.create({
            userId: req.userId,
            originalName: metadata.values.originalName,
            storedName: req.file.filename,
            fileSize: metadata.values.fileSize,
            encryptedFileSize: req.file.size,
            mimeType: metadata.values.mimeType,
            uploadDate: new Date()
        });

        // Both upload flows (encrypt-then-upload and an existing .sfs file)
        // reach this point, so this one row covers them both. Only the display
        // name is recorded - never the bytes or the password.
        await recordActivity({
            userId: req.userId,
            type: "upload",
            fileName: record.originalName
        });

        return res.status(201).json({
            message: "Encrypted file uploaded successfully.",
            file: record.toPublicJSON()
        });
    } catch (error) {
        // If the database write failed, remove the orphaned file.
        await removeUploadedTempFile(req.file.path);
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

        const filePath = resolveStoredPath(record.storedName);

        if (!filePath || !(await storedFileExists(record.storedName))) {
            return res.status(404).json({
                message: "File not found in storage. It may have been removed."
            });
        }

        // Recorded before the bytes are streamed: the download has already
        // passed every ownership and storage check at this point.
        await recordActivity({
            userId: req.userId,
            type: "download",
            fileName: record.originalName
        });

        // Encrypted bytes are always sent as a generic binary attachment.
        // The download name is the original name plus .sfs, so the user can
        // tell their files apart on disk.
        res.download(
            filePath,
            `${record.originalName}.sfs`,
            {
                headers: {
                    "Content-Type": "application/octet-stream",
                    "X-Content-Type-Options": "nosniff",
                    "Cache-Control": "no-store"
                }
            },
            (error) => {
                if (error && !res.headersSent) {
                    next(error);
                }
            }
        );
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
