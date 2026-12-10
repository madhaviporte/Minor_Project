const File = require("../models/File");
const Share = require("../models/Share");
const User = require("../models/User");
const { describePublicKey } = require("../utils/keyValidation");
const {
    validateShareRequest,
    validateSfs3Envelope,
    isValidObjectId,
    MAX_ACTIVE_SHARES_PER_FILE
} = require("../utils/shareValidation");
const { detectSfsFormat } = require("../utils/sfsFormat");
const { sha256Equals } = require("../utils/integrity");
const {
    storedFileExists,
    readStoredHead,
    hashStoredFile,
    sendStoredFile
} = require("../services/storageService");
const { recordActivity } = require("../services/activityService");
const { NOT_FOUND_MESSAGE } = require("./userController");

/**
 * File sharing (Phase 6), sender side.
 *
 * A share does not move or re-encrypt anything on the server. The owner's
 * browser unwraps the file's AES key locally and re-wraps it with the
 * recipient's RSA public key; the server only stores that opaque envelope and
 * decides who may read it. So the checks here are about ownership, format and
 * bookkeeping - the server cannot see the key or the file, and never stores a
 * password, a private key or plaintext.
 */

// Same generic message the lookup endpoint uses, so creating a share cannot be
// used to learn whether an account exists.
const DUPLICATE_MESSAGE = "This file is already shared with that account.";
const NOT_SHAREABLE_MESSAGE =
    "Only files encrypted with the hybrid key format (SFS2) can be shared.";
const FORMAT_UNVERIFIED_MESSAGE =
    "The stored file's format could not be verified, so it cannot be shared right now.";
const SHARE_LIMIT_MESSAGE = `This file already has the maximum of ${MAX_ACTIVE_SHARES_PER_FILE} active shares. Revoke one before sharing it again.`;

// One message for "no such share", "not yours" and "revoked", so a share id
// cannot be probed and a revoked share reveals nothing.
const SHARE_NOT_FOUND_MESSAGE = "Share not found.";

/** The public part of the account that shared a file, or null if deleted. */
function senderJSON(owner) {
    if (!owner || !owner._id) {
        return null;
    }

    return {
        id: owner._id.toString(),
        name: owner.name,
        email: owner.email
    };
}

const DEFAULT_LIMIT = 20;
const MAX_LIMIT = 50;

/**
 * POST /api/shares
 *
 * body: { fileId, recipientId, sfs3Key }
 *
 * 201 { message, share }
 * 400 malformed ids / bad envelope / self-share / forbidden field
 * 404 file not found (or not the caller's) / recipient missing or keyless
 * 409 file is not an SFS2 container, share cap reached, or already shared
 *
 * `ownerId` is taken from the session, never from the body. Another user's file
 * is reported as "not found", so the endpoint cannot confirm that an id exists.
 */
async function createShare(req, res, next) {
    try {
        const input = validateShareRequest(req.body);

        if (!input.ok) {
            return res.status(400).json({ message: input.message });
        }

        const { fileId, recipientId, sfs3Key } = input.values;

        // Ownership check in the same query: a file belonging to someone else
        // is indistinguishable from a file that does not exist.
        const file = await File.findOne({ _id: fileId, userId: req.userId });

        if (!file) {
            return res.status(404).json({ message: "File not found." });
        }

        // Compared as text: req.userId may be a string or an ObjectId.
        if (String(recipientId) === String(req.userId)) {
            return res
                .status(400)
                .json({ message: "You cannot share a file with yourself." });
        }

        // `publicKey` is checked in code, not with $ne, because the project
        // enables Mongoose's sanitizeFilter.
        const recipient = await User.findOne({ _id: recipientId });

        if (!recipient || !recipient.publicKey) {
            return res.status(404).json({ message: NOT_FOUND_MESSAGE });
        }

        // The envelope must be well-formed base64 and exactly as long as this
        // recipient's RSA modulus. A share stored with a wrongly sized
        // envelope could never be opened, so it is refused here.
        const envelope = validateSfs3Envelope(sfs3Key, recipient.publicKey);

        if (!envelope.ok) {
            return res.status(400).json({ message: envelope.message });
        }

        if (!(await storedFileExists(file.storedName))) {
            return res.status(404).json({
                message: "File not found in storage. It may have been removed."
            });
        }

        // The database does not record which container a file is. Rather than
        // guess from its size, read the stored header - the same check the
        // upload middleware applied - so an SFS1 (password) file is refused
        // instead of being shared with a format it cannot use.
        const head = await readStoredHead(file.storedName, 4);

        if (!head) {
            return res.status(409).json({ message: FORMAT_UNVERIFIED_MESSAGE });
        }

        if (detectSfsFormat(head) !== "sfs2") {
            return res.status(409).json({ message: NOT_SHAREABLE_MESSAGE });
        }

        const activeShares = await Share.countDocuments({
            fileId: file._id,
            status: "active"
        });

        if (activeShares >= MAX_ACTIVE_SHARES_PER_FILE) {
            return res.status(409).json({ message: SHARE_LIMIT_MESSAGE });
        }

        // Checked first so the common case gets a clear message, and caught
        // again below in case two requests race past this query.
        const existing = await Share.findOne({
            fileId: file._id,
            recipientId: recipient._id,
            status: "active"
        });

        if (existing) {
            return res.status(409).json({ message: DUPLICATE_MESSAGE });
        }

        let share;

        try {
            share = await Share.create({
                fileId: file._id,
                // From the session, never from the request body.
                ownerId: req.userId,
                recipientId: recipient._id,
                sfs3Key: envelope.values.sfs3Key,
                recipientKeyFingerprint:
                    describePublicKey(recipient.publicKey).fingerprint || null
            });
        } catch (error) {
            if (error && error.code === 11000) {
                return res.status(409).json({ message: DUPLICATE_MESSAGE });
            }

            throw error;
        }

        await share.populate({ path: "recipientId", select: "name email" });

        res.set("Cache-Control", "no-store");

        return res.status(201).json({
            message: "File shared successfully.",
            share: share.toOwnerJSON()
        });
    } catch (error) {
        return next(error);
    }
}

/**
 * GET /api/shares/outgoing?fileId=&page=&limit=
 *
 * Only shares whose ownerId is the caller. Each row carries the file metadata
 * (when the file still exists) and the recipient's name and email. The envelope
 * is never part of this response.
 */
async function listOutgoingShares(req, res, next) {
    try {
        const parsedPage = Number.parseInt(req.query.page, 10);
        const parsedLimit = Number.parseInt(req.query.limit, 10);

        const page = Number.isFinite(parsedPage) && parsedPage > 0 ? parsedPage : 1;
        const limit =
            Number.isFinite(parsedLimit) && parsedLimit > 0
                ? Math.min(parsedLimit, MAX_LIMIT)
                : DEFAULT_LIMIT;

        const filter = { ownerId: req.userId };

        if (req.query.fileId !== undefined) {
            if (!isValidObjectId(req.query.fileId)) {
                return res.status(400).json({ message: "Invalid file ID." });
            }

            filter.fileId = req.query.fileId;
        }

        const [shares, total] = await Promise.all([
            Share.find(filter)
                .sort({ createdAt: -1, _id: -1 })
                .skip((page - 1) * limit)
                .limit(limit)
                .populate({ path: "recipientId", select: "name email" }),

            Share.countDocuments(filter)
        ]);

        // Files are fetched separately rather than with .populate("fileId"):
        // a deleted file then leaves fileId readable and the share is reported
        // as unavailable instead of silently disappearing.
        const fileIds = [
            ...new Set(shares.filter((share) => share.fileId).map((share) => share.fileId.toString()))
        ];

        // One lookup per distinct file on this page (at most 50). A single
        // `$in` query is not an option here: config/db.js enables Mongoose's
        // sanitizeFilter, which rewrites query operators and makes `$in` on an
        // ObjectId path fail to cast.
        const files = await Promise.all(
            fileIds.map((id) => File.findOne({ _id: id, userId: req.userId }))
        );

        const filesById = new Map(
            files
                .filter(Boolean)
                .map((record) => [record._id.toString(), record])
        );

        const views = shares.map((share) => {
            const record = share.fileId
                ? filesById.get(share.fileId.toString()) || null
                : null;

            return {
                ...share.toOwnerJSON(),
                file: record ? record.toPublicJSON() : null,
                fileAvailable: Boolean(record)
            };
        });

        res.set("Cache-Control", "no-store");

        return res.status(200).json({
            message: "Outgoing shares fetched successfully.",
            shares: views,
            pagination: {
                page,
                limit,
                total,
                totalPages: Math.max(1, Math.ceil(total / limit))
            }
        });
    } catch (error) {
        return next(error);
    }
}

/**
 * GET /api/shares/received?page=&limit=
 *
 * Only the caller's own ACTIVE shares, newest first. Each row carries the
 * sender's public profile and the file metadata; the envelope is deliberately
 * not part of this response (see GET /api/shares/:shareId for that).
 */
async function listReceivedShares(req, res, next) {
    try {
        const parsedPage = Number.parseInt(req.query.page, 10);
        const parsedLimit = Number.parseInt(req.query.limit, 10);

        const page = Number.isFinite(parsedPage) && parsedPage > 0 ? parsedPage : 1;
        const limit =
            Number.isFinite(parsedLimit) && parsedLimit > 0
                ? Math.min(parsedLimit, MAX_LIMIT)
                : DEFAULT_LIMIT;

        // The recipient and the status both come from the session and the
        // stored row - never from the request.
        const filter = { recipientId: req.userId, status: "active" };

        const [shares, total] = await Promise.all([
            Share.find(filter)
                .sort({ createdAt: -1, _id: -1 })
                .skip((page - 1) * limit)
                .limit(limit)
                // The sender. A deleted account populates to null.
                .populate({ path: "ownerId", select: "name email" }),

            Share.countDocuments(filter)
        ]);

        // The file record is fetched separately, so a deleted file is reported
        // as unavailable instead of hiding the share row.
        const files = await Promise.all(
            shares.map((share) =>
                share.fileId ? File.findById(share.fileId) : null
            )
        );

        const views = shares.map((share, index) =>
            share.toReceivedJSON(files[index], senderJSON(share.ownerId))
        );

        res.set("Cache-Control", "no-store");

        return res.status(200).json({
            message: "Incoming shares fetched successfully.",
            shares: views,
            pagination: {
                page,
                limit,
                total,
                totalPages: Math.max(1, Math.ceil(total / limit))
            }
        });
    } catch (error) {
        return next(error);
    }
}

/**
 * GET /api/shares/:shareId
 *
 * One active share belonging to the caller, including the SFS3 envelope the
 * recipient's browser needs. The owner and every other user get the same 404
 * as for a share that does not exist.
 */
async function getReceivedShare(req, res, next) {
    try {
        if (!isValidObjectId(req.params.shareId)) {
            return res.status(400).json({ message: "Invalid share ID." });
        }

        const share = await Share.findOne({
            _id: req.params.shareId,
            recipientId: req.userId,
            status: "active"
        }).populate({ path: "ownerId", select: "name email" });

        if (!share) {
            return res.status(404).json({ message: SHARE_NOT_FOUND_MESSAGE });
        }

        const file = share.fileId ? await File.findById(share.fileId) : null;

        res.set("Cache-Control", "no-store");

        return res.status(200).json({
            message: "Share fetched successfully.",
            share: {
                ...share.toRecipientJSON(file),
                sender: senderJSON(share.ownerId),
                fileAvailable: Boolean(file)
            }
        });
    } catch (error) {
        return next(error);
    }
}

/**
 * GET /api/shares/:shareId/download
 *
 * Streams the SAME stored ciphertext the owner downloads. The integrity check
 * is the owner path's check: the hash is recomputed from storage and compared
 * with the hash saved at upload time before a single byte is sent.
 *
 * A revoked share, another user's share id and a share whose file is gone all
 * answer 404.
 */
async function downloadSharedFile(req, res, next) {
    try {
        if (!isValidObjectId(req.params.shareId)) {
            return res.status(400).json({ message: "Invalid share ID." });
        }

        // `status: "active"` is part of the query, so a revoked share is simply
        // not found - there is no second code path that could forget to check.
        const share = await Share.findOne({
            _id: req.params.shareId,
            recipientId: req.userId,
            status: "active"
        });

        if (!share) {
            return res.status(404).json({ message: SHARE_NOT_FOUND_MESSAGE });
        }

        // The file this share points at. If it was deleted, the share is dead.
        const record = share.fileId ? await File.findById(share.fileId) : null;

        if (!record) {
            return res.status(404).json({ message: SHARE_NOT_FOUND_MESSAGE });
        }

        if (!(await storedFileExists(record.storedName))) {
            return res.status(404).json({
                message: "File not found in storage. It may have been removed."
            });
        }

        // Same integrity gate as the owner download: nothing is sent until the
        // stored bytes match the hash recorded at upload time.
        const actualSha256 = await hashStoredFile(record.storedName);
        const hasStoredHash = Boolean(record.encryptedSha256);

        if (hasStoredHash && !sha256Equals(actualSha256, record.encryptedSha256)) {
            return res.status(500).json({
                message:
                    "The stored file failed its SHA-256 integrity check, so it was not downloaded. It may have been corrupted or modified in storage."
            });
        }

        res.set("X-Content-SHA256", actualSha256);
        res.set("X-Integrity-Status", hasStoredHash ? "verified" : "unverified");

        // Recorded for the recipient only after the integrity check passed.
        await recordActivity({
            userId: req.userId,
            type: "download",
            fileName: record.originalName
        });

        // The same ciphertext the owner would get. Only the recipient's RSA
        // private key (which never leaves their browser) can open the envelope.
        await sendStoredFile(res, record.storedName, `${record.originalName}.sfs`);
    } catch (error) {
        return next(error);
    }
}

/**
 * DELETE /api/shares/:shareId
 *
 * Revokes one share. The row is kept (status + revokedAt) so the sender's
 * outgoing list still shows what happened, while every recipient query filters
 * on "active". Repeating the request is harmless.
 */
async function revokeShare(req, res, next) {
    try {
        if (!isValidObjectId(req.params.shareId)) {
            return res.status(400).json({ message: "Invalid share ID." });
        }

        // Only the owner: the recipient and everyone else get a 404.
        const share = await Share.findOne({
            _id: req.params.shareId,
            ownerId: req.userId
        });

        if (!share) {
            return res.status(404).json({ message: SHARE_NOT_FOUND_MESSAGE });
        }

        res.set("Cache-Control", "no-store");

        if (share.status === "revoked") {
            return res.status(200).json({
                message: "Share is already revoked.",
                shareId: share._id.toString(),
                revokedAt: share.revokedAt || null
            });
        }

        const revokedAt = new Date();

        share.status = "revoked";
        share.revokedAt = revokedAt;
        await share.save();

        const record = share.fileId ? await File.findById(share.fileId) : null;

        await recordActivity({
            userId: req.userId,
            type: "revoke",
            fileName: record ? record.originalName : "Deleted encrypted file"
        });

        return res.status(200).json({
            message: "Share revoked.",
            shareId: share._id.toString(),
            revokedAt
        });
    } catch (error) {
        return next(error);
    }
}

module.exports = {
    createShare,
    listReceivedShares,
    listOutgoingShares,
    getReceivedShare,
    downloadSharedFile,
    revokeShare,
    DUPLICATE_MESSAGE,
    NOT_SHAREABLE_MESSAGE,
    SHARE_NOT_FOUND_MESSAGE
};
