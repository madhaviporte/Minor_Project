const mongoose = require("mongoose");

/**
 * One sharing grant: "this recipient is allowed to download this file".
 *
 * Nothing about the file itself changes. The encrypted .sfs object on disk (or
 * in the bucket) is exactly the same SFS2 file the owner uploaded; its AES key
 * is wrapped for the owner inside that file. To let a second person open it,
 * the owner's browser unwraps the AES key and re-wraps it with the recipient's
 * RSA public key. The result is the `sfs3Key` field below: 256 opaque bytes
 * (base64) that only the recipient's private key can open.
 *
 * The server can never read it. It stores the envelope, decides who may ask
 * for it, and stops answering after a revoke.
 *
 * SFS3 envelope layout, before RSA-OAEP encryption (81 bytes):
 *
 *   "SFS3" (4) | version 1 (1) | fileId (12) | encryptedSha256 (32)
 *   | AES-256 file key (32)
 *
 * The file id and ciphertext hash are inside the envelope so the server cannot
 * quietly hand this key to another user or attach it to another file: the
 * browser checks both before it decrypts anything.
 */
const SHARE_STATUSES = ["active", "revoked"];

// A 4096-bit envelope is about 950 base64 characters; 2000 leaves room and
// still keeps a hostile request small (the JSON body limit is 10kb).
const SFS3_KEY_MAX_CHARS = 2000;

const shareSchema = new mongoose.Schema(
    {
        // The file being shared. Every route re-checks that it still exists.
        fileId: {
            type: mongoose.Schema.Types.ObjectId,
            ref: "File",
            required: true,
            index: true
        },

        // Copied from File.userId when the share is created, so an ownership
        // check never needs a second query. Always taken from the session.
        ownerId: {
            type: mongoose.Schema.Types.ObjectId,
            ref: "User",
            required: true,
            index: true
        },

        // The person who may download. Always resolved on the server from an
        // exact email match, never trusted from the request body.
        recipientId: {
            type: mongoose.Schema.Types.ObjectId,
            ref: "User",
            required: true,
            index: true
        },

        // base64 of RSA-OAEP-SHA256(recipientPublicKey, SFS3 payload).
        // Opaque to the server; never logged.
        sfs3Key: {
            type: String,
            required: true,
            trim: true,
            maxlength: SFS3_KEY_MAX_CHARS
        },

        // The recipient's key fingerprint at the moment of sharing. Display and
        // audit only: it lets the sender confirm which key the file was locked
        // for, long after the fact.
        recipientKeyFingerprint: {
            type: String,
            default: null,
            trim: true,
            maxlength: 64
        },

        // "revoked" keeps the row for the sender's list and the audit trail,
        // but every recipient query filters on "active".
        status: {
            type: String,
            required: true,
            enum: SHARE_STATUSES,
            default: "active"
        },

        revokedAt: {
            type: Date,
            default: null
        }
    },
    {
        timestamps: true,
        toJSON: {
            transform(doc, ret) {
                delete ret.__v;
                return ret;
            }
        }
    }
);

// "Files shared with me", newest first.
shareSchema.index({ recipientId: 1, status: 1, createdAt: -1 });

// "Who did I share this file with?" and the revoke list.
shareSchema.index({ ownerId: 1, fileId: 1 });

// One active share per (file, recipient). After a revoke the row no longer
// matches the partial filter, so the owner may share the file again.
shareSchema.index(
    { fileId: 1, recipientId: 1 },
    { unique: true, partialFilterExpression: { status: "active" } }
);

shareSchema.statics.STATUSES = SHARE_STATUSES;

/**
 * Shape shown to the file's owner. There is deliberately no `sfs3Key` here:
 * the owner made it, and it is only useful to the recipient.
 */
shareSchema.methods.toOwnerJSON = function toOwnerJSON() {
    const json = {
        shareId: this._id.toString(),
        // A populated file reference would be an object, not an id.
        fileId: this.fileId ? this.fileId.toString() : null,
        status: this.status,
        recipientKeyFingerprint: this.recipientKeyFingerprint || null,
        createdAt: this.createdAt,
        revokedAt: this.revokedAt || null,
        // Always present, so a client can rely on the field. It stays null when
        // the recipient account has been deleted since the share was made, or
        // when the query did not populate.
        recipient: null
    };

    if (this.populated("recipientId") && this.recipientId) {
        json.recipient = {
            id: this.recipientId._id.toString(),
            name: this.recipientId.name,
            email: this.recipientId.email
        };
    }

    return json;
};

/**
 * Shape used by the recipient's incoming list.
 *
 * Deliberately without `sfs3Key`: the envelope is only returned for one
 * specific share, so a list response can never be cached or skimmed for a pile
 * of keys. `sender` is null when the account that shared it has been deleted.
 */
shareSchema.methods.toReceivedJSON = function toReceivedJSON(file, sender) {
    return {
        shareId: this._id.toString(),
        fileId: this.fileId ? this.fileId.toString() : null,
        status: this.status,
        createdAt: this.createdAt,
        sender: sender || null,
        file: file ? file.toPublicJSON() : null,
        fileAvailable: Boolean(file)
    };
};

/**
 * Shape shown to the recipient. This is the only response that carries the
 * envelope, and it is useless without the recipient's private key, which never
 * leaves their browser.
 */
shareSchema.methods.toRecipientJSON = function toRecipientJSON(file) {
    return {
        shareId: this._id.toString(),
        fileId: this.fileId.toString(),
        status: this.status,
        sfs3Key: this.sfs3Key,
        createdAt: this.createdAt,
        file: file ? file.toPublicJSON() : null
    };
};

module.exports = mongoose.model("Share", shareSchema);
