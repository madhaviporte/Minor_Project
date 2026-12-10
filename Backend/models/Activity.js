const mongoose = require("mongoose");

/**
 * One recent-activity row: a short fact about something the user did with one
 * of their encrypted files.
 *
 * Deliberately small. It stores who did it, what happened, the file name that
 * was shown in the UI, and when. It never stores the encryption password, the
 * file contents, the encryption key, or the stored (on-disk) file name.
 */
// "revoke" (Phase 6) records that the owner ended someone's access to a file.
const ACTIVITY_TYPES = ["upload", "download", "delete", "revoke"];

const activitySchema = new mongoose.Schema(
    {
        // Always taken from the verified session, never from the request body.
        userId: {
            type: mongoose.Schema.Types.ObjectId,
            ref: "User",
            required: true,
            index: true
        },

        type: {
            type: String,
            required: true,
            enum: ACTIVITY_TYPES
        },

        // The display name the file had (or still has) in the file list.
        fileName: {
            type: String,
            required: true,
            trim: true,
            maxlength: 255
        }
    },
    {
        timestamps: true
    }
);

// The endpoint only ever reads "this user's newest rows".
activitySchema.index({ userId: 1, createdAt: -1 });

activitySchema.statics.TYPES = ACTIVITY_TYPES;

/** Shape sent to the browser: no owner id. */
activitySchema.methods.toPublicJSON = function toPublicJSON() {
    return {
        id: this._id.toString(),
        type: this.type,
        fileName: this.fileName,
        createdAt: this.createdAt
    };
};

module.exports = mongoose.model("Activity", activitySchema);
