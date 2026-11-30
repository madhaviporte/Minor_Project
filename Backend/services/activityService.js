const Activity = require("../models/Activity");

/**
 * Store one activity row.
 *
 * Called after the file action itself has already succeeded, so a logging
 * problem must never turn a successful upload, download or delete into an
 * error. Failures are reported on the server console and otherwise ignored.
 */
async function recordActivity({ userId, type, fileName }) {
    if (!userId || !fileName || !Activity.TYPES.includes(type)) {
        return;
    }

    try {
        await Activity.create({
            userId,
            type,
            fileName: String(fileName).slice(0, 255)
        });
    } catch (error) {
        console.error("Could not record activity:", error.message);
    }
}

module.exports = { recordActivity };
