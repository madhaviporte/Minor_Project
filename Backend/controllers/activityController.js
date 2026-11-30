const Activity = require("../models/Activity");

const DEFAULT_LIMIT = 5;
const MAX_LIMIT = 50;

/**
 * GET /api/activities?limit=5
 *
 * The newest activity rows of the logged-in user, newest first. Only the
 * owner's rows are ever returned: the query filters on req.userId, which comes
 * from the verified session cookie.
 */
async function listActivities(req, res, next) {
    try {
        const parsedLimit = Number.parseInt(req.query.limit, 10);
        const limit =
            Number.isFinite(parsedLimit) && parsedLimit > 0
                ? Math.min(parsedLimit, MAX_LIMIT)
                : DEFAULT_LIMIT;

        const records = await Activity.find({ userId: req.userId })
            .sort({ createdAt: -1, _id: -1 })
            .limit(limit);

        return res.status(200).json({
            message: "Activity fetched successfully.",
            activities: records.map((record) => record.toPublicJSON())
        });
    } catch (error) {
        return next(error);
    }
}

module.exports = { listActivities };
