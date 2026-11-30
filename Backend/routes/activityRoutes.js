const express = require("express");

const { requireAuth } = require("../middleware/auth");
const { listActivities } = require("../controllers/activityController");

const router = express.Router();

// Activity is private: every request needs a valid session, and the controller
// filters by the session's user id.
router.use(requireAuth);

// GET /api/activities?limit=5
router.get("/", listActivities);

module.exports = router;
