const multer = require("multer");
const mongoose = require("mongoose");

const { MAX_FILE_SIZE } = require("../config/upload");

/**
 * 404 handler for unknown routes, so the API always answers with JSON.
 */
function notFound(req, res) {
    res.status(404).json({
        message: "Route not found."
    });
}

/**
 * Central error handler. Without this, Multer, Mongoose and other errors would
 * return an HTML page that the React app cannot parse - or leak internals.
 * Only a short message is logged; bodies, file contents and passwords never are.
 */
function errorHandler(err, req, res, next) {
    if (res.headersSent) {
        return next(err);
    }

    if (err instanceof multer.MulterError) {
        if (err.code === "LIMIT_FILE_SIZE") {
            return res.status(413).json({
                message: `File is too large. Maximum size is ${Math.round(
                    MAX_FILE_SIZE / (1024 * 1024)
                )} MB.`
            });
        }

        if (err.code === "LIMIT_UNEXPECTED_FILE") {
            return res.status(400).json({
                message: "Unexpected file field. Use the field name \"encryptedFile\"."
            });
        }

        return res.status(400).json({
            message: `Upload failed: ${err.message}`
        });
    }

    // Duplicate key (for example two registrations with the same email).
    if (err && err.code === 11000) {
        return res.status(409).json({
            message: "That value is already in use."
        });
    }

    // Validation errors from Mongoose models.
    if (err instanceof mongoose.Error.ValidationError) {
        const firstError = Object.values(err.errors)[0];
        return res.status(400).json({
            message: firstError ? firstError.message : "The submitted data is not valid."
        });
    }

    // A bad ObjectId or a malformed query.
    if (err instanceof mongoose.Error.CastError) {
        return res.status(400).json({ message: "Invalid ID format." });
    }

    // Errors raised by our own middleware with a known client status.
    if (err.status && err.status >= 400 && err.status < 500) {
        return res.status(err.status).json({ message: err.message });
    }

    // Never log request bodies or file contents, only the error message.
    console.error("Unexpected server error:", err.message);

    res.status(500).json({
        message: "Something went wrong on the server."
    });
}

module.exports = { notFound, errorHandler };
