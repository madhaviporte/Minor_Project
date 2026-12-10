const cookieParser = require("cookie-parser");
const cors = require("cors");
const express = require("express");
const helmet = require("helmet");

const config = require("./config/env");
const authRoutes = require("./routes/authRoutes");
const fileRoutes = require("./routes/fileRoutes");
const activityRoutes = require("./routes/activityRoutes");
const keyRoutes = require("./routes/keyRoutes");
const userRoutes = require("./routes/userRoutes");
const shareRoutes = require("./routes/shareRoutes");
const { notFound, errorHandler } = require("./middleware/errorHandler");
const { verifyOrigin } = require("./middleware/originCheck");
const { getStorageDriverName } = require("./services/storageService");

/**
 * Create the Express application.
 *
 * Kept separate from server.js so tests can use the app without opening a
 * network port.
 */
function createApp() {
    const app = express();

    // Do not advertise the framework.
    app.disable("x-powered-by");

    // Needed behind a reverse proxy (Render) so secure cookies and the client
    // IP used for rate limiting are correct.
    if (config.trustProxy) {
        app.set("trust proxy", config.trustProxy);
    }

    // Security headers.
    app.use(
        helmet({
            // The API is called cross-origin by the React app, and it only
            // returns JSON and file downloads.
            crossOriginResourcePolicy: { policy: "cross-origin" }
        })
    );

    // Only the configured frontend origins may call the API from a browser,
    // and they may send the session cookie.
    app.use(
        cors({
            origin(origin, callback) {
                if (!origin || config.clientOrigins.includes(origin)) {
                    return callback(null, true);
                }

                return callback(null, false);
            },
            credentials: true,
            methods: ["GET", "POST", "DELETE", "OPTIONS"],
            // The browser needs to read these on a download: the SHA-256 of the
            // bytes the server sent, the integrity result, and the file name.
            exposedHeaders: [
                "X-Content-SHA256",
                "X-Integrity-Status",
                "Content-Disposition"
            ]
        })
    );

    // JSON body limit: these endpoints only accept small JSON documents.
    // The encrypted file itself is multipart data handled by Multer.
    app.use(express.json({ limit: "10kb" }));
    app.use(cookieParser());

    // CSRF protection: state-changing requests must come from a known origin.
    app.use(verifyOrigin);

    app.get("/", (req, res) => {
        res.type("text").send("Secure File Storage Backend is Running!");
    });

    app.get("/api/health", (req, res) => {
        // The driver name is not sensitive; it lets a deploy be verified
        // without log access. No bucket name, region or credential is exposed.
        res.status(200).json({ status: "ok", storage: getStorageDriverName() });
    });

    app.use("/api/auth", authRoutes);
    app.use("/api/files", fileRoutes);
    app.use("/api/activities", activityRoutes);
    app.use("/api/keys", keyRoutes);
    // Recipient lookup for sharing. Returns public key material only.
    app.use("/api/users", userRoutes);
    // File sharing (Phase 6). The stored envelope is never returned to owners.
    app.use("/api/shares", shareRoutes);

    // JSON responses for unknown routes and for all errors (including Multer).
    app.use(notFound);
    app.use(errorHandler);

    return app;
}

module.exports = { createApp };
