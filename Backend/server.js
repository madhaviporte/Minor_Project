const mongoose = require("mongoose");

const config = require("./config/env");
const { connectDatabase } = require("./config/db");
const User = require("./models/User");
const { createApp } = require("./app");

/**
 * Start the API.
 *
 * The server only starts listening after MongoDB is connected, and a failure
 * to connect stops the process with a clear message instead of leaving a
 * half-working server behind.
 */
async function start() {
    try {
        await connectDatabase(config.mongoUri);
        console.log("MongoDB connected.");

        // Build the indexes before the first request is accepted. Mongoose
        // normally does this in the background, which would leave a short
        // window where the unique sparse googleId index does not exist yet.
        await User.init();
        console.log("Database indexes ready.");
    } catch (error) {
        console.error("Could not prepare the database:", error.message);
        console.error(
            "Check MONGODB_URI in Backend/.env. For local development, a MongoDB"
        );
        console.error(
            "server must be running, or use a MongoDB Atlas connection string."
        );
        console.error(
            "Index creation must also be allowed (the database user needs that permission)."
        );
        process.exit(1);
    }

    const app = createApp();

    const server = app.listen(config.port, () => {
        console.log(`Server running on port ${config.port}`);
        console.log(`Allowed frontend origin(s): ${config.clientOrigins.join(", ")}`);
        console.log(
            `Cookie: sameSite=${config.cookie.sameSite}, secure=${config.cookie.secure}`
        );
        // Print the driver that is really active. The local folder matters
        // only when the local driver is selected; with S3 the files live in
        // the bucket, so printing that path would be misleading.
        console.log(`Encrypted file storage driver: ${config.storageDriver}`);

        if (config.storageDriver === "local") {
            console.log(`Local uploads folder: ${config.storageDir}`);
        }
    });

    async function shutdown(signal) {
        console.log(`${signal} received, shutting down.`);

        server.close(async () => {
            await mongoose.disconnect().catch(() => {});
            process.exit(0);
        });
    }

    process.on("SIGINT", () => shutdown("SIGINT"));
    process.on("SIGTERM", () => shutdown("SIGTERM"));
}

start();
