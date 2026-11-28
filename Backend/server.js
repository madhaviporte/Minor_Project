const mongoose = require("mongoose");

const config = require("./config/env");
const { connectDatabase } = require("./config/db");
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
    } catch (error) {
        console.error("Could not connect to MongoDB:", error.message);
        console.error(
            "Check MONGODB_URI in Backend/.env. For local development, a MongoDB"
        );
        console.error(
            "server must be running, or use a MongoDB Atlas connection string."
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
        console.log(`Encrypted file storage: ${config.storageDir}`);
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
