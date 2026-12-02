const mongoose = require("mongoose");

/**
 * Connect to MongoDB.
 *
 * The URI comes from MONGODB_URI (local MongoDB or MongoDB Atlas). The call is
 * awaited so the server never starts accepting requests without a database.
 */
async function connectDatabase(uri) {
    mongoose.set("strictQuery", true);
    mongoose.set("sanitizeFilter", true);

    // Build model indexes explicitly (server.js awaits User.init()). The default
    // already enables this, but stating it here means a future change to the
    // default cannot silently remove the unique sparse googleId index.
    mongoose.set("autoIndex", true);

    await mongoose.connect(uri, {
        serverSelectionTimeoutMS: 10000
    });

    return mongoose.connection;
}

async function disconnectDatabase() {
    await mongoose.disconnect();
}

module.exports = { connectDatabase, disconnectDatabase };
