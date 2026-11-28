/**
 * Central configuration.
 *
 * Every environment-dependent value is read here once, so the rest of the
 * code never touches process.env directly. Missing values fail fast at
 * startup instead of causing a confusing error later.
 */

const path = require("path");

// Always load Backend/.env, even when the server is started from the repo root.
require("dotenv").config({
    path: path.join(__dirname, "..", ".env"),
    quiet: true
});

const NODE_ENV = process.env.NODE_ENV || "development";
const isProduction = NODE_ENV === "production";
const isTest = NODE_ENV === "test";

function splitList(value) {
    return String(value || "")
        .split(",")
        .map((item) => item.trim())
        .filter(Boolean);
}

const clientOrigins = splitList(
    process.env.CLIENT_ORIGIN || "http://localhost:5173"
);

const JWT_SECRET =
    process.env.JWT_SECRET || (isTest ? "test-only-jwt-secret-not-for-deployment" : "");

if (!JWT_SECRET) {
    throw new Error(
        "JWT_SECRET is missing. Copy Backend/.env.example to Backend/.env and set a long random value."
    );
}

if (!isTest && JWT_SECRET.length < 32) {
    throw new Error("JWT_SECRET must be at least 32 characters long.");
}

if (isProduction && JWT_SECRET === "test-only-jwt-secret-not-for-deployment") {
    throw new Error("Refusing to start in production with the test JWT secret.");
}

// Cross-site deployments (frontend on Vercel, API on Render) need
// SameSite=None + Secure. Same-site local development uses Lax.
const sameSite = process.env.COOKIE_SAME_SITE || (isProduction ? "none" : "lax");
const cookieSecure =
    process.env.COOKIE_SECURE !== undefined
        ? process.env.COOKIE_SECURE === "true"
        : isProduction;

if (sameSite === "none" && !cookieSecure) {
    throw new Error(
        "COOKIE_SAME_SITE=none requires COOKIE_SECURE=true (browsers reject insecure None cookies)."
    );
}

/**
 * Turn a jsonwebtoken duration such as "1d", "12h", "30m" or "3600" into
 * milliseconds, so the cookie expires together with the token instead of
 * always after one day.
 */
function durationToMs(value) {
    const match = /^(\d+)\s*([smhd])?$/.exec(String(value).trim());

    if (!match) {
        return null;
    }

    const amount = Number(match[1]);
    const unit = match[2] || "s";
    const factor = { s: 1000, m: 60 * 1000, h: 60 * 60 * 1000, d: 24 * 60 * 60 * 1000 };

    return amount * factor[unit];
}

const JWT_EXPIRES_IN = process.env.JWT_EXPIRES_IN || "1d";
const cookieMaxAgeMs = durationToMs(JWT_EXPIRES_IN) || 24 * 60 * 60 * 1000;

const maxFileSize = 20 * 1024 * 1024; // 20 MB, the existing project limit

module.exports = {
    nodeEnv: NODE_ENV,
    isProduction,
    isTest,

    port: Number(process.env.PORT) || 3000,
    mongoUri:
        process.env.MONGODB_URI ||
        "mongodb://127.0.0.1:27017/secure_file_storage",

    jwtSecret: JWT_SECRET,
    jwtExpiresIn: JWT_EXPIRES_IN,

    cookie: {
        name: "sfs_session",
        secure: cookieSecure,
        sameSite,
        maxAgeMs: cookieMaxAgeMs
    },

    clientOrigins,

    // Persistent storage folder for the encrypted .sfs files. On hosts with a
    // temporary filesystem, point this at a mounted disk (or replace the
    // storage service with object storage) - see README.
    storageDir: path.isAbsolute(process.env.STORAGE_DIR || "")
        ? process.env.STORAGE_DIR
        : path.resolve(__dirname, "..", process.env.STORAGE_DIR || "uploads"),

    maxFileSize,

    // Render/Heroku run behind one proxy; Express needs this to see HTTPS and
    // to set secure cookies correctly.
    trustProxy: isProduction ? 1 : 0,

    bcryptRounds: isTest ? 4 : 12
};
