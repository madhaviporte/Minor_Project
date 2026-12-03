/**
 * Central configuration.
 *
 * Every environment-dependent value is read here once, so the rest of the
 * code never touches process.env directly. Missing values fail fast at
 * startup instead of causing a confusing error later.
 */

const os = require("os");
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

// ---------------------------------------------------------------------------
// Encrypted file storage: local disk (default) or AWS S3.
//
// The backend stores only the encrypted .sfs container, so both drivers handle
// exactly the same opaque bytes. STORAGE_DRIVER selects one; "local" is the
// default and is what development and every automated test use.
// ---------------------------------------------------------------------------

const STORAGE_DRIVERS = ["local", "s3"];
const storageDriver = String(process.env.STORAGE_DRIVER || "local")
    .trim()
    .toLowerCase();

if (!STORAGE_DRIVERS.includes(storageDriver)) {
    throw new Error(
        `STORAGE_DRIVER must be one of: ${STORAGE_DRIVERS.join(", ")} (received "${storageDriver}").`
    );
}

// Persistent folder for local storage. Local file paths are resolved inside it.
const storageDir = path.isAbsolute(process.env.STORAGE_DIR || "")
    ? process.env.STORAGE_DIR
    : path.resolve(__dirname, "..", process.env.STORAGE_DIR || "uploads");

const s3Bucket = String(process.env.S3_BUCKET || "").trim();
const s3Region = String(process.env.S3_REGION || "").trim();
const s3Endpoint = String(process.env.S3_ENDPOINT || "").trim() || null;
const s3Prefix = String(process.env.S3_PREFIX || "files")
    .trim()
    .replace(/^\/+|\/+$/g, "");
const s3ForcePathStyle = process.env.S3_FORCE_PATH_STYLE === "true";

const parsedMaxAttempts = Number.parseInt(process.env.S3_MAX_ATTEMPTS, 10);
const s3MaxAttempts =
    Number.isFinite(parsedMaxAttempts) && parsedMaxAttempts > 0 ? parsedMaxAttempts : 3;

// Optional extra encryption at rest. The content is already end-to-end
// encrypted by the browser, so this is defence in depth, not the protection.
const rawSse = String(process.env.S3_SSE || "")
    .trim()
    .toUpperCase();
const S3_SSE_VALUES = ["AES256", "AWS:KMS"];

if (rawSse && !S3_SSE_VALUES.includes(rawSse)) {
    throw new Error(`S3_SSE must be one of: ${S3_SSE_VALUES.join(", ")}, or unset.`);
}

const s3Sse = rawSse === "AWS:KMS" ? "aws:kms" : rawSse || null;

if (storageDriver === "s3") {
    if (!s3Bucket) {
        throw new Error("S3_BUCKET is required when STORAGE_DRIVER=s3.");
    }

    if (!s3Region) {
        throw new Error("S3_REGION is required when STORAGE_DRIVER=s3.");
    }
}

// Multer writes every upload to a temporary folder first, so a half-written or
// rejected file is never visible as a stored file. Local disk keeps that folder
// inside STORAGE_DIR; object storage uses the OS temp folder, because the bytes
// are uploaded and removed right away.
// Under the test runner each process gets its own folder, so test files (and
// parallel test runs) can never see each other's temporary uploads. Normal
// deployments keep the single shared folder.
const uploadTempDir =
    storageDriver === "s3"
        ? path.join(
              os.tmpdir(),
              isTest ? `sfs-upload-tmp-${process.pid}` : "sfs-upload-tmp"
          )
        : path.join(storageDir, ".tmp");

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

    // Persistent storage folder for the encrypted .sfs files (local driver).
    // On hosts with a temporary filesystem, point this at a mounted disk, or
    // set STORAGE_DRIVER=s3 to keep the bytes in object storage - see README.
    storageDir,
    storageDriver,
    uploadTempDir,

    // AWS S3 settings. Names only here; the values come from the environment
    // and are never sent to the browser.
    s3: {
        bucket: s3Bucket,
        region: s3Region,
        prefix: s3Prefix,
        endpoint: s3Endpoint,
        forcePathStyle: s3ForcePathStyle,
        maxAttempts: s3MaxAttempts,
        sse: s3Sse
    },

    maxFileSize,

    // Google Sign-In. Optional: when it is empty the server still starts, and
    // POST /api/auth/google answers 503 while the frontend hides the button.
    // This is the public OAuth client ID, so it is safe in the frontend too.
    google: {
        clientId: String(process.env.GOOGLE_CLIENT_ID || "").trim()
    },

    // Render/Heroku run behind one proxy; Express needs this to see HTTPS and
    // to set secure cookies correctly.
    trustProxy: isProduction ? 1 : 0,

    bcryptRounds: isTest ? 4 : 12
};
