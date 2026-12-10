const fs = require("fs/promises");

const config = require("../config/env");
const { createLocalDriver } = require("./storage/localDriver");
const { createS3Driver } = require("./storage/s3Driver");
const { STORED_NAME_PATTERN, isSafeStoredName } = require("./storage/storageName");

/**
 * The storage service the rest of the backend talks to.
 *
 * Two drivers implement the same small interface:
 *
 *   local  encrypted files on disk in STORAGE_DIR (default, used by dev/tests)
 *   s3     encrypted files in a private bucket, streamed back through the API
 *
 * The driver is chosen once per process from STORAGE_DRIVER. Callers never
 * branch on it: uploads, downloads and deletes go through these functions.
 *
 * Whatever the driver, the only bytes that reach it are the encrypted .sfs
 * container produced by the browser. The server never has a key, so it cannot
 * read what it stores.
 */

let driver = null;
let testClient = null;

/**
 * Test hook: run the real S3 driver against an in-memory client instead of
 * AWS. Never used outside the test suite, and no credentials are involved.
 */
function setS3ClientForTests(client) {
    testClient = client;
    driver = null;
}

/** Test hook: forget the injected client and the cached driver. */
function resetStorageForTests() {
    testClient = null;
    driver = null;
}

function getDriver() {
    if (driver) {
        return driver;
    }

    if (config.storageDriver === "s3") {
        driver = createS3Driver({
            client: testClient || undefined,
            bucket: config.s3.bucket,
            region: config.s3.region,
            prefix: config.s3.prefix,
            sse: config.s3.sse,
            endpoint: config.s3.endpoint,
            forcePathStyle: config.s3.forcePathStyle,
            maxAttempts: config.s3.maxAttempts
        });
    } else {
        driver = createLocalDriver({ storageDir: config.storageDir });
    }

    return driver;
}

/** "local" or "s3" - for the health endpoint and logs, never secrets. */
function getStorageDriverName() {
    return config.storageDriver;
}

/**
 * Commit an upload that has already passed every validation step.
 *
 * Local: the file is moved into the storage folder.
 * S3:    the file is uploaded, after which the caller removes the temp copy.
 */
async function saveUploadedFile(localPath, storedName) {
    return getDriver().saveUploadedFile(localPath, storedName);
}

/** Send one stored encrypted file to the client. */
async function sendStoredFile(res, storedName, downloadName) {
    return getDriver().sendStoredFile(res, storedName, downloadName);
}

async function storedFileExists(storedName) {
    return getDriver().storedFileExists(storedName);
}

async function removeStoredFile(storedName) {
    return getDriver().removeStoredFile(storedName);
}

/**
 * SHA-256 of one stored file, computed from the bytes as they are stored now.
 * The caller compares it with the hash saved at upload time.
 */
async function hashStoredFile(storedName) {
    return getDriver().hashStoredFile(storedName);
}

/**
 * Absolute path of a stored file. Only the local driver has one; object storage
 * has no path, so this returns null there. Kept for compatibility.
 */
function resolveStoredPath(storedName) {
    if (config.storageDriver !== "local") {
        return null;
    }

    return getDriver().resolveStoredPath(storedName);
}

/**
 * First `length` bytes of one stored file, or null when they cannot be read.
 *
 * Used to tell which container a stored file really is (SFS1 or SFS2) without
 * trusting anything the client claimed at upload time. Both drivers implement
 * it: the local one reads from disk, the S3 one sends a bounded range request.
 *
 * A driver that cannot read the header answers null, and this returns null too,
 * so the caller always fails closed rather than assuming a format.
 *
 * This only reads an existing object; it does not change how anything is
 * stored.
 */
async function readStoredHead(storedName, length = 4) {
    const current = getDriver();

    if (typeof current.readStoredHead !== "function") {
        return null;
    }

    try {
        const head = await current.readStoredHead(storedName, length);

        return head && head.length ? head : null;
    } catch {
        // Fail closed: a caller that cannot read the header must not guess.
        return null;
    }
}

/**
 * Remove an upload that failed validation, so it never becomes visible.
 * Multer always writes a local temp file, whichever driver is active.
 */
async function removeUploadedTempFile(filePath) {
    if (!filePath) {
        return;
    }

    try {
        await fs.unlink(filePath);
    } catch {
        // Already gone, or no permission to clean up - nothing to do here.
    }
}

module.exports = {
    STORED_NAME_PATTERN,
    isSafeStoredName,
    getStorageDriverName,
    saveUploadedFile,
    sendStoredFile,
    storedFileExists,
    removeStoredFile,
    hashStoredFile,
    readStoredHead,
    resolveStoredPath,
    removeUploadedTempFile,
    setS3ClientForTests,
    resetStorageForTests
};
