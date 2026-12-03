const fs = require("fs");
const { pipeline } = require("stream/promises");

const {
    S3Client,
    PutObjectCommand,
    HeadObjectCommand,
    GetObjectCommand,
    DeleteObjectCommand
} = require("@aws-sdk/client-s3");

const { isSafeStoredName } = require("./storageName");

/**
 * AWS S3 storage driver.
 *
 * Only the encrypted .sfs container is ever sent here - the same bytes the
 * upload middleware already validated. The server has no key material, so it
 * cannot read what it stores, and S3 never receives a password, a private key
 * or a raw AES key.
 *
 * Downloads are streamed back through the API (never presigned URLs), so the
 * session cookie and the ownership check stay the only way to reach a file.
 *
 * The client can be injected, which is how the automated tests run against an
 * in-memory fake instead of a real bucket.
 */

const CONTENT_TYPE = "application/octet-stream";

function isNotFound(error) {
    return Boolean(error) &&
        (error.name === "NoSuchKey" ||
            error.name === "NotFound" ||
            (error.$metadata && error.$metadata.httpStatusCode === 404));
}

function uploadFailedError() {
    const error = new Error("The encrypted file could not be stored safely.");
    error.status = 500;
    return error;
}

/** Object key for one stored file: "<prefix>/<uuid>.sfs". */
function buildObjectKey(prefix, storedName) {
    if (!isSafeStoredName(storedName)) {
        throw uploadFailedError();
    }

    const cleanPrefix = String(prefix || "").replace(/^\/+|\/+$/g, "");

    return cleanPrefix ? `${cleanPrefix}/${storedName}` : storedName;
}

/**
 * "attachment" header that also survives non-ASCII display names: a plain
 * ASCII fallback for old clients plus the RFC 5987 form for modern ones.
 */
function contentDisposition(fileName) {
    const name = String(fileName || "encrypted-file.sfs");
    const fallback = name.replace(/[^\x20-\x7e]/g, "_").replace(/["\\]/g, "_");

    return `attachment; filename="${fallback}"; filename*=UTF-8''${encodeURIComponent(name)}`;
}

function createS3Driver({
    client,
    bucket,
    region,
    prefix = "files",
    sse = null,
    endpoint = null,
    forcePathStyle = false,
    maxAttempts = 3,
    logger = console
} = {}) {
    if (!client && (!bucket || !region)) {
        throw new Error("S3 storage needs a bucket and a region.");
    }

    const s3 =
        client ||
        new S3Client({
            region,
            ...(endpoint ? { endpoint } : {}),
            forcePathStyle,
            maxAttempts
        });

    /** What was actually sent or received, for the error log only. */
    function logFailure(action, error) {
        const status = error && error.$metadata && error.$metadata.httpStatusCode;

        // Names and status codes only: never headers, keys or credentials.
        logger.error(`S3 ${action} failed:`, (error && error.name) || "Error", status || "");
    }

    /** Upload one validated encrypted file, streamed from the temp file. */
    async function saveUploadedFile(localPath, storedName) {
        const key = buildObjectKey(prefix, storedName);
        const { size } = await fs.promises.stat(localPath);
        const body = fs.createReadStream(localPath);

        try {
            await s3.send(
                new PutObjectCommand({
                    Bucket: bucket,
                    Key: key,
                    Body: body,
                    ContentLength: size,
                    ContentType: CONTENT_TYPE,
                    ...(sse ? { ServerSideEncryption: sse } : {})
                })
            );
        } catch (error) {
            // Release the file handle before the caller unlinks the temp file.
            // The stream may still be opening, so wait until it is closed
            // (or its open failed) - otherwise a late error would be raised
            // after the caller has already removed the file.
            if (!body.closed) {
                await new Promise((resolve) => {
                    body.once("error", resolve);
                    body.once("close", resolve);
                    body.destroy();
                });
            }

            logFailure("upload", error);
            throw error;
        }

        return storedName;
    }

    /** True when the object exists. */
    async function storedFileExists(storedName) {
        const key = buildObjectKey(prefix, storedName);

        try {
            await s3.send(new HeadObjectCommand({ Bucket: bucket, Key: key }));
            return true;
        } catch (error) {
            if (isNotFound(error)) {
                return false;
            }

            logFailure("head", error);
            throw error;
        }
    }

    /**
     * Delete one object. S3 treats a missing key as success, so this stays
     * idempotent - a retried delete never turns into an error.
     */
    async function removeStoredFile(storedName) {
        const key = buildObjectKey(prefix, storedName);

        try {
            await s3.send(new DeleteObjectCommand({ Bucket: bucket, Key: key }));
            return true;
        } catch (error) {
            if (isNotFound(error)) {
                return false;
            }

            logFailure("delete", error);
            throw error;
        }
    }

    /**
     * Stream one object to the client with the same headers the local driver
     * sends. If the stream breaks after the headers are already on the wire,
     * the connection is destroyed so a truncated body cannot be mistaken for a
     * complete file.
     */
    async function sendStoredFile(res, storedName, downloadName) {
        const key = buildObjectKey(prefix, storedName);
        let object;

        try {
            object = await s3.send(new GetObjectCommand({ Bucket: bucket, Key: key }));
        } catch (error) {
            if (isNotFound(error)) {
                const notFound = new Error(
                    "File not found in storage. It may have been removed."
                );
                notFound.status = 404;
                throw notFound;
            }

            logFailure("download", error);
            throw error;
        }

        res.setHeader("Content-Type", CONTENT_TYPE);
        res.setHeader("Content-Disposition", contentDisposition(downloadName));
        res.setHeader("X-Content-Type-Options", "nosniff");
        res.setHeader("Cache-Control", "no-store");

        if (typeof object.ContentLength === "number") {
            res.setHeader("Content-Length", String(object.ContentLength));
        }

        try {
            await pipeline(object.Body, res);
        } catch (error) {
            // Headers are gone, so the only safe signal is a closed connection.
            logFailure("download stream", error);

            if (!res.destroyed) {
                res.destroy();
            }
        }
    }

    return {
        name: "s3",
        saveUploadedFile,
        storedFileExists,
        removeStoredFile,
        sendStoredFile
    };
}

module.exports = {
    CONTENT_TYPE,
    buildObjectKey,
    contentDisposition,
    createS3Driver
};
