const fs = require("fs/promises");
const path = require("path");

const config = require("../../config/env");
const { isSafeStoredName } = require("./storageName");
const { sha256File } = require("../../utils/integrity");

/**
 * Local disk storage driver - the original behaviour of this project.
 *
 * Encrypted files live in STORAGE_DIR under a server generated name
 * (uuid + ".sfs"). Nothing here decrypts anything: the bytes are opaque.
 */

/**
 * Absolute path of a stored file, or null when the name is not a safe one.
 */
function resolveStoredPath(storedName, storageDir) {
    if (!isSafeStoredName(storedName)) {
        return null;
    }

    const storageRoot = path.resolve(storageDir);
    const fullPath = path.resolve(storageRoot, storedName);

    // Belt and braces: the resolved path must stay inside the storage folder.
    if (!fullPath.startsWith(storageRoot + path.sep)) {
        return null;
    }

    return fullPath;
}

function createLocalDriver({ storageDir = config.storageDir } = {}) {
    const root = path.resolve(storageDir);

    /**
     * Move the validated upload from the temporary folder into the storage
     * folder. Multer writes into <storageDir>/.tmp, so this is a rename on the
     * same filesystem; copy + unlink is only a fallback for strange mounts.
     */
    async function saveUploadedFile(localPath, storedName) {
        const target = resolveStoredPath(storedName, root);

        if (!target) {
            const error = new Error("The encrypted file could not be stored safely.");
            error.status = 500;
            throw error;
        }

        if (path.resolve(localPath) === target) {
            return storedName;
        }

        try {
            await fs.rename(localPath, target);
        } catch (error) {
            if (error.code !== "EXDEV") {
                throw error;
            }

            await fs.copyFile(localPath, target);
            await fs.unlink(localPath).catch(() => {});
        }

        return storedName;
    }

    /** True when the stored file exists on disk. */
    async function storedFileExists(storedName) {
        const fullPath = resolveStoredPath(storedName, root);

        if (!fullPath) {
            return false;
        }

        try {
            await fs.access(fullPath);
            return true;
        } catch {
            return false;
        }
    }

    /**
     * Delete a stored file.
     * Returns true when a file was removed, false when it was already gone.
     */
    async function removeStoredFile(storedName) {
        const fullPath = resolveStoredPath(storedName, root);

        if (!fullPath) {
            return false;
        }

        try {
            await fs.unlink(fullPath);
            return true;
        } catch (error) {
            if (error.code === "ENOENT") {
                return false;
            }

            throw error;
        }
    }

    /**
     * SHA-256 of the stored bytes, read straight from disk.
     * Used to re-check a file before it is sent to the browser.
     */
    async function hashStoredFile(storedName) {
        const fullPath = resolveStoredPath(storedName, root);

        if (!fullPath) {
            const error = new Error("File not found in storage. It may have been removed.");
            error.status = 404;
            throw error;
        }

        try {
            return await sha256File(fullPath);
        } catch (error) {
            if (error.code === "ENOENT") {
                const notFound = new Error(
                    "File not found in storage. It may have been removed."
                );
                notFound.status = 404;
                throw notFound;
            }

            throw error;
        }
    }

    /**
     * First bytes of a stored file, or null when they cannot be read.
     *
     * A missing object, an unsafe name and an unreadable file all answer null:
     * the caller only uses this to check the container type and must fail
     * closed when it cannot.
     */
    async function readStoredHead(storedName, length = 4) {
        const fullPath = resolveStoredPath(storedName, root);

        if (!fullPath) {
            return null;
        }

        let handle = null;

        try {
            handle = await fs.open(fullPath, "r");

            const buffer = Buffer.alloc(length);
            const { bytesRead } = await handle.read(buffer, 0, length, 0);

            return bytesRead ? buffer.subarray(0, bytesRead) : null;
        } catch {
            return null;
        } finally {
            if (handle) {
                await handle.close().catch(() => {});
            }
        }
    }

    /**
     * Send one stored file. res.download keeps the existing response behaviour
     * (attachment name, no-store, nosniff) and reports stream errors through
     * its callback instead of crashing the process.
     */
    function sendStoredFile(res, storedName, downloadName) {
        const fullPath = resolveStoredPath(storedName, root);

        if (!fullPath) {
            const error = new Error("File not found in storage. It may have been removed.");
            error.status = 404;
            return Promise.reject(error);
        }

        return new Promise((resolve, reject) => {
            res.download(
                fullPath,
                downloadName,
                {
                    headers: {
                        "Content-Type": "application/octet-stream",
                        "X-Content-Type-Options": "nosniff",
                        "Cache-Control": "no-store"
                    }
                },
                (error) => {
                    if (!error) {
                        return resolve();
                    }

                    // The response may already be partly sent (client aborted,
                    // read error). Nothing can be added to the body then, so the
                    // connection is closed instead of left hanging.
                    if (res.headersSent) {
                        res.destroy();
                        return resolve();
                    }

                    return reject(error);
                }
            );
        });
    }

    return {
        name: "local",
        saveUploadedFile,
        storedFileExists,
        removeStoredFile,
        hashStoredFile,
        readStoredHead,
        sendStoredFile,
        resolveStoredPath: (storedName) => resolveStoredPath(storedName, root)
    };
}

module.exports = {
    resolveStoredPath,
    createLocalDriver
};
