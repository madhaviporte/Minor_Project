/**
 * Test helpers.
 *
 * This module sets the test environment before anything else is loaded, so
 * config (and the storage folder) are isolated for every test file. Each test
 * file runs in its own process, so every file gets its own MongoDB and its own
 * temporary upload folder.
 */

const crypto = require("crypto");
const fs = require("fs");
const os = require("os");
const path = require("path");

process.env.NODE_ENV = "test";
process.env.JWT_SECRET = "test-jwt-secret-with-at-least-thirty-two-characters";
process.env.STORAGE_DIR = fs.mkdtempSync(path.join(os.tmpdir(), "sfs-test-"));
process.env.CLIENT_ORIGIN = "http://localhost:5173";

const mongoose = require("mongoose");
const request = require("supertest");
const { MongoMemoryServer } = require("mongodb-memory-server");

const { connectDatabase } = require("../config/db");
const { createApp } = require("../app");

const PBKDF2_ITERATIONS = 310000;

/** Start a throwaway MongoDB and connect Mongoose to it. */
async function startTestDatabase() {
    const mongod = await MongoMemoryServer.create();
    await connectDatabase(mongod.getUri("sfs_test"));

    return async function stopTestDatabase() {
        await mongoose.connection.dropDatabase();
        await mongoose.disconnect();
        await mongod.stop();
    };
}

/**
 * Build a valid SFS1 file exactly like the browser does:
 * header | salt(16) | iv(12) | AES-256-GCM ciphertext + tag
 */
function makeSfs(plain, fileName, password = "password123") {
    const nameBytes = Buffer.from(fileName, "utf8");
    const header = Buffer.alloc(7 + nameBytes.length);

    header.write("SFS1", 0, "ascii");
    header[4] = 1;
    header.writeUInt16BE(nameBytes.length, 5);
    nameBytes.copy(header, 7);

    const salt = crypto.randomBytes(16);
    const iv = crypto.randomBytes(12);
    const key = crypto.pbkdf2Sync(password, salt, PBKDF2_ITERATIONS, 32, "sha256");

    const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
    cipher.setAAD(header);

    const body = Buffer.concat([cipher.update(plain), cipher.final()]);

    return Buffer.concat([header, salt, iv, body, cipher.getAuthTag()]);
}

/** Decrypt an SFS1 buffer (mirrors the browser decryption) and return its parts. */
function decryptSfs(bytes, password = "password123") {
    if (bytes.subarray(0, 4).toString("ascii") !== "SFS1") {
        throw new Error("Missing SFS1 header.");
    }

    const nameLength = bytes.readUInt16BE(5);
    const headerLength = 7 + nameLength;
    const fileName = bytes.subarray(7, headerLength).toString("utf8");

    const salt = bytes.subarray(headerLength, headerLength + 16);
    const iv = bytes.subarray(headerLength + 16, headerLength + 28);
    const payload = bytes.subarray(headerLength + 28);

    const key = crypto.pbkdf2Sync(
        password,
        Buffer.from(salt),
        PBKDF2_ITERATIONS,
        32,
        "sha256"
    );

    const decipher = crypto.createDecipheriv("aes-256-gcm", key, iv);
    decipher.setAAD(bytes.subarray(0, headerLength));
    decipher.setAuthTag(payload.subarray(payload.length - 16));

    const data = Buffer.concat([
        decipher.update(payload.subarray(0, payload.length - 16)),
        decipher.final()
    ]);

    return { data, fileName };
}

let emailCounter = 0;

/** Register a user and return an agent that keeps the session cookie. */
async function registerUser(app, overrides = {}) {
    emailCounter += 1;

    const body = {
        name: "Test User",
        email: `user${emailCounter}.${Date.now()}@example.com`,
        password: "password123",
        ...overrides
    };

    const agent = request.agent(app);
    const response = await agent.post("/api/auth/register").send(body);

    return { agent, response, body };
}

/** Attach a valid encrypted file plus its metadata to an upload request. */
function uploadEncrypted(agent, sfsBytes, options = {}) {
    const {
        originalName = "report.pdf",
        originalSize,
        mimeType = "application/pdf",
        diskName = "upload.sfs"
    } = options;

    return agent
        .post("/api/files/upload")
        .field("originalName", originalName)
        .field(
            "originalSize",
            String(originalSize === undefined ? sfsBytes.length - 52 : originalSize)
        )
        .field("mimeType", mimeType)
        .attach("encryptedFile", sfsBytes, diskName);
}

/** Encrypted files currently in the test storage folder. */
function storedFileNames() {
    return fs
        .readdirSync(process.env.STORAGE_DIR)
        .filter((name) => name.toLowerCase().endsWith(".sfs"))
        .sort();
}

module.exports = {
    createApp,
    request,
    startTestDatabase,
    makeSfs,
    decryptSfs,
    registerUser,
    uploadEncrypted,
    storedFileNames,
    storageDir: process.env.STORAGE_DIR
};
