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
const test = require("node:test");

// Values of every variable this module overwrites, so they can be put back
// after the test file finishes.
const originalEnv = {
    NODE_ENV: process.env.NODE_ENV,
    JWT_SECRET: process.env.JWT_SECRET,
    STORAGE_DIR: process.env.STORAGE_DIR,
    STORAGE_DRIVER: process.env.STORAGE_DRIVER,
    CLIENT_ORIGIN: process.env.CLIENT_ORIGIN,
    GOOGLE_CLIENT_ID: process.env.GOOGLE_CLIENT_ID
};

process.env.NODE_ENV = "test";
process.env.JWT_SECRET = "test-jwt-secret-with-at-least-thirty-two-characters";
process.env.STORAGE_DIR = fs.mkdtempSync(path.join(os.tmpdir(), "sfs-test-"));

// Tests must never depend on the machine's Backend/.env. Without this line a
// developer with STORAGE_DRIVER=s3 in .env would send test uploads to a real
// bucket, while the tests look for the files in STORAGE_DIR and fail.
// A test file that wants the S3 driver sets process.env.STORAGE_DRIVER = "s3"
// itself before it loads this module, so that value is kept here.
process.env.STORAGE_DRIVER = process.env.STORAGE_DRIVER || "local";
process.env.CLIENT_ORIGIN = "http://localhost:5173";

// config/env.js loads Backend/.env, so a developer's local GOOGLE_CLIENT_ID
// would otherwise change what POST /api/auth/google answers and make the
// tests depend on that machine. Set before config is loaded, and empty, so the
// option is deterministically switched off for every test file.
process.env.GOOGLE_CLIENT_ID = "";

const mongoose = require("mongoose");
const request = require("supertest");
const { MongoMemoryServer } = require("mongodb-memory-server");

const { connectDatabase } = require("../config/db");
const { createApp } = require("../app");

const PBKDF2_ITERATIONS = 310000;

// Restore the variables above once this test file's tests have all run.
test.after(() => {
    for (const [key, value] of Object.entries(originalEnv)) {
        if (value === undefined) {
            delete process.env[key];
        } else {
            process.env[key] = value;
        }
    }
});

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

/**
 * Build a valid SFS2 file exactly like the browser does (Phase 2B):
 * header | wrapped AES key | name | mime | iv(12) | AES-256-GCM + tag(16)
 *
 * The AES key is wrapped with the given RSA public key (base64 SPKI), using
 * RSA-OAEP with SHA-256 - the same parameters Web Crypto uses.
 */
function makeSfs2(plain, options = {}) {
    const {
        fileName = "report.pdf",
        mimeType = "application/pdf",
        publicKey,
        publicKeyBase64 = publicKey
    } = options;

    if (!publicKeyBase64) {
        throw new Error("makeSfs2 needs the account's base64 public key.");
    }

    const nameBytes = Buffer.from(fileName, "utf8");
    const mimeBytes = Buffer.from(mimeType, "utf8");
    const aesKey = crypto.randomBytes(32);
    const iv = crypto.randomBytes(12);

    const wrappedKey = crypto.publicEncrypt(
        {
            key: crypto.createPublicKey({
                key: Buffer.from(publicKeyBase64, "base64"),
                format: "der",
                type: "spki"
            }),
            padding: crypto.constants.RSA_PKCS1_OAEP_PADDING,
            oaepHash: "sha256"
        },
        aesKey
    );

    const prefix = Buffer.alloc(16);
    prefix.write("SFS2", 0, "ascii");
    prefix[4] = 2;
    prefix[5] = 0;
    prefix.writeUInt32BE(plain.length, 6);
    prefix.writeUInt16BE(wrappedKey.length, 10);
    prefix.writeUInt16BE(nameBytes.length, 12);
    prefix.writeUInt16BE(mimeBytes.length, 14);

    const header = Buffer.concat([prefix, wrappedKey, nameBytes, mimeBytes]);

    const cipher = crypto.createCipheriv("aes-256-gcm", aesKey, iv);
    cipher.setAAD(header);

    const body = Buffer.concat([cipher.update(plain), cipher.final()]);

    return Buffer.concat([header, iv, body, cipher.getAuthTag()]);
}

/** Decrypt an SFS2 buffer with a base64 PKCS#8 private key (mirrors the browser). */
function decryptSfs2(bytes, privateKeyBase64) {
    if (bytes.subarray(0, 4).toString("ascii") !== "SFS2") {
        throw new Error("Missing SFS2 header.");
    }

    const originalSize = bytes.readUInt32BE(6);
    const wrappedKeyLength = bytes.readUInt16BE(10);
    const nameLength = bytes.readUInt16BE(12);
    const mimeLength = bytes.readUInt16BE(14);
    const aadLength = 16 + wrappedKeyLength + nameLength + mimeLength;

    const fileName = bytes
        .subarray(16 + wrappedKeyLength, 16 + wrappedKeyLength + nameLength)
        .toString("utf8");
    const mimeType = bytes
        .subarray(aadLength - mimeLength, aadLength)
        .toString("ascii");

    const aesKey = crypto.privateDecrypt(
        {
            key: crypto.createPrivateKey({
                key: Buffer.from(privateKeyBase64, "base64"),
                format: "der",
                type: "pkcs8"
            }),
            padding: crypto.constants.RSA_PKCS1_OAEP_PADDING,
            oaepHash: "sha256"
        },
        bytes.subarray(16, 16 + wrappedKeyLength)
    );

    const iv = bytes.subarray(aadLength, aadLength + 12);
    const payload = bytes.subarray(aadLength + 12);

    const decipher = crypto.createDecipheriv("aes-256-gcm", aesKey, iv);
    decipher.setAAD(bytes.subarray(0, aadLength));
    decipher.setAuthTag(payload.subarray(payload.length - 16));

    const data = Buffer.concat([
        decipher.update(payload.subarray(0, payload.length - 16)),
        decipher.final()
    ]);

    return { data, fileName, mimeType, originalSize };
}

/**
 * Create a real RSA-OAEP key pair, exported exactly like the browser does:
 * public key as base64 DER (SPKI), private key as base64 DER (PKCS#8).
 */
function makeKeyPair(modulusLength = 2048) {
    const { publicKey, privateKey } = crypto.generateKeyPairSync("rsa", {
        modulusLength
    });

    return {
        publicKey: publicKey.export({ format: "der", type: "spki" }).toString("base64"),
        privateKey: privateKey.export({ format: "der", type: "pkcs8" }).toString("base64")
    };
}

/**
 * Encrypt a PKCS#8 private key into an SFSK1 blob, mirroring keyEncryption.js:
 * "SFSK1" | version | iterations | salt(16) | iv(12) | AES-256-GCM + tag(16)
 */
function makeKeyBlob(privateKeyBase64, vaultPassword = "vault-password-123") {
    const pkcs8 = Buffer.from(privateKeyBase64, "base64");
    const salt = crypto.randomBytes(16);
    const iv = crypto.randomBytes(12);

    const header = Buffer.alloc(10);
    header.write("SFSK1", 0, "ascii");
    header[5] = 1;
    header.writeUInt32BE(PBKDF2_ITERATIONS, 6);

    const key = crypto.pbkdf2Sync(vaultPassword, salt, PBKDF2_ITERATIONS, 32, "sha256");
    const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
    cipher.setAAD(header);

    const body = Buffer.concat([cipher.update(pkcs8), cipher.final()]);

    return Buffer.concat([header, salt, iv, body, cipher.getAuthTag()]).toString(
        "base64"
    );
}

/** Decrypt an SFSK1 blob and return the PKCS#8 bytes (mirrors the browser). */
function openKeyBlob(blobBase64, vaultPassword = "vault-password-123") {
    const bytes = Buffer.from(blobBase64, "base64");

    const iterations = bytes.readUInt32BE(6);
    const header = bytes.subarray(0, 10);
    const salt = bytes.subarray(10, 26);
    const iv = bytes.subarray(26, 38);
    const payload = bytes.subarray(38);

    const key = crypto.pbkdf2Sync(vaultPassword, salt, iterations, 32, "sha256");
    const decipher = crypto.createDecipheriv("aes-256-gcm", key, iv);
    decipher.setAAD(header);
    decipher.setAuthTag(payload.subarray(payload.length - 16));

    return Buffer.concat([
        decipher.update(payload.subarray(0, payload.length - 16)),
        decipher.final()
    ]);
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

/**
 * Store a key pair for a logged-in test user.
 * Returns the response plus the values that were sent, so tests can compare.
 */
async function registerKeys(agent, options = {}) {
    const pair = options.pair || makeKeyPair(options.modulusLength);
    const blob = options.blob || makeKeyBlob(pair.privateKey, options.vaultPassword);

    const response = await agent.post("/api/keys").send({
        publicKey: pair.publicKey,
        encryptedPrivateKey: blob
    });

    return { response, publicKey: pair.publicKey, privateKey: pair.privateKey, blob };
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
    makeSfs2,
    decryptSfs2,
    makeKeyPair,
    makeKeyBlob,
    openKeyBlob,
    registerKeys,
    registerUser,
    uploadEncrypted,
    storedFileNames,
    storageDir: process.env.STORAGE_DIR
};
