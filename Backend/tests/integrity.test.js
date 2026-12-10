const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const fs = require("node:fs");
const path = require("node:path");
const test = require("node:test");

/**
 * SHA-256 integrity tests.
 *
 * These cover the whole route: the server hashes the encrypted bytes it
 * received, stores the browser's original-file hash, re-checks the stored
 * bytes before a download, and still serves records created before this
 * feature existed.
 */

const {
    createApp,
    request,
    startTestDatabase,
    makeSfs,
    decryptSfs,
    makeSfs2,
    decryptSfs2,
    registerKeys,
    registerUser,
    uploadEncrypted,
    storedFileNames,
    storageDir
} = require("./helpers");
const File = require("../models/File");

let stopDatabase;
let app;

const plainText = Buffer.from(
    "Integrity check payload. Marker: SHA256-INTEGRITY-OK-91"
);

function binaryParser(res, callback) {
    const chunks = [];
    res.on("data", (chunk) => chunks.push(chunk));
    res.on("end", () => callback(null, Buffer.concat(chunks)));
}

const sha256 = (bytes) => crypto.createHash("sha256").update(bytes).digest("hex");

/** Upload an SFS file and optionally attach the original-file hash. */
function uploadWithHashes(agent, sfsBytes, options = {}) {
    const {
        originalName = "report.pdf",
        originalSize = plainText.length,
        mimeType = "application/pdf",
        originalSha256,
        diskName = "upload.sfs"
    } = options;

    let call = agent
        .post("/api/files/upload")
        .field("originalName", originalName)
        .field("originalSize", String(originalSize))
        .field("mimeType", mimeType);

    if (originalSha256 !== undefined) {
        call = call.field("originalSha256", originalSha256);
    }

    return call.attach("encryptedFile", sfsBytes, diskName);
}

test.before(async () => {
    stopDatabase = await startTestDatabase();
    app = createApp();
});

test.after(async () => {
    await stopDatabase();
});

test("upload stores the server's hash of the ciphertext and the browser's original hash", async () => {
    const { agent } = await registerUser(app);
    const sfs = makeSfs(plainText, "report.pdf");
    const originalHash = sha256(plainText);

    const response = await uploadWithHashes(agent, sfs, {
        originalSha256: originalHash
    });

    assert.equal(response.status, 201);

    const file = response.body.file;

    // The encrypted-file hash comes from the bytes the server received.
    assert.equal(file.encryptedSha256, sha256(sfs));
    // The original-file hash is the browser's claim, stored for later checks.
    assert.equal(file.originalSha256, originalHash);
    assert.notEqual(file.encryptedSha256, originalHash);

    // The list endpoint exposes both, so the UI can show the status.
    const list = await agent.get("/api/files");
    const listed = list.body.files.find((entry) => entry.fileId === file.fileId);

    assert.equal(listed.encryptedSha256, sha256(sfs));
    assert.equal(listed.originalSha256, originalHash);
});

test("a malformed client hash is rejected and the temp upload is removed", async () => {
    const { agent } = await registerUser(app);
    const before = storedFileNames();

    const response = await uploadWithHashes(agent, makeSfs(plainText, "bad.pdf"), {
        originalSha256: "not-a-real-hash"
    });

    assert.equal(response.status, 400);
    assert.match(response.body.message, /SHA-256/i);
    assert.equal(storedFileNames().length, before.length);
});

test("the client cannot choose the encrypted-file hash", async () => {
    const { agent } = await registerUser(app);
    const sfs = makeSfs(plainText, "trust.pdf");
    const forged = "0".repeat(64);

    const response = await agent
        .post("/api/files/upload")
        .field("originalName", "trust.pdf")
        .field("originalSize", String(plainText.length))
        .field("mimeType", "application/pdf")
        .field("originalSha256", sha256(plainText))
        // A forged encrypted hash in the body must be ignored entirely.
        .field("encryptedSha256", forged)
        .attach("encryptedFile", sfs, "trust.sfs");

    assert.equal(response.status, 201);
    assert.equal(response.body.file.encryptedSha256, sha256(sfs));
    assert.notEqual(response.body.file.encryptedSha256, forged);
});

test("download re-checks the hash and reports the result", async () => {
    const { agent } = await registerUser(app);
    const sfs = makeSfs(plainText, "statement.pdf");

    const upload = await uploadWithHashes(agent, sfs, {
        originalName: "statement.pdf",
        originalSha256: sha256(plainText)
    });
    const fileId = upload.body.file.fileId;

    const download = await agent
        .get(`/api/files/${fileId}`)
        .buffer()
        .parse(binaryParser);

    assert.equal(download.status, 200);
    assert.ok(download.body.equals(sfs), "the exact stored bytes must be sent");
    assert.equal(download.headers["x-content-sha256"], sha256(sfs));
    assert.equal(download.headers["x-integrity-status"], "verified");
});

test("a corrupted stored file is refused instead of being downloaded", async () => {
    const { agent } = await registerUser(app);
    const sfs = makeSfs(plainText, "corrupt.pdf");
    const before = storedFileNames();

    const upload = await uploadWithHashes(agent, sfs, {
        originalName: "corrupt.pdf",
        originalSha256: sha256(plainText)
    });
    assert.equal(upload.status, 201);

    const added = storedFileNames().filter((name) => !before.includes(name));
    assert.equal(added.length, 1);

    // Flip one byte in the middle of the stored object: the file still exists
    // and still looks like an .sfs file, only its bytes are wrong.
    const storedPath = path.join(storageDir, added[0]);
    const storedBytes = fs.readFileSync(storedPath);
    storedBytes[Math.floor(storedBytes.length / 2)] ^= 0xff;
    fs.writeFileSync(storedPath, storedBytes);

    const download = await agent.get(`/api/files/${upload.body.file.fileId}`);

    assert.equal(download.status, 500);
    assert.match(download.body.message, /integrity check/i);
    assert.ok(
        !Buffer.isBuffer(download.body) || !download.body.includes(sfs.subarray(0, 20)),
        "no stored bytes may be sent when the check fails"
    );

    // The record is untouched, so the user can still see (and delete) the file.
    const list = await agent.get("/api/files");
    assert.ok(list.body.files.some((file) => file.fileId === upload.body.file.fileId));
});

test("a record created before hashing existed stays downloadable and is marked unverified", async () => {
    const user = await registerUser(app);
    const sfs = makeSfs(plainText, "legacy.pdf");
    const storedName = `${crypto.randomUUID()}.sfs`;

    fs.writeFileSync(path.join(storageDir, storedName), sfs);

    const record = await File.create({
        userId: user.response.body.user.id,
        originalName: "legacy.pdf",
        storedName,
        fileSize: plainText.length,
        encryptedFileSize: sfs.length,
        mimeType: "application/pdf"
        // no encryptedSha256, no originalSha256 - an old record
    });

    const download = await user.agent
        .get(`/api/files/${record._id.toString()}`)
        .buffer()
        .parse(binaryParser);

    assert.equal(download.status, 200);
    assert.ok(download.body.equals(sfs));
    assert.equal(download.headers["x-integrity-status"], "unverified");
    // The server still computes a hash, so the browser can compare what it got.
    assert.equal(download.headers["x-content-sha256"], sha256(sfs));

    const list = await user.agent.get("/api/files");
    const listed = list.body.files.find(
        (file) => file.fileId === record._id.toString()
    );
    assert.equal(listed.encryptedSha256, null);
    assert.equal(listed.originalSha256, null);
});

test("SFS1 files keep working and their plaintext hash matches", async () => {
    const { agent } = await registerUser(app);
    const sfs = makeSfs(plainText, "sfs1.pdf");

    const upload = await uploadWithHashes(agent, sfs, {
        originalName: "sfs1.pdf",
        originalSha256: sha256(plainText)
    });
    assert.equal(upload.status, 201);

    const download = await agent
        .get(`/api/files/${upload.body.file.fileId}`)
        .buffer()
        .parse(binaryParser);

    assert.equal(download.status, 200);
    assert.equal(download.headers["x-content-sha256"], sha256(sfs));

    const decrypted = decryptSfs(download.body, "password123");
    assert.equal(decrypted.fileName, "sfs1.pdf");
    assert.equal(sha256(decrypted.data), upload.body.file.originalSha256);
});

test("SFS2 files keep working and their plaintext hash matches", async () => {
    const { agent } = await registerUser(app);
    const keys = await registerKeys(agent);

    assert.equal(keys.response.status, 201);

    const sfs2 = makeSfs2(plainText, {
        publicKey: keys.publicKey,
        fileName: "hybrid.pdf",
        mimeType: "application/pdf"
    });

    const upload = await uploadWithHashes(agent, sfs2, {
        originalName: "hybrid.pdf",
        originalSha256: sha256(plainText)
    });

    assert.equal(upload.status, 201);
    assert.equal(upload.body.file.encryptedSha256, sha256(sfs2));

    const download = await agent
        .get(`/api/files/${upload.body.file.fileId}`)
        .buffer()
        .parse(binaryParser);

    assert.equal(download.status, 200);
    assert.equal(download.headers["x-integrity-status"], "verified");
    assert.ok(download.body.equals(sfs2));

    const decrypted = decryptSfs2(download.body, keys.privateKey);
    assert.equal(decrypted.fileName, "hybrid.pdf");
    assert.equal(decrypted.mimeType, "application/pdf");
    assert.equal(sha256(decrypted.data), sha256(plainText));
});

test("an upload without an original hash still gets the server-side hash", async () => {
    const { agent } = await registerUser(app);
    const sfs = makeSfs(plainText, "no-hash.pdf");

    const upload = await uploadEncrypted(agent, sfs, {
        originalName: "no-hash.pdf",
        originalSize: plainText.length
    });

    assert.equal(upload.status, 201);
    assert.equal(upload.body.file.encryptedSha256, sha256(sfs));
    assert.equal(upload.body.file.originalSha256, null);

    const download = await agent
        .get(`/api/files/${upload.body.file.fileId}`)
        .buffer()
        .parse(binaryParser);

    assert.equal(download.status, 200);
    assert.equal(download.headers["x-integrity-status"], "verified");
});

test("the stored bytes are never modified by downloading or verifying them", async () => {
    const { agent } = await registerUser(app);
    const sfs = makeSfs(plainText, "stable.pdf");
    const before = storedFileNames();

    const upload = await uploadWithHashes(agent, sfs, {
        originalName: "stable.pdf",
        originalSha256: sha256(plainText)
    });

    const storedName = storedFileNames().find((name) => !before.includes(name));
    const hashBefore = sha256(fs.readFileSync(path.join(storageDir, storedName)));

    await agent
        .get(`/api/files/${upload.body.file.fileId}`)
        .buffer()
        .parse(binaryParser);

    const hashAfter = sha256(fs.readFileSync(path.join(storageDir, storedName)));

    assert.equal(hashAfter, hashBefore);
    assert.equal(hashBefore, upload.body.file.encryptedSha256);
});
