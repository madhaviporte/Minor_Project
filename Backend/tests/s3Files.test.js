/**
 * End-to-end file routes with STORAGE_DRIVER=s3.
 *
 * The storage driver is the real one; only the S3 client is replaced by an
 * in-memory fake. Nothing here contacts AWS or needs credentials.
 */

// Must be set before ./helpers (and therefore config/env) is loaded.
process.env.STORAGE_DRIVER = "s3";
process.env.S3_BUCKET = "sfs-test-bucket";
process.env.S3_REGION = "us-east-1";
process.env.S3_PREFIX = "files";

const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const fs = require("node:fs");
const test = require("node:test");

const {
    createApp,
    request,
    startTestDatabase,
    makeSfs,
    decryptSfs,
    makeSfs2,
    registerUser,
    registerKeys,
    uploadEncrypted
} = require("./helpers");
const { createFakeS3Client } = require("./fakeS3Client");
const config = require("../config/env");
const File = require("../models/File");
const {
    setS3ClientForTests,
    resetStorageForTests
} = require("../services/storageService");

let stopDatabase;
let app;
let s3;

const plainText = Buffer.from(
    "Confidential figures. Marker: PLAINTEXT-MUST-NEVER-REACH-S3-77"
);

/** A real SFS3 envelope for the recipient's 2048-bit key (81-byte payload). */
function makeSfs3Envelope(publicKeyBase64, fileId) {
    const payload = Buffer.alloc(81);

    payload.write("SFS3", 0, "ascii");
    payload[4] = 1;
    Buffer.from(fileId, "hex").copy(payload, 5);
    crypto.randomBytes(32).copy(payload, 17);
    crypto.randomBytes(32).copy(payload, 49);

    return crypto
        .publicEncrypt(
            {
                key: crypto.createPublicKey({
                    key: Buffer.from(publicKeyBase64, "base64"),
                    format: "der",
                    type: "spki"
                }),
                padding: crypto.constants.RSA_PKCS1_OAEP_PADDING,
                oaepHash: "sha256"
            },
            payload
        )
        .toString("base64");
}

function binaryParser(res, callback) {
    const chunks = [];
    res.on("data", (chunk) => chunks.push(chunk));
    res.on("end", () => callback(null, Buffer.concat(chunks)));
}

/** Temporary upload files still lying around (they should always be gone). */
function tempUploads() {
    return fs
        .readdirSync(config.uploadTempDir)
        .filter((name) => name.toLowerCase().endsWith(".sfs"));
}

test.before(async () => {
    stopDatabase = await startTestDatabase();
    s3 = createFakeS3Client();
    setS3ClientForTests(s3);
    app = createApp();
});

test.after(async () => {
    resetStorageForTests();
    await stopDatabase();
    // The temp folder is unique to this process, so this run can remove it.
    fs.rmSync(config.uploadTempDir, { recursive: true, force: true });
});

test("the S3 driver is the active one and only encrypted bytes are uploaded", async () => {
    assert.equal(config.storageDriver, "s3");

    const health = await request(app).get("/api/health");
    assert.equal(health.status, 200);
    assert.equal(health.body.storage, "s3");

    const { agent } = await registerUser(app);
    const sfs = makeSfs(plainText, "report.pdf");
    const before = s3.objects.size;

    const response = await uploadEncrypted(agent, sfs, {
        originalName: "report.pdf",
        originalSize: plainText.length
    });

    assert.equal(response.status, 201);

    const file = response.body.file;
    assert.equal(file.originalName, "report.pdf");
    assert.equal(file.fileSize, plainText.length);
    assert.equal(file.encryptedFileSize, sfs.length);
    assert.equal(file.mimeType, "application/pdf");
    assert.equal(file.storedName, undefined, "the object key must stay private");

    assert.equal(s3.objects.size, before + 1);

    const key = s3.keysFor("PutObject").at(-1);
    assert.match(
        key,
        /^files\/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\.sfs$/
    );

    const stored = s3.objects.get(key);
    assert.ok(stored.body.equals(sfs), "stored bytes must equal the uploaded bytes");
    assert.equal(stored.body.includes(plainText), false, "plaintext must never reach S3");
    assert.equal(stored.contentType, "application/octet-stream");

    assert.deepEqual(tempUploads(), [], "no temporary upload may be left behind");
});

test("download streams the encrypted file back and it still decrypts", async () => {
    const { agent } = await registerUser(app);
    const sfs = makeSfs(plainText, "statement.pdf");

    const upload = await uploadEncrypted(agent, sfs, {
        originalName: "statement.pdf",
        originalSize: plainText.length
    });
    const fileId = upload.body.file.fileId;

    const download = await agent
        .get(`/api/files/${fileId}`)
        .buffer()
        .parse(binaryParser);

    assert.equal(download.status, 200);
    assert.match(download.headers["content-type"], /application\/octet-stream/);
    assert.equal(download.headers["x-content-type-options"], "nosniff");
    assert.equal(download.headers["cache-control"], "no-store");
    assert.match(download.headers["content-disposition"], /attachment;/);
    assert.match(download.headers["content-disposition"], /statement\.pdf\.sfs/);
    assert.ok(download.body.equals(sfs), "downloaded bytes must be the stored bytes");

    const decrypted = decryptSfs(download.body, "password123");
    assert.equal(decrypted.fileName, "statement.pdf");
    assert.ok(decrypted.data.equals(plainText));
});

test("another user cannot download or delete a file, and no object is read", async () => {
    const alice = await registerUser(app);
    const bob = await registerUser(app);

    const upload = await uploadEncrypted(alice.agent, makeSfs(plainText, "private.pdf"), {
        originalName: "private.pdf",
        originalSize: plainText.length
    });
    const fileId = upload.body.file.fileId;
    const key = s3.keysFor("PutObject").at(-1);
    const getsBefore = s3.calls.filter((call) => call.command === "GetObject").length;

    const bobDownload = await bob.agent.get(`/api/files/${fileId}`);
    assert.equal(bobDownload.status, 404);
    assert.equal(bobDownload.body.message, "File not found.");

    const bobDelete = await bob.agent.delete(`/api/files/${fileId}`);
    assert.equal(bobDelete.status, 404);

    assert.equal(
        s3.calls.filter((call) => call.command === "GetObject").length,
        getsBefore,
        "a foreign file must not even be fetched from storage"
    );
    assert.ok(s3.objects.has(key), "the object must still exist");

    const aliceList = await alice.agent.get("/api/files");
    assert.ok(aliceList.body.files.some((file) => file.fileId === fileId));
});

test("delete removes both the object and the metadata row", async () => {
    const { agent } = await registerUser(app);

    const upload = await uploadEncrypted(agent, makeSfs(plainText, "temp.pdf"), {
        originalName: "temp.pdf",
        originalSize: plainText.length
    });
    const fileId = upload.body.file.fileId;
    const key = s3.keysFor("PutObject").at(-1);

    assert.ok(s3.objects.has(key));

    const deleted = await agent.delete(`/api/files/${fileId}`);
    assert.equal(deleted.status, 200);
    assert.equal(deleted.body.fileId, fileId);

    assert.equal(s3.objects.has(key), false, "the object must be deleted");
    assert.ok(s3.keysFor("DeleteObject").includes(key));

    const list = await agent.get("/api/files");
    assert.equal(list.body.files.some((file) => file.fileId === fileId), false);

    assert.equal((await agent.get(`/api/files/${fileId}`)).status, 404);
    assert.equal((await agent.delete(`/api/files/${fileId}`)).status, 404);
});

test("a file that is missing from the bucket answers 404 instead of failing", async () => {
    const { agent } = await registerUser(app);

    const upload = await uploadEncrypted(agent, makeSfs(plainText, "gone.pdf"), {
        originalName: "gone.pdf",
        originalSize: plainText.length
    });

    // Simulate an object removed outside the app (bucket lifecycle, manual clean-up).
    s3.objects.delete(s3.keysFor("PutObject").at(-1));

    const download = await agent.get(`/api/files/${upload.body.file.fileId}`);

    assert.equal(download.status, 404);
    assert.match(download.body.message, /not found in storage/i);
});

test("SFS2 metadata that disagrees with its header is rejected before any upload", async () => {
    const { agent } = await registerUser(app);
    const keys = await registerKeys(agent);

    assert.equal(keys.response.status, 201);

    const sfs2 = makeSfs2(plainText, {
        publicKey: keys.publicKey,
        fileName: "signed.pdf",
        mimeType: "application/pdf"
    });
    const before = s3.objects.size;

    const response = await uploadEncrypted(agent, sfs2, {
        originalName: "different.pdf",
        originalSize: plainText.length
    });

    assert.equal(response.status, 400);
    assert.match(response.body.message, /does not match/i);
    assert.equal(s3.objects.size, before, "a rejected upload must not reach S3");
    assert.deepEqual(tempUploads(), [], "the rejected temp file must be removed");
});

test("a rejected fake .sfs is never uploaded", async () => {
    const { agent } = await registerUser(app);
    const before = s3.objects.size;

    const fake = await uploadEncrypted(
        agent,
        Buffer.from("this is not an encrypted file, just padding padding padding"),
        { originalName: "fake.pdf", originalSize: 5 }
    );

    assert.equal(fake.status, 400);
    assert.equal(s3.objects.size, before);
    assert.deepEqual(tempUploads(), []);
});

test("a failed upload leaves no object, no row and no temp file", async () => {
    const { agent } = await registerUser(app);
    const before = s3.objects.size;

    s3.failNext("PutObject");

    const response = await uploadEncrypted(agent, makeSfs(plainText, "fail.pdf"), {
        originalName: "fail.pdf",
        originalSize: plainText.length
    });

    assert.equal(response.status, 500);
    assert.equal(s3.objects.size, before, "no object may exist after a failed upload");
    assert.deepEqual(tempUploads(), []);

    const list = await agent.get("/api/files");
    assert.equal(list.body.files.length, 0, "no metadata may be stored");

    // A later upload still works: the driver did not stay broken.
    const retry = await uploadEncrypted(agent, makeSfs(plainText, "retry.pdf"), {
        originalName: "retry.pdf",
        originalSize: plainText.length
    });
    assert.equal(retry.status, 201);
});

test("when the database write fails, the uploaded object is removed again", async () => {
    const { agent } = await registerUser(app);
    const before = s3.objects.size;
    const originalCreate = File.create;

    File.create = async () => {
        throw new Error("simulated database failure");
    };

    try {
        const response = await uploadEncrypted(agent, makeSfs(plainText, "orphan.pdf"), {
            originalName: "orphan.pdf",
            originalSize: plainText.length
        });

        assert.equal(response.status, 500);
    } finally {
        File.create = originalCreate;
    }

    assert.equal(
        s3.objects.size,
        before,
        "an object without metadata would be unreachable, so it must be deleted"
    );
    assert.equal(s3.keysFor("DeleteObject").length > 0, true);
    assert.deepEqual(tempUploads(), []);
});

test("sharing on S3 reads only a byte range, and a shared download still verifies", async () => {
    const owner = await registerUser(app);
    const ownerKeys = await registerKeys(owner.agent);
    const recipient = await registerUser(app);
    const recipientKeys = await registerKeys(recipient.agent);

    const plain = Buffer.from("s3 shared payload");
    const sfs2 = makeSfs2(plain, {
        publicKey: ownerKeys.publicKey,
        fileName: "s3-shared.pdf",
        mimeType: "application/pdf"
    });

    const upload = await uploadEncrypted(owner.agent, sfs2, {
        originalName: "s3-shared.pdf",
        originalSize: plain.length,
        mimeType: "application/pdf"
    });
    assert.equal(upload.status, 201);

    const fileId = upload.body.file.fileId;

    const share = await owner.agent.post("/api/shares").send({
        fileId,
        recipientId: recipient.response.body.user.id,
        sfs3Key: makeSfs3Envelope(recipientKeys.publicKey, fileId)
    });

    assert.equal(share.status, 201, JSON.stringify(share.body));

    // The format check on S3 must be a bounded range read, not a full object
    // download and not a guess.
    const rangeGet = s3.calls
        .filter((call) => call.command === "GetObject" && call.input.Range)
        .at(-1);

    assert.ok(rangeGet, "share creation must read the object header");
    assert.equal(rangeGet.input.Range, "bytes=0-3");

    const download = await recipient.agent
        .get(`/api/shares/${share.body.share.shareId}/download`)
        .buffer()
        .parse(binaryParser);

    assert.equal(download.status, 200);
    assert.ok(download.body.equals(sfs2), "the shared bytes must be the stored bytes");
    assert.match(download.headers["x-content-sha256"], /^[0-9a-f]{64}$/);
    assert.equal(download.headers["x-integrity-status"], "verified");
});

test("SFS1 files are still rejected when sharing on the S3 driver", async () => {
    const owner = await registerUser(app);
    const recipient = await registerUser(app);
    const recipientKeys = await registerKeys(recipient.agent);

    const plain = Buffer.from("password protected");
    const sfs1 = makeSfs(plain, "old-notes.txt");

    const upload = await uploadEncrypted(owner.agent, sfs1, {
        originalName: "old-notes.txt",
        originalSize: plain.length,
        mimeType: "text/plain"
    });
    assert.equal(upload.status, 201);

    const fileId = upload.body.file.fileId;
    const response = await owner.agent.post("/api/shares").send({
        fileId,
        recipientId: recipient.response.body.user.id,
        sfs3Key: makeSfs3Envelope(recipientKeys.publicKey, fileId)
    });

    assert.equal(response.status, 409);
    assert.match(response.body.message, /SFS2/i);
});

test("every file route still requires a session on the S3 driver", async () => {
    const anonymous = request(app);
    const before = s3.objects.size;

    assert.equal((await anonymous.get("/api/files")).status, 401);
    assert.equal(
        (await anonymous.get("/api/files/6f1c2b3a4d5e4f608a9b0c1d")).status,
        401
    );
    assert.equal(
        (await anonymous.delete("/api/files/6f1c2b3a4d5e4f608a9b0c1d")).status,
        401
    );
    assert.equal((await anonymous.post("/api/files/upload")).status, 401);

    assert.equal(
        s3.objects.size,
        before,
        "nothing may be stored for anonymous requests"
    );
});
