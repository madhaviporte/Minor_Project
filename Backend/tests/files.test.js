const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const test = require("node:test");

const {
    createApp,
    request,
    startTestDatabase,
    makeSfs,
    decryptSfs,
    registerUser,
    uploadEncrypted,
    storedFileNames,
    storageDir
} = require("./helpers");

let stopDatabase;
let app;

// Distinctive plaintext we can search for in stored bytes.
const plainText = Buffer.from(
    "Confidential quarterly numbers. Marker: PLAINTEXT-MUST-NEVER-BE-STORED-42"
);

function binaryParser(res, callback) {
    const chunks = [];
    res.on("data", (chunk) => chunks.push(chunk));
    res.on("end", () => callback(null, Buffer.concat(chunks)));
}

test.before(async () => {
    stopDatabase = await startTestDatabase();
    app = createApp();
});

test.after(async () => {
    await stopDatabase();
});

test("upload stores the encrypted bytes and metadata only", async () => {
    const { agent } = await registerUser(app);
    const sfs = makeSfs(plainText, "report.pdf");
    const before = storedFileNames();

    const response = await uploadEncrypted(agent, sfs, {
        originalName: "report.pdf",
        originalSize: plainText.length
    });

    assert.equal(response.status, 201);
    const file = response.body.file;

    assert.match(file.fileId, /^[a-f0-9]{24}$/);
    assert.equal(file.originalName, "report.pdf");
    assert.equal(file.fileSize, plainText.length);
    assert.equal(file.encryptedFileSize, sfs.length);
    assert.equal(file.mimeType, "application/pdf");
    assert.ok(Date.parse(file.uploadDate));

    // The API never exposes the internal storage name or the owner id.
    assert.equal(file.storedName, undefined);
    assert.equal(file.userId, undefined);

    const after = storedFileNames();
    assert.equal(after.length, before.length + 1);

    const storedName = after.find((name) => !before.includes(name));
    assert.match(storedName, /^[0-9a-f-]{36}\.sfs$/);

    const storedBytes = fs.readFileSync(path.join(storageDir, storedName));
    assert.ok(storedBytes.equals(sfs), "stored bytes should equal the uploaded bytes");
    assert.equal(
        storedBytes.includes(plainText),
        false,
        "plaintext must never reach the server storage"
    );
    assert.equal(
        fs.existsSync(path.join(storageDir, "report.pdf")),
        false,
        "the original file name must not be used on disk"
    );
});

test("a user only sees their own files", async () => {
    const alice = await registerUser(app);
    const bob = await registerUser(app);

    const first = await uploadEncrypted(alice.agent, makeSfs(plainText, "a.pdf"), {
        originalName: "a.pdf",
        originalSize: plainText.length
    });
    await uploadEncrypted(alice.agent, makeSfs(plainText, "b.png"), {
        originalName: "b.png",
        originalSize: plainText.length
    });
    await uploadEncrypted(bob.agent, makeSfs(plainText, "c.txt"), {
        originalName: "c.txt",
        originalSize: plainText.length
    });

    const aliceList = await alice.agent.get("/api/files");
    assert.equal(aliceList.status, 200);
    assert.equal(aliceList.body.files.length, 2);
    assert.deepEqual(
        aliceList.body.files.map((file) => file.originalName).sort(),
        ["a.pdf", "b.png"]
    );

    const bobList = await bob.agent.get("/api/files");
    assert.equal(bobList.body.files.length, 1);
    assert.equal(bobList.body.files[0].originalName, "c.txt");

    // The summary is per user too.
    assert.equal(aliceList.body.summary.totalFiles, 2);
    assert.equal(bobList.body.summary.totalFiles, 1);
    assert.equal(
        aliceList.body.summary.totalEncryptedSize,
        first.body.file.encryptedFileSize * 2
    );
});

test("another user's file cannot be downloaded or deleted (IDOR)", async () => {
    const alice = await registerUser(app);
    const bob = await registerUser(app);

    const upload = await uploadEncrypted(
        alice.agent,
        makeSfs(plainText, "private.pdf"),
        { originalName: "private.pdf", originalSize: plainText.length }
    );
    const fileId = upload.body.file.fileId;

    const bobDownload = await bob.agent.get(`/api/files/${fileId}`);
    assert.equal(bobDownload.status, 404);
    assert.equal(bobDownload.body.message, "File not found.");

    const bobDelete = await bob.agent.delete(`/api/files/${fileId}`);
    assert.equal(bobDelete.status, 404);

    // Alice still has her file.
    const aliceList = await alice.agent.get("/api/files");
    assert.ok(aliceList.body.files.some((file) => file.fileId === fileId));

    const aliceDownload = await alice.agent
        .get(`/api/files/${fileId}`)
        .buffer()
        .parse(binaryParser);
    assert.equal(aliceDownload.status, 200);
});

test("download returns the encrypted file which decrypts to the original", async () => {
    const { agent } = await registerUser(app);
    const sfs = makeSfs(plainText, "statement.pdf");

    const upload = await uploadEncrypted(agent, sfs, {
        originalName: "statement.pdf",
        originalSize: plainText.length
    });

    const download = await agent
        .get(`/api/files/${upload.body.file.fileId}`)
        .buffer()
        .parse(binaryParser);

    assert.equal(download.status, 200);
    assert.match(download.headers["content-type"], /application\/octet-stream/);
    assert.equal(download.headers["x-content-type-options"], "nosniff");
    assert.ok(Buffer.isBuffer(download.body));
    assert.ok(download.body.equals(sfs), "downloaded bytes must be the uploaded bytes");

    const decrypted = decryptSfs(download.body, "password123");
    assert.equal(decrypted.fileName, "statement.pdf");
    assert.ok(decrypted.data.equals(plainText));
});

test("wrong password fails authentication instead of producing output", () => {
    const sfs = makeSfs(plainText, "report.pdf");

    assert.throws(() => decryptSfs(sfs, "wrong-password"));
    assert.throws(() => {
        // A single flipped byte must also fail the GCM tag check.
        const tampered = Buffer.from(sfs);
        tampered[tampered.length - 20] ^= 0xff;
        decryptSfs(tampered, "password123");
    });
});

test("delete removes the metadata row and the stored file", async () => {
    const { agent } = await registerUser(app);
    const before = storedFileNames();

    const upload = await uploadEncrypted(agent, makeSfs(plainText, "temp.pdf"), {
        originalName: "temp.pdf",
        originalSize: plainText.length
    });
    const fileId = upload.body.file.fileId;

    assert.equal(storedFileNames().length, before.length + 1);

    const deleted = await agent.delete(`/api/files/${fileId}`);
    assert.equal(deleted.status, 200);
    assert.equal(deleted.body.fileId, fileId);

    assert.equal(storedFileNames().length, before.length);

    const list = await agent.get("/api/files");
    assert.equal(list.body.files.some((file) => file.fileId === fileId), false);

    const downloadAfterDelete = await agent.get(`/api/files/${fileId}`);
    assert.equal(downloadAfterDelete.status, 404);

    const secondDelete = await agent.delete(`/api/files/${fileId}`);
    assert.equal(secondDelete.status, 404);
});

test("invalid and traversal file ids are rejected", async () => {
    const { agent } = await registerUser(app);

    const badId = await agent.get("/api/files/not-an-object-id");
    assert.equal(badId.status, 400);
    assert.equal(badId.body.message, "Invalid file ID.");

    const badDelete = await agent.delete("/api/files/123");
    assert.equal(badDelete.status, 400);

    const traversal = await agent.get("/api/files/..%2F..%2Fserver.js");
    assert.ok([400, 404].includes(traversal.status));

    const traversalDelete = await agent.delete("/api/files/..%2F..%2Fpackage.json");
    assert.ok([400, 404].includes(traversalDelete.status));

    assert.equal(fs.existsSync(path.join(__dirname, "..", "server.js")), true);
    assert.equal(fs.existsSync(path.join(__dirname, "..", "package.json")), true);
});

test("plain files and fake .sfs files are rejected", async () => {
    const { agent } = await registerUser(app);
    const before = storedFileNames();

    const plain = await agent
        .post("/api/files/upload")
        .field("originalName", "notes.txt")
        .field("originalSize", "5")
        .attach("encryptedFile", Buffer.from("hello"), "notes.txt");
    assert.equal(plain.status, 400);

    const fakeSfs = Buffer.from("this is not an encrypted file, just text padding padding");
    const fake = await uploadEncrypted(agent, fakeSfs, {
        originalName: "fake.pdf",
        originalSize: 5
    });
    assert.equal(fake.status, 400);
    assert.match(fake.body.message, /not a valid encrypted/i);

    // Rejected uploads must not be left behind on disk.
    assert.equal(storedFileNames().length, before.length);
});

test("upload metadata is validated and rejected uploads are cleaned up", async () => {
    const { agent } = await registerUser(app);
    const before = storedFileNames();
    const sfs = makeSfs(plainText, "meta.pdf");

    const missingName = await agent
        .post("/api/files/upload")
        .field("originalSize", String(plainText.length))
        .attach("encryptedFile", sfs, "meta.sfs");
    assert.equal(missingName.status, 400);

    const impossibleSize = await uploadEncrypted(agent, sfs, {
        originalName: "meta.pdf",
        originalSize: sfs.length + 1
    });
    assert.equal(impossibleSize.status, 400);

    const badSize = await uploadEncrypted(agent, sfs, {
        originalName: "meta.pdf",
        originalSize: 1.5
    });
    assert.equal(badSize.status, 400);

    // A path in the name is reduced to a plain file name.
    const traversalName = await uploadEncrypted(agent, sfs, {
        originalName: "../../etc/passwd",
        originalSize: plainText.length
    });
    assert.equal(traversalName.status, 201);
    assert.equal(traversalName.body.file.originalName, "passwd");

    // Only the last upload (the accepted one) may stay on disk.
    assert.equal(storedFileNames().length, before.length + 1);
});

test("uploads larger than 20 MB are rejected with 413", async () => {
    const { agent } = await registerUser(app);
    const oversized = Buffer.alloc(20 * 1024 * 1024 + 1024, 1);
    // Make it look like an SFS file so the size limit is what rejects it.
    oversized.write("SFS1", 0, "ascii");
    oversized[4] = 1;
    oversized.writeUInt16BE(0, 5);

    const response = await uploadEncrypted(agent, oversized, {
        originalName: "big.pdf",
        originalSize: 100
    });

    assert.equal(response.status, 413);
    assert.match(response.body.message, /too large/i);
});

test("PDF, PNG, TXT, DOCX and CSV files round-trip byte for byte", async () => {
    const { agent } = await registerUser(app);

    // Small but realistic binary payloads: headers, null bytes, high bytes.
    const samples = [
        {
            name: "report.pdf",
            mimeType: "application/pdf",
            bytes: Buffer.concat([
                Buffer.from("%PDF-1.7\n"),
                Buffer.from([0x00, 0x01, 0xff, 0xfe, 0x00]),
                Buffer.from("1 0 obj << /Type /Catalog >>")
            ])
        },
        {
            name: "photo.png",
            mimeType: "image/png",
            bytes: Buffer.concat([
                Buffer.from("\x89PNG\r\n\x1a\n", "binary"),
                Buffer.from([0x00, 0x00, 0x00, 0x0d, 0x49, 0x48, 0x44, 0x52]),
                Buffer.from([0xff, 0x00, 0xd8, 0x00])
            ])
        },
        {
            name: "notes.txt",
            mimeType: "text/plain",
            bytes: Buffer.from("Line one\nLine two\nUnicode: \u00e9\u00e0\u4f60\u597d\n")
        },
        {
            name: "assignment.docx",
            mimeType:
                "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
            bytes: Buffer.concat([
                Buffer.from("PK\x03\x04", "binary"),
                Buffer.from([0x14, 0x00, 0x06, 0x00]),
                Buffer.from("word/document.xml")
            ])
        },
        {
            name: "data.csv",
            mimeType: "text/csv",
            bytes: Buffer.from("name,amount\nAsha,100\nRavi,250.50\n")
        }
    ];

    for (const sample of samples) {
        const sfs = makeSfs(sample.bytes, sample.name);

        const upload = await uploadEncrypted(agent, sfs, {
            originalName: sample.name,
            originalSize: sample.bytes.length,
            mimeType: sample.mimeType
        });

        assert.equal(upload.status, 201, `${sample.name} should upload`);

        const download = await agent
            .get(`/api/files/${upload.body.file.fileId}`)
            .buffer()
            .parse(binaryParser);

        assert.equal(download.status, 200);

        const decrypted = decryptSfs(download.body, "password123");

        assert.equal(decrypted.fileName, sample.name);
        assert.ok(
            decrypted.data.equals(sample.bytes),
            `${sample.name} must decrypt to exactly the original bytes`
        );
    }
});

test("files can be filtered by type", async () => {
    const { agent } = await registerUser(app);

    await uploadEncrypted(agent, makeSfs(Buffer.from("p"), "paper.pdf"), {
        originalName: "paper.pdf",
        originalSize: 1
    });
    await uploadEncrypted(agent, makeSfs(Buffer.from("i"), "photo.png"), {
        originalName: "photo.png",
        originalSize: 1,
        mimeType: "image/png"
    });
    await uploadEncrypted(agent, makeSfs(Buffer.from("t"), "notes.txt"), {
        originalName: "notes.txt",
        originalSize: 1,
        mimeType: "text/plain"
    });

    const images = await agent.get("/api/files").query({ type: "images" });
    assert.equal(images.status, 200);
    assert.deepEqual(
        images.body.files.map((file) => file.originalName),
        ["photo.png"]
    );

    const documents = await agent.get("/api/files").query({ type: "documents" });
    assert.deepEqual(
        documents.body.files.map((file) => file.originalName),
        ["paper.pdf"]
    );

    const text = await agent.get("/api/files").query({ type: "text" });
    assert.deepEqual(
        text.body.files.map((file) => file.originalName),
        ["notes.txt"]
    );

    // Search and type filter can be combined.
    const combined = await agent
        .get("/api/files")
        .query({ type: "images", q: "photo" });
    assert.equal(combined.body.files.length, 1);

    // An unknown type is ignored instead of returning an error.
    const unknown = await agent.get("/api/files").query({ type: "nonsense" });
    assert.equal(unknown.body.files.length, 3);
});

test("search, sorting and pagination work on the user's own files", async () => {
    const { agent } = await registerUser(app);

    await uploadEncrypted(agent, makeSfs(Buffer.from("a"), "alpha.pdf"), {
        originalName: "alpha.pdf",
        originalSize: 1
    });
    await uploadEncrypted(agent, makeSfs(Buffer.from("b"), "beta.png"), {
        originalName: "beta.png",
        originalSize: 1
    });
    await uploadEncrypted(agent, makeSfs(Buffer.from("c"), "gamma.txt"), {
        originalName: "gamma.txt",
        originalSize: 1
    });

    const search = await agent.get("/api/files").query({ q: "beta" });
    assert.equal(search.status, 200);
    assert.equal(search.body.files.length, 1);
    assert.equal(search.body.files[0].originalName, "beta.png");

    // Summary still reflects all files, not only the search result.
    assert.equal(search.body.summary.totalFiles, 3);

    const page = await agent.get("/api/files").query({ limit: 2, page: 1 });
    assert.equal(page.body.files.length, 2);
    assert.equal(page.body.pagination.total, 3);
    assert.equal(page.body.pagination.totalPages, 2);

    const secondPage = await agent.get("/api/files").query({ limit: 2, page: 2 });
    assert.equal(secondPage.body.files.length, 1);

    const byName = await agent
        .get("/api/files")
        .query({ sort: "originalName", order: "asc" });
    assert.deepEqual(
        byName.body.files.map((file) => file.originalName),
        ["alpha.pdf", "beta.png", "gamma.txt"]
    );

    const newestFirst = await agent.get("/api/files").query({ sort: "uploadDate" });
    assert.equal(newestFirst.body.files.length, 3);

    // An unknown sort field falls back to the default instead of failing.
    const invalidSort = await agent.get("/api/files").query({ sort: "password" });
    assert.equal(invalidSort.status, 200);
});
