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
    makeSfs2,
    decryptSfs2,
    makeKeyPair,
    registerKeys,
    registerUser,
    uploadEncrypted,
    storedFileNames,
    storageDir
} = require("./helpers");

let stopDatabase;
let app;

const MB = 1024 * 1024;

// 931 bytes is the largest SFS2 container overhead (16 prefix + 512 wrapped
// key + 255 name + 120 mime + 12 iv + 16 tag). Must match
// Backend/config/upload.js and Frontend/src/utils/sfs2Format.js.
const CONTAINER_OVERHEAD = 931;

const plainText = Buffer.from(
    "Hybrid encrypted content. Marker: SFS2-PLAINTEXT-MUST-NEVER-BE-STORED-7"
);

function binaryParser(res, callback) {
    const chunks = [];
    res.on("data", (chunk) => chunks.push(chunk));
    res.on("end", () => callback(null, Buffer.concat(chunks)));
}

/** A user with a stored RSA key pair, plus the keys themselves. */
async function registerUserWithKeys(modulusLength) {
    const user = await registerUser(app);
    const keys = await registerKeys(user.agent, { modulusLength });

    assert.equal(keys.response.status, 201);

    return {
        agent: user.agent,
        publicKey: keys.publicKey,
        privateKey: keys.privateKey
    };
}

test.before(async () => {
    stopDatabase = await startTestDatabase();
    app = createApp();
});

test.after(async () => {
    await stopDatabase();
});

test("an SFS2 upload is stored as opaque bytes and decrypts with the account key", async () => {
    const owner = await registerUserWithKeys();
    const sfs2 = makeSfs2(plainText, {
        fileName: "hybrid-report.pdf",
        mimeType: "application/pdf",
        publicKey: owner.publicKey
    });
    const before = storedFileNames();

    const response = await uploadEncrypted(owner.agent, sfs2, {
        originalName: "hybrid-report.pdf",
        originalSize: plainText.length,
        mimeType: "application/pdf"
    });

    assert.equal(response.status, 201);

    const file = response.body.file;
    assert.equal(file.originalName, "hybrid-report.pdf");
    assert.equal(file.fileSize, plainText.length);
    assert.equal(file.encryptedFileSize, sfs2.length);
    assert.equal(file.mimeType, "application/pdf");

    // Exactly the uploaded bytes are stored, and no plaintext is on the server.
    const storedName = storedFileNames().find((name) => !before.includes(name));
    assert.ok(storedName);

    const storedBytes = fs.readFileSync(path.join(storageDir, storedName));

    assert.ok(storedBytes.equals(sfs2));
    assert.equal(storedBytes.includes(plainText), false);

    // Download and decrypt with the owner's private key.
    const download = await owner.agent
        .get(`/api/files/${file.fileId}`)
        .buffer()
        .parse(binaryParser);

    assert.equal(download.status, 200);
    assert.ok(download.body.equals(sfs2));

    const decrypted = decryptSfs2(download.body, owner.privateKey);
    assert.equal(decrypted.fileName, "hybrid-report.pdf");
    assert.equal(decrypted.mimeType, "application/pdf");
    assert.equal(decrypted.originalSize, plainText.length);
    assert.ok(decrypted.data.equals(plainText));
});

test("the authenticated header must match the uploaded metadata", async () => {
    const owner = await registerUserWithKeys();
    const before = storedFileNames();

    const sfs2 = makeSfs2(plainText, {
        fileName: "matching.pdf",
        mimeType: "application/pdf",
        publicKey: owner.publicKey
    });

    // 1. different file name
    const wrongName = await uploadEncrypted(owner.agent, sfs2, {
        originalName: "other.pdf",
        originalSize: plainText.length,
        mimeType: "application/pdf"
    });
    assert.equal(wrongName.status, 400);
    assert.match(wrongName.body.message, /does not match/i);

    // 2. different MIME type
    const wrongType = await uploadEncrypted(owner.agent, sfs2, {
        originalName: "matching.pdf",
        originalSize: plainText.length,
        mimeType: "image/png"
    });
    assert.equal(wrongType.status, 400);

    // 3. different original size
    const wrongSize = await uploadEncrypted(owner.agent, sfs2, {
        originalName: "matching.pdf",
        originalSize: plainText.length - 1,
        mimeType: "application/pdf"
    });
    assert.equal(wrongSize.status, 400);

    // Nothing was kept on disk for any rejected upload.
    assert.equal(storedFileNames().length, before.length);

    // The honest metadata is accepted.
    const accepted = await uploadEncrypted(owner.agent, sfs2, {
        originalName: "matching.pdf",
        originalSize: plainText.length,
        mimeType: "application/pdf"
    });
    assert.equal(accepted.status, 201);
});

test("a file wrapped for a different key size is rejected", async () => {
    const owner = await registerUserWithKeys(2048);
    const other = await registerUserWithKeys(3072);

    const sfs2 = makeSfs2(plainText, {
        fileName: "other-key.pdf",
        mimeType: "application/pdf",
        publicKey: other.publicKey
    });

    const response = await uploadEncrypted(owner.agent, sfs2, {
        originalName: "other-key.pdf",
        originalSize: plainText.length,
        mimeType: "application/pdf"
    });

    assert.equal(response.status, 400);
    assert.match(response.body.message, /public key/i);
});

test("an SFS2 upload is rejected when the account has no key pair", async () => {
    const pair = makeKeyPair();
    const { agent } = await registerUser(app);

    const sfs2 = makeSfs2(plainText, {
        fileName: "nokey.pdf",
        mimeType: "application/pdf",
        publicKey: pair.publicKey
    });

    const response = await uploadEncrypted(agent, sfs2, {
        originalName: "nokey.pdf",
        originalSize: plainText.length,
        mimeType: "application/pdf"
    });

    assert.equal(response.status, 400);
    assert.match(response.body.message, /key pair/i);
});

test("a tampered SFS2 header or a truncated container is rejected", async () => {
    const owner = await registerUserWithKeys();
    const sfs2 = makeSfs2(plainText, {
        fileName: "tampered.pdf",
        mimeType: "application/pdf",
        publicKey: owner.publicKey
    });
    const before = storedFileNames();

    // The header claims a different original size than the file really holds.
    const wrongSize = Buffer.from(sfs2);
    wrongSize.writeUInt32BE(plainText.length + 5, 6);

    const tampered = await uploadEncrypted(owner.agent, wrongSize, {
        originalName: "tampered.pdf",
        originalSize: plainText.length,
        mimeType: "application/pdf"
    });
    assert.equal(tampered.status, 400);
    assert.match(tampered.body.message, /corrupted or truncated/i);

    // Half a container.
    const truncated = await uploadEncrypted(
        owner.agent,
        sfs2.subarray(0, 200),
        {
            originalName: "tampered.pdf",
            originalSize: plainText.length,
            mimeType: "application/pdf"
        }
    );
    assert.equal(truncated.status, 400);

    // Bytes that claim to be SFS2 but carry an invalid version.
    const badVersion = Buffer.from(sfs2);
    badVersion[4] = 9;

    const rejected = await uploadEncrypted(owner.agent, badVersion, {
        originalName: "tampered.pdf",
        originalSize: plainText.length,
        mimeType: "application/pdf"
    });
    assert.equal(rejected.status, 400);
    assert.match(rejected.body.message, /version/i);

    assert.equal(storedFileNames().length, before.length);
});

test("SFS1 uploads keep working unchanged next to SFS2", async () => {
    const owner = await registerUserWithKeys();
    const sfs1 = makeSfs(plainText, "password-report.pdf");

    const response = await uploadEncrypted(owner.agent, sfs1, {
        originalName: "password-report.pdf",
        originalSize: plainText.length
    });

    assert.equal(response.status, 201);
    assert.equal(response.body.file.encryptedFileSize, sfs1.length);

    const download = await owner.agent
        .get(`/api/files/${response.body.file.fileId}`)
        .buffer()
        .parse(binaryParser);

    assert.ok(download.body.equals(sfs1));

    // Still the original password based decryption, no key involved.
    const decrypted = decryptSfs(download.body, "password123");
    assert.equal(decrypted.fileName, "password-report.pdf");
    assert.ok(decrypted.data.equals(plainText));
});

test("a real 20 MB original file is accepted as SFS2 (encryption overhead allowed)", async () => {
    const owner = await registerUserWithKeys();

    const twentyMb = Buffer.alloc(20 * MB, 0x41);
    const sfs2 = makeSfs2(twentyMb, {
        fileName: "big.pdf",
        mimeType: "application/pdf",
        publicKey: owner.publicKey
    });

    // The encrypted copy is bigger than the original limit.
    assert.ok(sfs2.length > 20 * MB);
    assert.ok(sfs2.length <= 20 * MB + CONTAINER_OVERHEAD);

    const response = await uploadEncrypted(owner.agent, sfs2, {
        originalName: "big.pdf",
        originalSize: twentyMb.length,
        mimeType: "application/pdf"
    });

    assert.equal(response.status, 201);
    assert.equal(response.body.file.fileSize, 20 * MB);
    assert.equal(response.body.file.encryptedFileSize, sfs2.length);
});

test("a file above the container limit is still rejected with 413", async () => {
    const { agent } = await registerUser(app);

    const oversized = Buffer.alloc(20 * MB + CONTAINER_OVERHEAD + 1, 0x41);
    oversized.write("SFS2", 0, "ascii");
    oversized[4] = 2;
    oversized[5] = 0;

    const response = await uploadEncrypted(agent, oversized, {
        originalName: "too-big.pdf",
        originalSize: 100,
        mimeType: "application/pdf"
    });

    assert.equal(response.status, 413);
    assert.match(response.body.message, /too large/i);
});
