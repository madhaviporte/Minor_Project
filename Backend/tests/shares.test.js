const assert = require("node:assert/strict");
const crypto = require("crypto");
const fs = require("fs");
const path = require("path");
const test = require("node:test");

const mongoose = require("mongoose");

// Loaded before the models: helpers sets the test environment (including a
// temporary storage folder) when it loads, and models/User reads config/env.js.
const {
    createApp,
    request,
    startTestDatabase,
    registerUser,
    registerKeys,
    makeKeyPair,
    makeSfs,
    makeSfs2,
    uploadEncrypted,
    storageDir
} = require("./helpers");

const Activity = require("../models/Activity");
const File = require("../models/File");
const Share = require("../models/Share");
const User = require("../models/User");
const {
    validateLookupEmail,
    validateSfs3Envelope,
    isValidObjectId,
    SFS3_PAYLOAD_BYTES,
    MAX_ACTIVE_SHARES_PER_FILE
} = require("../utils/shareValidation");

let stopDatabase;
let app;

test.before(async () => {
    stopDatabase = await startTestDatabase();
    app = createApp();
    // The duplicate-share rule lives in a partial unique index, so the index
    // has to exist before the tests insert rows.
    await Share.init();
});

test.after(async () => {
    await stopDatabase();
});

/** A syntactically fine envelope of the right size for a 2048-bit key. */
function fakeEnvelope(bytes = 256) {
    return Buffer.alloc(bytes, 7).toString("base64");
}

/** Fill in the fields every share needs, so each test only names what matters. */
function shareFields(overrides = {}) {
    return {
        fileId: new mongoose.Types.ObjectId(),
        ownerId: new mongoose.Types.ObjectId(),
        recipientId: new mongoose.Types.ObjectId(),
        sfs3Key: fakeEnvelope(),
        recipientKeyFingerprint: "A1B2 C3D4 E5F6 7890 A1B2 C3D4 E5F6 7890",
        ...overrides
    };
}

// ---------------------------------------------------------------------------
// 1. The Share model
// ---------------------------------------------------------------------------

test("a new share is active, with no revoke date", async () => {
    const share = await Share.create(shareFields());

    assert.equal(share.status, "active");
    assert.equal(share.revokedAt, null);
    assert.ok(share.createdAt instanceof Date);
    assert.ok(share.updatedAt instanceof Date);
    assert.equal(Share.STATUSES.includes("revoked"), true);
});

test("a share needs a file, an owner, a recipient and an envelope", async () => {
    const required = ["fileId", "ownerId", "recipientId", "sfs3Key"];

    for (const field of required) {
        const fields = shareFields();
        delete fields[field];

        await assert.rejects(
            () => Share.create(fields),
            new RegExp(field),
            `${field} must be required`
        );
    }
});

test("the status must be active or revoked", async () => {
    await assert.rejects(
        () => Share.create(shareFields({ status: "pending" })),
        /status/
    );
});

test("one file cannot be shared twice with the same active recipient", async () => {
    const fields = shareFields();

    const first = await Share.create(fields);
    assert.equal(first.status, "active");

    await assert.rejects(
        () => Share.create(shareFields({ ...fields })),
        (error) => error.code === 11000,
        "a duplicate active share must be stopped by the unique index"
    );
});

test("the same file may be shared again after a revoke", async () => {
    const fields = shareFields();
    const first = await Share.create(fields);

    first.status = "revoked";
    first.revokedAt = new Date();
    await first.save();

    // The partial unique index only covers active rows, so this is allowed.
    const second = await Share.create(shareFields({ ...fields }));

    assert.equal(second.status, "active");
    assert.notEqual(second._id.toString(), first._id.toString());
});

test("different recipients may both have the same file", async () => {
    const fileId = new mongoose.Types.ObjectId();

    const a = await Share.create(shareFields({ fileId }));
    const b = await Share.create(shareFields({ fileId }));

    assert.equal(a.status, "active");
    assert.equal(b.status, "active");
});

test("the owner's shape never contains the key envelope", async () => {
    const share = await Share.create(shareFields());

    const ownerView = share.toOwnerJSON();

    assert.equal(ownerView.shareId, share._id.toString());
    assert.equal(ownerView.fileId, share.fileId.toString());
    assert.equal(ownerView.status, "active");
    assert.equal(ownerView.recipientKeyFingerprint, share.recipientKeyFingerprint);
    assert.equal(ownerView.sfs3Key, undefined);
    assert.equal(JSON.stringify(ownerView).includes(share.sfs3Key), false);
});

test("the recipient's shape carries the envelope and the file metadata", async () => {
    const share = await Share.create(shareFields());

    const file = {
        toPublicJSON: () => ({ fileId: "file-1", originalName: "report.pdf" })
    };
    const recipientView = share.toRecipientJSON(file);

    assert.equal(recipientView.shareId, share._id.toString());
    assert.equal(recipientView.sfs3Key, share.sfs3Key);
    assert.deepEqual(recipientView.file, {
        fileId: "file-1",
        originalName: "report.pdf"
    });
});

// ---------------------------------------------------------------------------
// 2. The validation utility
// ---------------------------------------------------------------------------

test("the lookup email is trimmed and lower-cased", () => {
    const result = validateLookupEmail("  Alice@Example.COM ");

    assert.equal(result.ok, true);
    assert.equal(result.values.email, "alice@example.com");
});

test("an invalid lookup email is rejected before any query", () => {
    const badValues = [
        undefined,
        null,
        42,
        "",
        "   ",
        "alice", // no domain
        "alice@example", // no dot
        "alice @example.com", // whitespace inside
        "a".repeat(250) + "@example.com" // too long
    ];

    for (const value of badValues) {
        const result = validateLookupEmail(value);

        assert.equal(result.ok, false, `should reject: ${String(value).slice(0, 20)}`);
        assert.ok(result.message);
    }
});

test("an SFS3 payload is 81 bytes by design", () => {
    // magic(4) + version(1) + fileId(12) + encryptedSha256(32) + key(32)
    assert.equal(SFS3_PAYLOAD_BYTES, 81);
    assert.equal(SFS3_PAYLOAD_BYTES, 4 + 1 + 12 + 32 + 32);
    assert.equal(MAX_ACTIVE_SHARES_PER_FILE > 0, true);
});

test("an envelope of exactly the recipient's modulus length is accepted", () => {
    const { publicKey } = makeKeyPair(2048);

    const result = validateSfs3Envelope(fakeEnvelope(256), publicKey);

    assert.equal(result.ok, true);
    assert.equal(result.values.modulusBits, 2048);
    assert.equal(
        Buffer.from(result.values.sfs3Key, "base64").length,
        256
    );
});

test("an RSA-4096 recipient needs a longer envelope", () => {
    const { publicKey } = makeKeyPair(4096);

    assert.equal(validateSfs3Envelope(fakeEnvelope(512), publicKey).ok, true);
    assert.equal(validateSfs3Envelope(fakeEnvelope(256), publicKey).ok, false);
});

test("a wrongly sized, badly encoded or missing envelope is rejected", () => {
    const { publicKey } = makeKeyPair(2048);

    const badValues = [
        undefined,
        null,
        "",
        "   ",
        "not base64 !!!",
        "AAAA", // valid base64, far too short
        fakeEnvelope(128), // wrapped for a 1024-bit key
        fakeEnvelope(512), // wrapped for a 4096-bit key
        "A".repeat(2100) // over the character cap
    ];

    for (const value of badValues) {
        const result = validateSfs3Envelope(value, publicKey);

        assert.equal(result.ok, false, `should reject: ${String(value).slice(0, 20)}`);
        assert.ok(result.message);
    }

    // The same envelope is refused when the recipient has no usable key.
    assert.equal(validateSfs3Envelope(fakeEnvelope(256), null).ok, false);
});

test("object ids are checked strictly", () => {
    assert.equal(isValidObjectId(new mongoose.Types.ObjectId().toString()), true);
    assert.equal(isValidObjectId("507f1f77bcf86cd799439011"), true);
    assert.equal(isValidObjectId("507f1f77bcf86cd79943901"), false); // 23 chars
    assert.equal(isValidObjectId("not-an-object-id"), false);
    assert.equal(isValidObjectId(12345), false);
});

// ---------------------------------------------------------------------------
// 3. The lookup endpoint
// ---------------------------------------------------------------------------

test("an exact email returns only public key material", async () => {
    const alice = await registerUser(app);
    const aliceKeys = await registerKeys(alice.agent);
    const bob = await registerUser(app);

    // The address is sent in a different case on purpose: matching is
    // case-insensitive because the stored value is lower-cased.
    const response = await bob.agent
        .get("/api/users/lookup")
        .query({ email: alice.body.email.toUpperCase() });

    assert.equal(response.status, 200);

    const user = response.body.user;
    assert.equal(user.email, alice.body.email);
    assert.equal(user.name, alice.body.name);
    assert.equal(user.publicKey, aliceKeys.publicKey);
    assert.equal(user.modulusBits, 2048);
    assert.match(user.fingerprint, /^([0-9A-F]{4} ){7}[0-9A-F]{4}$/);

    // No private material, no session data, and nothing cacheable.
    assert.equal(user.encryptedPrivateKey, undefined);
    assert.equal(user.password, undefined);
    assert.equal(JSON.stringify(response.body).includes(aliceKeys.blob), false);
    assert.match(response.headers["cache-control"], /no-store/);
});

test("an unknown account and an account without a key pair give the same 404", async () => {
    const noKeys = await registerUser(app); // registered, never created a pair
    const viewer = await registerUser(app);

    const unknown = await viewer.agent
        .get("/api/users/lookup")
        .query({ email: "definitely-not-registered@example.com" });
    const withoutKey = await viewer.agent
        .get("/api/users/lookup")
        .query({ email: noKeys.body.email });

    assert.equal(unknown.status, 404);
    assert.equal(withoutKey.status, 404);
    // Identical response, so it cannot be used to probe registration status.
    assert.deepEqual(unknown.body, withoutKey.body);
    assert.match(unknown.body.message, /no account with an encryption key/i);
});

test("a partial address is not a lookup", async () => {
    const alice = await registerUser(app);
    await registerKeys(alice.agent);
    const viewer = await registerUser(app);

    const localPart = alice.body.email.split("@")[0];

    const response = await viewer.agent
        .get("/api/users/lookup")
        .query({ email: localPart });

    assert.equal(response.status, 400);
    assert.match(response.body.message, /valid email/i);
});

test("a malformed or missing email is a 400", async () => {
    const viewer = await registerUser(app);

    const missing = await viewer.agent.get("/api/users/lookup");
    assert.equal(missing.status, 400);

    const malformed = await viewer.agent
        .get("/api/users/lookup")
        .query({ email: "not-an-email" });
    assert.equal(malformed.status, 400);
});

test("one user cannot look up private keys through another user's account", async () => {
    const alice = await registerUser(app);
    const aliceKeys = await registerKeys(alice.agent);
    const bob = await registerUser(app);

    const response = await bob.agent
        .get("/api/users/lookup")
        .query({ email: alice.body.email });

    assert.equal(response.status, 200);
    assert.equal(JSON.stringify(response.body).includes(aliceKeys.blob), false);
    assert.equal(
        JSON.stringify(response.body).includes("encryptedPrivateKey"),
        false
    );

    // The dedicated private-key endpoint is still self-only.
    const privateKey = await bob.agent.get("/api/keys/me/private-key");
    assert.equal(privateKey.status, 404);
});

test("the lookup endpoint requires a session", async () => {
    const anonymous = request(app);

    const response = await anonymous
        .get("/api/users/lookup")
        .query({ email: "someone@example.com" });

    assert.equal(response.status, 401);
});

// Keep this last: it spends the whole lookup allowance for this test file.
test("repeated lookups are rate limited", async () => {
    const viewer = await registerUser(app);

    let limited = null;

    for (let attempt = 0; attempt < 40 && !limited; attempt += 1) {
        const response = await viewer.agent
            .get("/api/users/lookup")
            .query({ email: `guess${attempt}@example.com` });

        if (response.status === 429) {
            limited = response;
        }
    }

    assert.ok(limited, "the lookup endpoint must eventually answer 429");
    assert.match(limited.body.message, /too many recipient lookups/i);
});

// ---------------------------------------------------------------------------
// 4. Creating a share (POST /api/shares)
// ---------------------------------------------------------------------------

/**
 * A real SFS3 envelope: 81 byte payload, RSA-OAEP-SHA256 encrypted for the
 * recipient. Only the recipient's private key can open it, exactly like the
 * browser's sfs3Share.js.
 */
function makeSfs3Envelope(publicKeyBase64, fileId, options = {}) {
    const payload = Buffer.alloc(SFS3_PAYLOAD_BYTES);

    payload.write("SFS3", 0, "ascii");
    payload[4] = 1;
    Buffer.from(fileId, "hex").copy(payload, 5); // 12 bytes
    (options.sha256 || crypto.randomBytes(32)).copy(payload, 17);
    (options.aesKey || crypto.randomBytes(32)).copy(payload, 49);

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

/**
 * Part 2 needs several accounts, but registration is deliberately limited to
 * 20 per hour per IP (see middleware/rateLimit.js). The accounts are therefore
 * created once with real requests and reused below. Every test uploads its own
 * file, so the accounts are the only shared state.
 *
 * The last account is left without a key pair, for the "no public key" 404.
 */
const ACCOUNT_COUNT = 6;
let pooledAccounts = null;

async function accounts() {
    if (pooledAccounts) {
        return pooledAccounts;
    }

    pooledAccounts = [];

    for (let index = 0; index < ACCOUNT_COUNT; index += 1) {
        const account = await registerUser(app);
        const keys =
            index === ACCOUNT_COUNT - 1 ? null : await registerKeys(account.agent);

        pooledAccounts.push({
            id: account.response.body.user.id,
            name: account.body.name,
            email: account.body.email,
            agent: account.agent,
            publicKey: keys ? keys.publicKey : null
        });
    }

    return pooledAccounts;
}

/** One pooled account. */
async function account(index) {
    return (await accounts())[index];
}

/** An owner with one freshly uploaded SFS2 file (wrapped for their own key). */
async function shareableOwner(ownerIndex = 0, fileName = "shared-report.pdf") {
    const owner = await account(ownerIndex);

    const plain = Buffer.from("top secret contents");
    const bytes = makeSfs2(plain, {
        fileName,
        mimeType: "application/pdf",
        publicKey: owner.publicKey
    });

    const upload = await uploadEncrypted(owner.agent, bytes, {
        originalName: fileName,
        originalSize: plain.length,
        mimeType: "application/pdf"
    });

    assert.equal(upload.status, 201, JSON.stringify(upload.body));

    return { ...owner, file: upload.body.file, bytes };
}

/** Collect a binary response body, so a download can be compared byte for byte. */
function binaryParser(res, callback) {
    const chunks = [];

    res.on("data", (chunk) => chunks.push(chunk));
    res.on("end", () => callback(null, Buffer.concat(chunks)));
}

/** An owner with one uploaded SFS1 (password) file - not shareable. */
async function sfs1Owner(ownerIndex = 1) {
    const owner = await account(ownerIndex);

    const plain = Buffer.from("old password protected file");
    const bytes = makeSfs(plain, "old-notes.txt");

    const upload = await uploadEncrypted(owner.agent, bytes, {
        originalName: "old-notes.txt",
        originalSize: plain.length,
        mimeType: "text/plain"
    });

    assert.equal(upload.status, 201, JSON.stringify(upload.body));

    return { ...owner, file: upload.body.file };
}

test("the owner can share an SFS2 file with another account", async () => {
    const owner = await shareableOwner();
    const recipient = await account(2);
    const sfs3Key = makeSfs3Envelope(recipient.publicKey, owner.file.fileId);

    const response = await owner.agent.post("/api/shares").send({
        fileId: owner.file.fileId,
        recipientId: recipient.id,
        sfs3Key
    });

    assert.equal(response.status, 201, JSON.stringify(response.body));
    assert.equal(response.body.message, "File shared successfully.");

    const share = response.body.share;
    assert.equal(share.fileId, owner.file.fileId);
    assert.equal(share.status, "active");
    assert.equal(share.revokedAt, null);
    assert.deepEqual(share.recipient, {
        id: recipient.id,
        name: recipient.name,
        email: recipient.email
    });
    assert.match(share.recipientKeyFingerprint, /^([0-9A-F]{4} ){7}[0-9A-F]{4}$/);

    // The owner made the envelope; it is only useful to the recipient.
    assert.equal(share.sfs3Key, undefined);
    assert.equal(JSON.stringify(response.body).includes(sfs3Key), false);

    const stored = await Share.findOne({ fileId: owner.file.fileId });
    assert.equal(stored.ownerId.toString(), owner.id);
    assert.equal(stored.recipientId.toString(), recipient.id);
    assert.equal(stored.sfs3Key, sfs3Key);
    assert.equal(stored.status, "active");
});

test("creating a share requires a session", async () => {
    const before = await Share.countDocuments({});

    const response = await request(app).post("/api/shares").send({
        fileId: new mongoose.Types.ObjectId().toString(),
        recipientId: new mongoose.Types.ObjectId().toString(),
        sfs3Key: fakeEnvelope()
    });

    assert.equal(response.status, 401);
    assert.equal(await Share.countDocuments({}), before);
});

test("a file can only be shared by its owner", async () => {
    const victim = await shareableOwner();
    const attacker = await account(1);
    const accomplice = await account(2);

    const response = await attacker.agent.post("/api/shares").send({
        fileId: victim.file.fileId,
        recipientId: accomplice.id,
        sfs3Key: makeSfs3Envelope(accomplice.publicKey, victim.file.fileId)
    });

    // Someone else's file is reported exactly like a file that never existed.
    assert.equal(response.status, 404);
    assert.equal(response.body.message, "File not found.");
    assert.equal(await Share.countDocuments({ fileId: victim.file.fileId }), 0);

    // A body-supplied ownerId is ignored entirely.
    const forged = await attacker.agent.post("/api/shares").send({
        fileId: victim.file.fileId,
        recipientId: accomplice.id,
        sfs3Key: makeSfs3Envelope(accomplice.publicKey, victim.file.fileId),
        ownerId: victim.id
    });

    assert.equal(forged.status, 404);
    assert.equal(await Share.countDocuments({ fileId: victim.file.fileId }), 0);
});

test("a malformed recipient or file id is a 400", async () => {
    const owner = await shareableOwner();

    const badRecipient = await owner.agent.post("/api/shares").send({
        fileId: owner.file.fileId,
        recipientId: "not-an-object-id",
        sfs3Key: fakeEnvelope()
    });

    assert.equal(badRecipient.status, 400);
    assert.match(badRecipient.body.message, /invalid recipient id/i);

    const badFile = await owner.agent.post("/api/shares").send({
        fileId: "12345",
        recipientId: new mongoose.Types.ObjectId().toString(),
        sfs3Key: fakeEnvelope()
    });

    assert.equal(badFile.status, 400);
    assert.match(badFile.body.message, /invalid file id/i);
});

test("an unknown recipient, or one without a key pair, is a 404", async () => {
    const owner = await shareableOwner();
    const keyless = await account(ACCOUNT_COUNT - 1);

    const unknown = await owner.agent.post("/api/shares").send({
        fileId: owner.file.fileId,
        recipientId: new mongoose.Types.ObjectId().toString(),
        sfs3Key: fakeEnvelope()
    });

    assert.equal(unknown.status, 404);
    assert.match(unknown.body.message, /no account with an encryption key/i);

    const withoutKey = await owner.agent.post("/api/shares").send({
        fileId: owner.file.fileId,
        recipientId: keyless.id,
        sfs3Key: fakeEnvelope()
    });

    // Identical response: it cannot be used to probe registration status.
    assert.equal(withoutKey.status, 404);
    assert.deepEqual(withoutKey.body, unknown.body);
});

test("a file cannot be shared with its own owner", async () => {
    const owner = await shareableOwner();

    const response = await owner.agent.post("/api/shares").send({
        fileId: owner.file.fileId,
        recipientId: owner.id,
        sfs3Key: makeSfs3Envelope(owner.publicKey, owner.file.fileId)
    });

    assert.equal(response.status, 400);
    assert.match(response.body.message, /with yourself/i);
    assert.equal(await Share.countDocuments({ fileId: owner.file.fileId }), 0);
});

test("the envelope must be base64 and exactly the recipient's modulus", async () => {
    const owner = await shareableOwner();
    const recipient = await account(2);

    const badValues = [
        undefined,
        "",
        "not base64 !!!",
        "AAAA", // valid base64, far too short
        fakeEnvelope(128), // wrapped for a 1024-bit key
        fakeEnvelope(512), // wrapped for a 4096-bit key
        "A".repeat(2100) // over the character cap
    ];

    for (const sfs3Key of badValues) {
        const body = { fileId: owner.file.fileId, recipientId: recipient.id };

        if (sfs3Key !== undefined) {
            body.sfs3Key = sfs3Key;
        }

        const response = await owner.agent.post("/api/shares").send(body);

        assert.equal(
            response.status,
            400,
            `should reject: ${String(sfs3Key).slice(0, 16)}`
        );
    }

    // A request that carries a secret is refused instead of quietly ignored.
    const withSecret = await owner.agent.post("/api/shares").send({
        fileId: owner.file.fileId,
        recipientId: recipient.id,
        sfs3Key: fakeEnvelope(),
        privateKey: "should-never-be-sent"
    });

    assert.equal(withSecret.status, 400);
    assert.match(withSecret.body.message, /must not contain/i);
    assert.equal(await Share.countDocuments({ fileId: owner.file.fileId }), 0);
});

test("the envelope length follows the recipient's key size", async () => {
    const owner = await shareableOwner();

    // The only account created outside the pool: this test needs a 4096-bit key.
    const strong = await registerUser(app);
    const strongKeys = await registerKeys(strong.agent, { modulusLength: 4096 });

    const tooShort = await owner.agent.post("/api/shares").send({
        fileId: owner.file.fileId,
        recipientId: strong.response.body.user.id,
        sfs3Key: fakeEnvelope(256) // wrapped for a 2048-bit key
    });

    assert.equal(tooShort.status, 400);
    assert.match(tooShort.body.message, /512 bytes/i);

    const correct = await owner.agent.post("/api/shares").send({
        fileId: owner.file.fileId,
        recipientId: strong.response.body.user.id,
        sfs3Key: makeSfs3Envelope(strongKeys.publicKey, owner.file.fileId)
    });

    assert.equal(correct.status, 201, JSON.stringify(correct.body));
});

test("an SFS1 password file cannot be shared", async () => {
    const owner = await sfs1Owner();
    const recipient = await account(3);

    const response = await owner.agent.post("/api/shares").send({
        fileId: owner.file.fileId,
        recipientId: recipient.id,
        sfs3Key: makeSfs3Envelope(recipient.publicKey, owner.file.fileId)
    });

    assert.equal(response.status, 409);
    assert.match(response.body.message, /SFS2/i);
    assert.equal(await Share.countDocuments({ fileId: owner.file.fileId }), 0);
});

test("sharing the same file with the same account twice is a 409", async () => {
    const owner = await shareableOwner();
    const recipient = await account(3);
    const body = {
        fileId: owner.file.fileId,
        recipientId: recipient.id,
        sfs3Key: makeSfs3Envelope(recipient.publicKey, owner.file.fileId)
    };

    assert.equal((await owner.agent.post("/api/shares").send(body)).status, 201);

    const duplicate = await owner.agent.post("/api/shares").send(body);

    assert.equal(duplicate.status, 409);
    // Not the generic "value already in use" message from the error handler.
    assert.match(duplicate.body.message, /already shared with that account/i);
    assert.equal(
        await Share.countDocuments({ fileId: owner.file.fileId, status: "active" }),
        1
    );
});

test("a file stops at 25 active shares", async () => {
    const owner = await shareableOwner();
    const first = await account(2);
    const second = await account(3);

    // 24 placeholder rows, so the test only needs two real RSA key pairs.
    await Share.create(
        Array.from({ length: MAX_ACTIVE_SHARES_PER_FILE - 1 }, () =>
            shareFields({
                fileId: new mongoose.Types.ObjectId(owner.file.fileId),
                ownerId: new mongoose.Types.ObjectId(owner.id)
            })
        )
    );

    const allowed = await owner.agent.post("/api/shares").send({
        fileId: owner.file.fileId,
        recipientId: first.id,
        sfs3Key: makeSfs3Envelope(first.publicKey, owner.file.fileId)
    });

    assert.equal(allowed.status, 201, JSON.stringify(allowed.body));

    const blocked = await owner.agent.post("/api/shares").send({
        fileId: owner.file.fileId,
        recipientId: second.id,
        sfs3Key: makeSfs3Envelope(second.publicKey, owner.file.fileId)
    });

    assert.equal(blocked.status, 409);
    assert.match(blocked.body.message, /maximum of 25/i);
    assert.equal(
        await Share.countDocuments({ fileId: owner.file.fileId, status: "active" }),
        MAX_ACTIVE_SHARES_PER_FILE
    );
});

test("a file can be shared again after the earlier share was revoked", async () => {
    const owner = await shareableOwner();
    const recipient = await account(2);
    const body = {
        fileId: owner.file.fileId,
        recipientId: recipient.id,
        sfs3Key: makeSfs3Envelope(recipient.publicKey, owner.file.fileId)
    };

    const first = await owner.agent.post("/api/shares").send(body);
    assert.equal(first.status, 201);

    // The revoke endpoint is Part 3; the stored row is all that matters here.
    await Share.updateOne(
        { _id: first.body.share.shareId },
        { $set: { status: "revoked", revokedAt: new Date() } }
    );

    const second = await owner.agent.post("/api/shares").send(body);

    assert.equal(second.status, 201, JSON.stringify(second.body));
    assert.notEqual(second.body.share.shareId, first.body.share.shareId);
    assert.equal(
        await Share.countDocuments({ fileId: owner.file.fileId, status: "active" }),
        1
    );
});

// ---------------------------------------------------------------------------
// 5. Outgoing shares (GET /api/shares/outgoing)
// ---------------------------------------------------------------------------

test("outgoing shares list only the caller's shares, with file and recipient", async () => {
    const owner = await shareableOwner();
    const recipient = await account(2);
    const sfs3Key = makeSfs3Envelope(recipient.publicKey, owner.file.fileId);

    assert.equal(
        (
            await owner.agent.post("/api/shares").send({
                fileId: owner.file.fileId,
                recipientId: recipient.id,
                sfs3Key
            })
        ).status,
        201
    );

    const response = await owner.agent
        .get("/api/shares/outgoing")
        .query({ fileId: owner.file.fileId });

    assert.equal(response.status, 200, JSON.stringify(response.body));
    assert.equal(response.body.shares.length, 1);

    const row = response.body.shares[0];
    assert.equal(row.fileId, owner.file.fileId);
    assert.equal(row.status, "active");
    assert.equal(row.fileAvailable, true);
    assert.equal(row.file.fileId, owner.file.fileId);
    assert.equal(row.file.originalName, "shared-report.pdf");
    assert.deepEqual(row.recipient, {
        id: recipient.id,
        name: recipient.name,
        email: recipient.email
    });

    // Never the envelope, never private material.
    assert.equal(JSON.stringify(response.body).includes(sfs3Key), false);
    assert.equal(JSON.stringify(response.body).includes("sfs3Key"), false);
    assert.equal(JSON.stringify(response.body).includes("encryptedPrivateKey"), false);

    // The recipient's own outgoing list does not grow: they received the file,
    // they did not share it.
    const asRecipient = await recipient.agent.get("/api/shares/outgoing");
    assert.equal(asRecipient.status, 200);
    assert.equal(asRecipient.body.shares.length, 0);
});

test("outgoing shares survive a deleted file and a deleted account", async () => {
    const owner = await shareableOwner();
    const recipient = await account(3);

    assert.equal(
        (
            await owner.agent.post("/api/shares").send({
                fileId: owner.file.fileId,
                recipientId: recipient.id,
                sfs3Key: makeSfs3Envelope(recipient.publicKey, owner.file.fileId)
            })
        ).status,
        201
    );

    // The file record disappears (deleted by its owner).
    await File.deleteOne({ _id: owner.file.fileId });

    const afterFileDelete = await owner.agent
        .get("/api/shares/outgoing")
        .query({ fileId: owner.file.fileId });

    assert.equal(afterFileDelete.status, 200, JSON.stringify(afterFileDelete.body));
    assert.equal(afterFileDelete.body.shares.length, 1);
    assert.equal(afterFileDelete.body.shares[0].fileAvailable, false);
    assert.equal(afterFileDelete.body.shares[0].file, null);
    // The id is still readable, so the owner can tell which file it was.
    assert.equal(afterFileDelete.body.shares[0].fileId, owner.file.fileId);

    // The recipient account disappears too.
    await User.deleteOne({ _id: recipient.id });

    const afterUserDelete = await owner.agent
        .get("/api/shares/outgoing")
        .query({ fileId: owner.file.fileId });

    assert.equal(afterUserDelete.status, 200, JSON.stringify(afterUserDelete.body));
    assert.equal(afterUserDelete.body.shares.length, 1);
    assert.equal(afterUserDelete.body.shares[0].recipient, null);
    assert.equal(afterUserDelete.body.shares[0].status, "active");
});

test("outgoing shares require a session and a valid file filter", async () => {
    const anonymous = await request(app).get("/api/shares/outgoing");
    assert.equal(anonymous.status, 401);

    const owner = await shareableOwner();

    const badFilter = await owner.agent
        .get("/api/shares/outgoing")
        .query({ fileId: "not-an-id" });

    assert.equal(badFilter.status, 400);
    assert.match(badFilter.body.message, /invalid file id/i);
});

// ---------------------------------------------------------------------------
// 3. Incoming shares, shared download and revoke (Phase 6, Part 3)
// ---------------------------------------------------------------------------

/** Share `file` with `recipient` and return the created share id. */
async function shareWith(owner, recipient) {
    const response = await owner.agent.post("/api/shares").send({
        fileId: owner.file.fileId,
        recipientId: recipient.id,
        sfs3Key: makeSfs3Envelope(recipient.publicKey, owner.file.fileId)
    });

    assert.equal(response.status, 201, JSON.stringify(response.body));

    return response.body.share.shareId;
}

test("incoming shares list only the caller's rows and never the envelope", async () => {
    const owner = await shareableOwner();
    const recipient = await account(2);

    const before = await recipient.agent.get("/api/shares/received");
    assert.equal(before.status, 200, JSON.stringify(before.body));
    const baseline = before.body.pagination.total;

    const shareId = await shareWith(owner, recipient);

    // limit=1 proves the pagination counters, and that the list is pageable.
    const response = await recipient.agent
        .get("/api/shares/received")
        .query({ limit: 1 });

    assert.equal(response.status, 200, JSON.stringify(response.body));
    assert.equal(response.body.shares.length, 1);
    assert.equal(response.body.pagination.limit, 1);
    assert.equal(response.body.pagination.total, baseline + 1);

    const row = response.body.shares[0];
    assert.equal(row.shareId, shareId);
    assert.equal(row.fileId, owner.file.fileId);
    assert.equal(row.status, "active");
    assert.equal(row.fileAvailable, true);
    assert.equal(row.file.originalName, "shared-report.pdf");
    assert.deepEqual(row.sender, {
        id: owner.id,
        name: owner.name,
        email: owner.email
    });

    // The envelope is only ever sent for one share, never in a list.
    assert.equal(JSON.stringify(response.body).includes("sfs3Key"), false);
    assert.equal(JSON.stringify(response.body).includes("encryptedPrivateKey"), false);

    // The owner did not receive this file, so it is not in their incoming list.
    const asOwner = await owner.agent.get("/api/shares/received");
    assert.equal(asOwner.status, 200);
    assert.equal(
        asOwner.body.shares.some((share) => share.shareId === shareId),
        false
    );
});

test("an unrelated account never sees another user's incoming shares", async () => {
    const owner = await shareableOwner();
    const recipient = await account(2);
    const outsider = await account(4);

    const shareId = await shareWith(owner, recipient);

    const before = await outsider.agent.get("/api/shares/received");
    assert.equal(before.status, 200);

    const ids = before.body.shares.map((share) => share.shareId);
    assert.equal(ids.includes(shareId), false);
});

test("the share detail gives the envelope to the recipient only", async () => {
    const owner = await shareableOwner();
    const recipient = await account(2);
    const outsider = await account(4);

    const sfs3Key = makeSfs3Envelope(recipient.publicKey, owner.file.fileId);
    const created = await owner.agent.post("/api/shares").send({
        fileId: owner.file.fileId,
        recipientId: recipient.id,
        sfs3Key
    });
    assert.equal(created.status, 201, JSON.stringify(created.body));
    const shareId = created.body.share.shareId;

    const mine = await recipient.agent.get(`/api/shares/${shareId}`);

    assert.equal(mine.status, 200, JSON.stringify(mine.body));
    assert.equal(mine.body.share.shareId, shareId);
    assert.equal(mine.body.share.sfs3Key, sfs3Key);
    assert.equal(mine.body.share.fileAvailable, true);
    assert.equal(mine.body.share.sender.id, owner.id);

    // The sender and every other account get the same answer as for a share
    // that does not exist.
    const asOwner = await owner.agent.get(`/api/shares/${shareId}`);
    const asOutsider = await outsider.agent.get(`/api/shares/${shareId}`);

    assert.equal(asOwner.status, 404);
    assert.equal(asOutsider.status, 404);
    assert.equal(asOwner.body.message, asOutsider.body.message);
    assert.equal(mine.body.share.sfs3Key === undefined, false);

    const badId = await recipient.agent.get("/api/shares/not-an-id");
    assert.equal(badId.status, 400);
});

test("the recipient downloads the exact stored ciphertext after the integrity check", async () => {
    const owner = await shareableOwner();
    const recipient = await account(2);
    const shareId = await shareWith(owner, recipient);

    const downloadsBefore = await Activity.countDocuments({
        userId: recipient.id,
        type: "download"
    });

    const response = await recipient.agent
        .get(`/api/shares/${shareId}/download`)
        .buffer(true)
        .parse(binaryParser);

    assert.equal(response.status, 200, JSON.stringify(response.body));
    assert.ok(Buffer.isBuffer(response.body));
    // Exactly the bytes the owner uploaded: a share does not re-encrypt.
    assert.deepEqual(response.body, owner.bytes);

    assert.equal(response.headers["x-content-sha256"], owner.file.encryptedSha256);
    assert.equal(response.headers["x-integrity-status"], "verified");

    // Recorded once, for the recipient, only after the check passed.
    const downloadsAfter = await Activity.countDocuments({
        userId: recipient.id,
        type: "download"
    });
    assert.equal(downloadsAfter, downloadsBefore + 1);

    const row = await Activity.findOne({
        userId: recipient.id,
        type: "download"
    }).sort({ createdAt: -1, _id: -1 });
    assert.equal(row.fileName, "shared-report.pdf");
});

test("neither the owner nor a third account can download a shared file", async () => {
    const owner = await shareableOwner();
    const recipient = await account(2);
    const outsider = await account(4);
    const shareId = await shareWith(owner, recipient);

    const asOwner = await owner.agent.get(`/api/shares/${shareId}/download`);
    const asOutsider = await outsider.agent.get(`/api/shares/${shareId}/download`);

    assert.equal(asOwner.status, 404);
    assert.equal(asOutsider.status, 404);
    assert.equal(asOwner.body.message, asOutsider.body.message);
});

test("only the owner can revoke a share, and revoking twice is harmless", async () => {
    const owner = await shareableOwner();
    const recipient = await account(2);
    const shareId = await shareWith(owner, recipient);

    const byRecipient = await recipient.agent.delete(`/api/shares/${shareId}`);
    assert.equal(byRecipient.status, 404);

    const byOutsider = await (await account(4)).agent.delete(
        `/api/shares/${shareId}`
    );
    assert.equal(byOutsider.status, 404);

    const revokesBefore = await Activity.countDocuments({
        userId: owner.id,
        type: "revoke"
    });

    const response = await owner.agent.delete(`/api/shares/${shareId}`);

    assert.equal(response.status, 200, JSON.stringify(response.body));
    assert.equal(response.body.message, "Share revoked.");
    assert.ok(response.body.revokedAt);

    // The row is kept for the owner's audit trail.
    const stored = await Share.findById(shareId);
    assert.ok(stored);
    assert.equal(stored.status, "revoked");
    assert.ok(stored.revokedAt instanceof Date);

    assert.equal(
        await Activity.countDocuments({ userId: owner.id, type: "revoke" }),
        revokesBefore + 1
    );

    // Repeating the request changes nothing and logs nothing new.
    const again = await owner.agent.delete(`/api/shares/${shareId}`);
    assert.equal(again.status, 200);
    assert.equal(
        await Activity.countDocuments({ userId: owner.id, type: "revoke" }),
        revokesBefore + 1
    );
});

test("a revoked share leaves the incoming list and stops downloading", async () => {
    const owner = await shareableOwner();
    const recipient = await account(2);
    const shareId = await shareWith(owner, recipient);

    assert.equal((await recipient.agent.get(`/api/shares/${shareId}`)).status, 200);
    assert.equal((await owner.agent.delete(`/api/shares/${shareId}`)).status, 200);

    const list = await recipient.agent.get("/api/shares/received");
    assert.equal(list.status, 200);
    assert.equal(
        list.body.shares.some((share) => share.shareId === shareId),
        false
    );

    assert.equal((await recipient.agent.get(`/api/shares/${shareId}`)).status, 404);

    const download = await recipient.agent.get(`/api/shares/${shareId}/download`);
    assert.equal(download.status, 404);
});

test("a stored file that fails SHA-256 is never sent and logs no activity", async () => {
    const owner = await shareableOwner();
    const recipient = await account(2);
    const shareId = await shareWith(owner, recipient);

    const record = await File.findById(owner.file.fileId);
    // Same length, different bytes: only the hash can tell the difference.
    fs.writeFileSync(
        path.join(storageDir, record.storedName),
        Buffer.alloc(owner.bytes.length, 0)
    );

    const downloadsBefore = await Activity.countDocuments({ userId: recipient.id });

    const response = await recipient.agent
        .get(`/api/shares/${shareId}/download`)
        .buffer(true)
        .parse(binaryParser);

    // The custom parser keeps the JSON error body as bytes, so read it back.
    const errorBody = JSON.parse(response.body.toString("utf8"));
    assert.equal(response.status, 500, errorBody.message);
    assert.match(errorBody.message, /integrity/i);
    // No integrity headers, so no client can mistake it for a good download.
    assert.equal(response.headers["x-content-sha256"], undefined);
    assert.equal(response.headers["x-integrity-status"], undefined);

    assert.equal(await Activity.countDocuments({ userId: recipient.id }), downloadsBefore);
});

test("a file can be shared with the same account again after a revoke", async () => {
    const owner = await shareableOwner();
    const recipient = await account(2);

    const firstId = await shareWith(owner, recipient);
    assert.equal((await owner.agent.delete(`/api/shares/${firstId}`)).status, 200);

    const second = await owner.agent.post("/api/shares").send({
        fileId: owner.file.fileId,
        recipientId: recipient.id,
        sfs3Key: makeSfs3Envelope(recipient.publicKey, owner.file.fileId)
    });

    assert.equal(second.status, 201, JSON.stringify(second.body));
    assert.notEqual(second.body.share.shareId, firstId);
    assert.equal(second.body.share.status, "active");

    const download = await recipient.agent
        .get(`/api/shares/${second.body.share.shareId}/download`)
        .buffer(true)
        .parse(binaryParser);
    assert.equal(download.status, 200);
});

test("an incoming share whose file was deleted stays visible but unavailable", async () => {
    const owner = await shareableOwner();
    const recipient = await account(2);
    const shareId = await shareWith(owner, recipient);

    await File.deleteOne({ _id: owner.file.fileId });

    const list = await recipient.agent.get("/api/shares/received");
    assert.equal(list.status, 200, JSON.stringify(list.body));

    const row = list.body.shares.find((share) => share.shareId === shareId);
    assert.ok(row);
    assert.equal(row.fileAvailable, false);
    assert.equal(row.file, null);
    // The id is still readable, so the recipient can tell what it was.
    assert.equal(row.fileId, owner.file.fileId);

    const download = await recipient.agent.get(`/api/shares/${shareId}/download`);
    assert.equal(download.status, 404);
});

test("deleting a file through the API revokes its active shares", async () => {
    const owner = await shareableOwner();
    const recipient = await account(2);
    const shareId = await shareWith(owner, recipient);

    const deleted = await owner.agent.delete(`/api/files/${owner.file.fileId}`);
    assert.equal(deleted.status, 200, JSON.stringify(deleted.body));

    const stored = await Share.findById(shareId);
    assert.equal(stored.status, "revoked");
    assert.ok(stored.revokedAt instanceof Date);

    const list = await recipient.agent.get("/api/shares/received");
    assert.equal(
        list.body.shares.some((share) => share.shareId === shareId),
        false
    );

    const download = await recipient.agent.get(`/api/shares/${shareId}/download`);
    assert.equal(download.status, 404);
});

test("a deleted sender leaves a null sender and the file still downloads", async () => {
    const owner = await shareableOwner(1, "from-deleted-account.pdf");
    const recipient = await account(2);
    const shareId = await shareWith(owner, recipient);

    await User.deleteOne({ _id: owner.id });

    const detail = await recipient.agent.get(`/api/shares/${shareId}`);
    assert.equal(detail.status, 200, JSON.stringify(detail.body));
    assert.equal(detail.body.share.sender, null);

    const list = await recipient.agent.get("/api/shares/received");
    const row = list.body.shares.find((share) => share.shareId === shareId);
    assert.ok(row);
    assert.equal(row.sender, null);

    const download = await recipient.agent
        .get(`/api/shares/${shareId}/download`)
        .buffer(true)
        .parse(binaryParser);
    assert.equal(download.status, 200);
    assert.deepEqual(download.body, owner.bytes);
});

test("all share routes require a session", async () => {
    const id = new mongoose.Types.ObjectId().toString();

    const responses = await Promise.all([
        request(app).get("/api/shares/received"),
        request(app).get("/api/shares/outgoing"),
        request(app).get(`/api/shares/${id}`),
        request(app).get(`/api/shares/${id}/download`),
        request(app).delete(`/api/shares/${id}`)
    ]);

    for (const response of responses) {
        assert.equal(response.status, 401);
    }
});
