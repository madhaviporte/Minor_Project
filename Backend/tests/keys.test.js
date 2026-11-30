const assert = require("node:assert/strict");
const crypto = require("node:crypto");
const test = require("node:test");

const {
    createApp,
    request,
    startTestDatabase,
    registerUser,
    registerKeys,
    makeKeyPair,
    makeKeyBlob,
    openKeyBlob
} = require("./helpers");

let stopDatabase;
let app;

test.before(async () => {
    stopDatabase = await startTestDatabase();
    app = createApp();
});

test.after(async () => {
    await stopDatabase();
});

/** base64 DER (SPKI) of a key of a different type or size, for negative tests. */
function exportSpkiBase64(pair) {
    return pair.publicKey.export({ format: "der", type: "spki" }).toString("base64");
}

/** Build a blob by hand, so a specific header field can be made invalid. */
function craftBlob({ magic = "SFSK1", version = 1, iterations = 310000 } = {}) {
    const bytes = Buffer.alloc(60);
    bytes.write(magic, 0, "ascii");
    bytes[5] = version;
    bytes.writeUInt32BE(iterations, 6);
    return bytes.toString("base64");
}

test("a new account has no key pair", async () => {
    const { agent } = await registerUser(app);

    const response = await agent.get("/api/keys/me");

    assert.equal(response.status, 200);
    assert.deepEqual(response.body, { keys: null });
});

test("the key pair is stored and reported without the private key", async () => {
    const { agent } = await registerUser(app);
    const pair = makeKeyPair();
    const blob = makeKeyBlob(pair.privateKey);

    const response = await agent.post("/api/keys").send({
        publicKey: pair.publicKey,
        encryptedPrivateKey: blob
    });

    assert.equal(response.status, 201);

    const keys = response.body.keys;
    assert.equal(keys.algorithm, "RSA-OAEP");
    assert.equal(keys.modulusBits, 2048);
    assert.equal(keys.publicKey, pair.publicKey);
    assert.ok(Date.parse(keys.keyCreatedAt));
    // A SHA-256 prefix, grouped in fours: "A1B2 C3D4 ..." (8 groups).
    assert.match(keys.fingerprint, /^([0-9A-F]{4} ){7}[0-9A-F]{4}$/);

    // The private key never appears in any response body.
    assert.equal(keys.encryptedPrivateKey, undefined);
    assert.equal(JSON.stringify(response.body).includes(blob), false);

    const status = await agent.get("/api/keys/me");
    assert.equal(status.status, 200);
    assert.equal(status.body.keys.publicKey, pair.publicKey);
    assert.equal(status.body.keys.fingerprint, keys.fingerprint);
});

test("the encrypted private key is returned only by its own endpoint", async () => {
    const { agent } = await registerUser(app);
    const { blob } = await registerKeys(agent);

    const response = await agent.get("/api/keys/me/private-key");

    assert.equal(response.status, 200);
    assert.equal(response.body.encryptedPrivateKey, blob);
    // The blob must never be cached on disk or by a proxy.
    assert.match(response.headers["cache-control"], /no-store/);

    // The normal key status endpoint stays public-key-only.
    const status = await agent.get("/api/keys/me");
    assert.equal(JSON.stringify(status.body).includes(blob), false);
});

test("the stored blob still decrypts to the same private key", async () => {
    const { agent } = await registerUser(app);
    const pair = makeKeyPair();
    const vaultPassword = "vault-password-123";
    const blob = makeKeyBlob(pair.privateKey, vaultPassword);

    await agent.post("/api/keys").send({
        publicKey: pair.publicKey,
        encryptedPrivateKey: blob
    });

    const download = await agent.get("/api/keys/me/private-key");
    const opened = openKeyBlob(download.body.encryptedPrivateKey, vaultPassword);

    assert.equal(opened.toString("base64"), pair.privateKey);

    // The server never had to see the vault password to store or return this.
    assert.equal(JSON.stringify(download.body).includes(vaultPassword), false);
});

test("a second key pair is refused and the first one is kept", async () => {
    const { agent } = await registerUser(app);
    const first = await registerKeys(agent);

    assert.equal(first.response.status, 201);

    const second = await registerKeys(agent);

    assert.equal(second.response.status, 409);
    assert.match(second.response.body.message, /already has an encryption key pair/i);

    const status = await agent.get("/api/keys/me");
    assert.equal(status.body.keys.publicKey, first.publicKey);
});

test("a public key that is not RSA is rejected", async () => {
    const { agent } = await registerUser(app);
    const ec = crypto.generateKeyPairSync("ec", { namedCurve: "P-256" });

    const response = await agent.post("/api/keys").send({
        publicKey: exportSpkiBase64(ec),
        encryptedPrivateKey: makeKeyBlob(makeKeyPair().privateKey)
    });

    assert.equal(response.status, 400);
    assert.match(response.body.message, /RSA key/i);

    const status = await agent.get("/api/keys/me");
    assert.deepEqual(status.body, { keys: null });
});

test("RSA keys smaller than 2048 bits are rejected", async () => {
    const { agent } = await registerUser(app);
    const weak = crypto.generateKeyPairSync("rsa", { modulusLength: 1024 });

    const response = await agent.post("/api/keys").send({
        publicKey: exportSpkiBase64(weak),
        encryptedPrivateKey: makeKeyBlob(makeKeyPair().privateKey)
    });

    assert.equal(response.status, 400);
    assert.match(response.body.message, /at least 2048 bits/i);
});

test("malformed public keys are rejected", async () => {
    const { agent } = await registerUser(app);
    const blob = makeKeyBlob(makeKeyPair().privateKey);

    const badValues = [
        "", // empty
        "   ", // whitespace only
        "not base64 !!!", // invalid characters
        "AAAA", // valid base64, but not a key
        "A".repeat(2100) // far too long
    ];

    for (const publicKey of badValues) {
        const response = await agent.post("/api/keys").send({
            publicKey,
            encryptedPrivateKey: blob
        });

        assert.equal(response.status, 400, `should reject: ${publicKey.slice(0, 20)}`);
        assert.ok(response.body.message);
    }

    // A completely missing public key is a 400 too.
    const missing = await agent.post("/api/keys").send({ encryptedPrivateKey: blob });
    assert.equal(missing.status, 400);
});

test("malformed encrypted private keys are rejected", async () => {
    const { agent } = await registerUser(app);
    const publicKey = makeKeyPair().publicKey;

    const badBlobs = [
        makeKeyBlob(makeKeyPair().privateKey).slice(0, 40), // truncated
        craftBlob({ magic: "SFSX1" }), // wrong magic
        craftBlob({ version: 9 }), // unsupported version
        craftBlob({ iterations: 1000 }), // too few iterations
        craftBlob({ iterations: 5000000 }), // too many iterations
        "hello world, definitely not a key blob"
    ];

    for (const encryptedPrivateKey of badBlobs) {
        const response = await agent.post("/api/keys").send({
            publicKey,
            encryptedPrivateKey
        });

        assert.equal(response.status, 400, "a malformed blob must be rejected");
        assert.ok(response.body.message);
    }

    const status = await agent.get("/api/keys/me");
    assert.deepEqual(status.body, { keys: null });
});

test("one account cannot see another account's keys", async () => {
    const alice = await registerUser(app);
    const bob = await registerUser(app);

    const aliceKeys = await registerKeys(alice.agent);
    assert.equal(aliceKeys.response.status, 201);

    const bobStatus = await bob.agent.get("/api/keys/me");
    assert.deepEqual(bobStatus.body, { keys: null });

    const bobPrivateKey = await bob.agent.get("/api/keys/me/private-key");
    assert.equal(bobPrivateKey.status, 404);
    assert.equal(
        JSON.stringify(bobPrivateKey.body).includes(aliceKeys.blob),
        false
    );

    // Bob can still create his own, unaffected by Alice's key pair.
    const bobKeys = await registerKeys(bob.agent);
    assert.equal(bobKeys.response.status, 201);
    assert.notEqual(bobKeys.publicKey, aliceKeys.publicKey);
});

test("every key route requires a session", async () => {
    const anonymous = request(app);

    const status = await anonymous.get("/api/keys/me");
    assert.equal(status.status, 401);

    const privateKey = await anonymous.get("/api/keys/me/private-key");
    assert.equal(privateKey.status, 401);

    const save = await anonymous
        .post("/api/keys")
        .send({ publicKey: makeKeyPair().publicKey, encryptedPrivateKey: "x" });
    assert.equal(save.status, 401);
});
