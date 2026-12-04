const assert = require("node:assert/strict");
const test = require("node:test");

const {
    createApp,
    request,
    startTestDatabase,
    registerUser,
    registerKeys
} = require("./helpers");

const User = require("../models/User");
const {
    createGoogleAuthService,
    googleAuth,
    RESULT_UNAVAILABLE,
    RESULT_INVALID
} = require("../services/googleAuth");

const CLIENT_ID = "test-client.apps.googleusercontent.com";

const GOOD_PAYLOAD = {
    sub: "google-user-1",
    email: "Asha@Example.com",
    email_verified: true,
    name: "Asha Patel",
    iss: "https://accounts.google.com",
    aud: CLIENT_ID
};

let stopDatabase;
let app;

/** A stand-in OAuth2Client: no network, full control over both phases. */
function makeClient(options = {}) {
    const {
        certs = {},
        certError = null,
        verifyError = null,
        payload = GOOD_PAYLOAD,
        hang = false
    } = options;

    const calls = { certs: 0, verify: 0 };

    return {
        calls,
        getFederatedSignonCertsAsync() {
            calls.certs += 1;

            if (hang) {
                return new Promise(() => {});
            }

            return certError ? Promise.reject(certError) : Promise.resolve({ certs });
        },
        verifyIdToken() {
            calls.verify += 1;

            return verifyError
                ? Promise.reject(verifyError)
                : Promise.resolve({ getPayload: () => payload });
        }
    };
}

function makeService(client, timeoutMs) {
    return createGoogleAuthService({ clientId: CLIENT_ID, client, timeoutMs });
}

// --- controller tests patch this, so it is restored after every test ---
let originalVerify;

test.beforeEach(() => {
    originalVerify = googleAuth.verifyGoogleCredential;
});

test.afterEach(() => {
    googleAuth.verifyGoogleCredential = originalVerify;
});

function returnResult(result) {
    googleAuth.verifyGoogleCredential = async () => result;
}

test.before(async () => {
    stopDatabase = await startTestDatabase();
    app = createApp();
});

test.after(async () => {
    await stopDatabase();
});

// ---------------------------------------------------------------------------
// Service: phase 1 (certificate retrieval) and phase 2 (token verification)
// ---------------------------------------------------------------------------

test("accepts a valid token and returns the profile", async () => {
    const client = makeClient();
    const service = makeService(client);

    const result = await service.verifyGoogleCredential("valid-token");

    assert.deepEqual(result, {
        ok: true,
        profile: {
            googleId: "google-user-1",
            email: "asha@example.com",
            name: "Asha Patel"
        }
    });
    assert.equal(client.calls.certs, 1);
    assert.equal(client.calls.verify, 1);
});

test("rejects a token whose email Google has not verified", async () => {
    const service = makeService(
        makeClient({ payload: { ...GOOD_PAYLOAD, email_verified: false } })
    );

    assert.deepEqual(await service.verifyGoogleCredential("token"), {
        ok: false,
        reason: RESULT_INVALID
    });
});

test("rejects a token without an email, a subject or a payload", async () => {
    const noEmail = makeService(makeClient({ payload: { ...GOOD_PAYLOAD, email: "" } }));
    assert.equal((await noEmail.verifyGoogleCredential("t")).reason, RESULT_INVALID);

    const noSubject = makeService(makeClient({ payload: { ...GOOD_PAYLOAD, sub: "" } }));
    assert.equal((await noSubject.verifyGoogleCredential("t")).reason, RESULT_INVALID);

    const noPayload = makeService(makeClient({ payload: null }));
    assert.equal((await noPayload.verifyGoogleCredential("t")).reason, RESULT_INVALID);
});

test("a failed certificate fetch is reported as unavailable, not invalid", async () => {
    const client = makeClient({ certError: new Error("getaddrinfo ENOTFOUND") });
    const service = makeService(client);

    const result = await service.verifyGoogleCredential("token");

    assert.deepEqual(result, { ok: false, reason: RESULT_UNAVAILABLE });
    // The token must not even be looked at when Google cannot be reached.
    assert.equal(client.calls.verify, 0);
});

test("a hanging certificate fetch gives up after the timeout", async () => {
    const client = makeClient({ hang: true });
    const service = makeService(client, 25);

    const startedAt = Date.now();
    const result = await service.verifyGoogleCredential("token");

    assert.deepEqual(result, { ok: false, reason: RESULT_UNAVAILABLE });
    assert.ok(Date.now() - startedAt < 2000, "the timeout should fire quickly");
    assert.equal(client.calls.verify, 0);
});

test("any verification failure is invalid, even one that looks like a network error", async () => {
    // This is the deliberate simplification: nothing inspects error names or
    // codes, so a phase-2 error is always answered with 401.
    const transportLike = Object.assign(new Error("socket hang up"), {
        name: "GaxiosError",
        code: "ECONNRESET",
        response: { status: 500 }
    });

    const service = makeService(makeClient({ verifyError: transportLike }));

    assert.deepEqual(await service.verifyGoogleCredential("token"), {
        ok: false,
        reason: RESULT_INVALID
    });
});

test("missing or blank credentials are invalid without any network call", async () => {
    const client = makeClient();
    const service = makeService(client);

    assert.equal((await service.verifyGoogleCredential("")).reason, RESULT_INVALID);
    assert.equal((await service.verifyGoogleCredential(undefined)).reason, RESULT_INVALID);
    assert.equal(client.calls.certs, 0);
});

test("an unconfigured client id switches the feature off", async () => {
    const client = makeClient();
    const service = createGoogleAuthService({ clientId: "", client });

    assert.deepEqual(await service.verifyGoogleCredential("token"), {
        ok: false,
        reason: RESULT_UNAVAILABLE
    });
    assert.equal(client.calls.certs, 0);
});

// ---------------------------------------------------------------------------
// Database index requirements
// ---------------------------------------------------------------------------

test("the googleId index is unique and sparse", async () => {
    await User.init();

    const indexes = await User.collection.indexes();
    const googleIndex = indexes.find((index) => index.key && index.key.googleId === 1);

    assert.ok(googleIndex, "a googleId index must exist");
    assert.equal(googleIndex.unique, true);
    assert.equal(googleIndex.sparse, true);
});

test("duplicate googleId values are rejected", async () => {
    await User.init();

    await User.create({
        name: "First Google",
        email: "first.google@example.com",
        googleId: "duplicate-google-id"
    });

    await assert.rejects(
        () =>
            User.create({
                name: "Second Google",
                email: "second.google@example.com",
                googleId: "duplicate-google-id"
            }),
        (error) => error.code === 11000
    );
});

test("several password accounts without a googleId can exist", async () => {
    await User.init();

    const first = await User.create({
        name: "Password One",
        email: "pw-one@example.com",
        password: "password123"
    });
    const second = await User.create({
        name: "Password Two",
        email: "pw-two@example.com",
        password: "password123"
    });

    assert.equal(first.googleId, undefined);
    assert.equal(second.googleId, undefined);
    // Two separate queries: sanitizeFilter wraps operators, and this test only
    // needs to know that both rows exist.
    assert.equal(await User.countDocuments({ email: "pw-one@example.com" }), 1);
    assert.equal(await User.countDocuments({ email: "pw-two@example.com" }), 1);
});

test("a password is required when there is no googleId", async () => {
    await assert.rejects(
        () => User.create({ name: "No Password", email: "no-password@example.com" }),
        (error) =>
            error.name === "ValidationError" && /Password is required/.test(error.message)
    );
});

// ---------------------------------------------------------------------------
// POST /api/auth/google
// ---------------------------------------------------------------------------

test("google login without a credential answers 400", async () => {
    const response = await request(app).post("/api/auth/google").send({});

    assert.equal(response.status, 400);
    assert.doesNotMatch(JSON.stringify(response.body), /token/i);
});

test("google login answers 503 while GOOGLE_CLIENT_ID is not configured", async () => {
    // The test environment does not set GOOGLE_CLIENT_ID, so the real service
    // is used here: the feature is off, not broken.
    const response = await request(app)
        .post("/api/auth/google")
        .send({ credential: "some-token" });

    assert.equal(response.status, 503);
    assert.equal(
        response.body.message,
        "Google sign-in is temporarily unavailable. Please try again later."
    );
});

test("an invalid token answers 401 with a generic message", async () => {
    returnResult({ ok: false, reason: RESULT_INVALID });

    const response = await request(app)
        .post("/api/auth/google")
        .send({ credential: "secret-token-value" });

    assert.equal(response.status, 401);
    assert.equal(response.body.message, "Google sign-in failed. Please try again.");
    // Neither the token nor a library message may appear in the response.
    assert.doesNotMatch(JSON.stringify(response.body), /secret-token-value/);
});

test("a certificate outage answers 503 with a generic message", async () => {
    returnResult({ ok: false, reason: RESULT_UNAVAILABLE });

    const response = await request(app)
        .post("/api/auth/google")
        .send({ credential: "some-token" });

    assert.equal(response.status, 503);
    assert.equal(
        response.body.message,
        "Google sign-in is temporarily unavailable. Please try again later."
    );
});

test("a first Google sign-in creates an account and sets the session cookie", async () => {
    returnResult({
        ok: true,
        profile: {
            googleId: "google-new-user",
            email: "new.google@example.com",
            name: "New Google User"
        }
    });

    const agent = request.agent(app);
    const response = await agent
        .post("/api/auth/google")
        .send({ credential: "good-token" });

    assert.equal(response.status, 200);
    assert.equal(response.body.user.email, "new.google@example.com");
    assert.equal(response.body.user.name, "New Google User");
    assert.equal(response.body.user.password, undefined);
    assert.match(response.headers["set-cookie"][0], /sfs_session=/);
    assert.match(response.headers["set-cookie"][0], /HttpOnly/i);

    const stored = await User.findOne({ email: "new.google@example.com" }).select(
        "+password"
    );
    assert.equal(stored.googleId, "google-new-user");
    assert.equal(stored.password, undefined);

    // The cookie really is a working session.
    const me = await agent.get("/api/auth/me");
    assert.equal(me.status, 200);
    assert.equal(me.body.user.email, "new.google@example.com");
});

test("a returning Google user logs in to the same account", async () => {
    returnResult({
        ok: true,
        profile: {
            googleId: "google-returning",
            email: "returning.google@example.com",
            name: "Returning"
        }
    });

    const first = await request(app)
        .post("/api/auth/google")
        .send({ credential: "good-token" });
    const second = await request(app)
        .post("/api/auth/google")
        .send({ credential: "good-token" });

    assert.equal(first.status, 200);
    assert.equal(second.status, 200);
    assert.equal(first.body.user.id, second.body.user.id);
    assert.equal(
        await User.countDocuments({ email: "returning.google@example.com" }),
        1
    );
});

test("a Google sign-in links to the existing password account instead of duplicating it", async () => {
    const { agent, body } = await registerUser(app, {
        email: "password.user@example.com"
    });
    const keys = await registerKeys(agent);
    assert.equal(keys.response.status, 201);

    const before = await User.findOne({ email: body.email }).select(
        "+password +encryptedPrivateKey"
    );

    assert.equal(before.googleId, undefined);
    assert.ok(before.publicKey, "the account has a key pair to preserve");

    returnResult({
        ok: true,
        profile: {
            googleId: "google-would-link",
            email: body.email,
            name: "Another Name"
        }
    });

    const googleAgent = request.agent(app);
    const response = await googleAgent
        .post("/api/auth/google")
        .send({ credential: "good-token" });

    assert.equal(response.status, 200);
    // The same account, logged in directly - no duplicate was created.
    assert.equal(response.body.user.id, String(before._id));
    // Existing account data is not overwritten.
    assert.equal(response.body.user.name, before.name);
    assert.equal(response.body.user.email, before.email);
    assert.match(response.headers["set-cookie"][0], /sfs_session=/);

    const after = await User.findOne({ email: body.email }).select(
        "+password +encryptedPrivateKey"
    );

    assert.equal(String(after._id), String(before._id));
    assert.equal(after.googleId, "google-would-link");
    assert.equal(after.password, before.password);
    assert.equal(after.publicKey, before.publicKey);
    assert.equal(after.encryptedPrivateKey, before.encryptedPrivateKey);
    assert.equal(String(after.keyCreatedAt), String(before.keyCreatedAt));
    assert.equal(await User.countDocuments({ email: body.email }), 1);

    // The cookie really is a working session for that account.
    const me = await googleAgent.get("/api/auth/me");
    assert.equal(me.status, 200);
    assert.equal(me.body.user.id, String(before._id));

    // The password still works after linking.
    const login = await request(app)
        .post("/api/auth/login")
        .send({ email: body.email, password: body.password });
    assert.equal(login.status, 200);
});

test("an unverified Google email logs nobody in and links nothing", async () => {
    const { body } = await registerUser(app, {
        email: "unverified.link@example.com"
    });

    // The real verification service runs with a faked Google answer: the
    // email_verified rule must reject the token before the controller links.
    const service = makeService(
        makeClient({
            payload: {
                ...GOOD_PAYLOAD,
                sub: "google-unverified",
                email: body.email,
                email_verified: false
            }
        })
    );

    googleAuth.verifyGoogleCredential = service.verifyGoogleCredential;

    const response = await request(app)
        .post("/api/auth/google")
        .send({ credential: "unverified-token" });

    assert.equal(response.status, 401);
    assert.equal(response.headers["set-cookie"], undefined);

    const user = await User.findOne({ email: body.email });
    assert.equal(user.googleId, undefined);
    assert.equal(await User.countDocuments({ email: body.email }), 1);
});

test("a Google account already linked to this email cannot be replaced by another one", async () => {
    const { body } = await registerUser(app, {
        email: "already.linked@example.com"
    });

    await User.updateOne(
        { email: body.email },
        { $set: { googleId: "google-first-account" } }
    );

    returnResult({
        ok: true,
        profile: {
            googleId: "google-second-account",
            email: body.email,
            name: "Someone Else"
        }
    });

    const response = await request(app)
        .post("/api/auth/google")
        .send({ credential: "good-token" });

    assert.equal(response.status, 409);
    assert.equal(
        response.body.message,
        "This Google account is already linked to a different account."
    );
    assert.equal(response.headers["set-cookie"], undefined);

    const user = await User.findOne({ email: body.email });
    assert.equal(user.googleId, "google-first-account");
    assert.equal(await User.countDocuments({ email: body.email }), 1);
});

test("a Google-only account cannot log in with a password", async () => {
    returnResult({
        ok: true,
        profile: {
            googleId: "google-only",
            email: "google.only@example.com",
            name: "Google Only"
        }
    });

    const created = await request(app)
        .post("/api/auth/google")
        .send({ credential: "good-token" });
    assert.equal(created.status, 200);

    const attempt = await request(app)
        .post("/api/auth/login")
        .send({ email: "google.only@example.com", password: "password123" });

    assert.equal(attempt.status, 401);
    assert.equal(attempt.body.message, "Incorrect email or password.");
});

test("a Google account keeps working when the display name is unusable", async () => {
    returnResult({
        ok: true,
        profile: {
            googleId: "google-no-name",
            email: "no.name@example.com",
            name: ""
        }
    });

    const response = await request(app)
        .post("/api/auth/google")
        .send({ credential: "good-token" });

    assert.equal(response.status, 200);
    // Falls back to the email local part, which satisfies the 2-character rule.
    assert.equal(response.body.user.name, "no.name");
});

test("password login still works after the Google changes", async () => {
    const { agent, body } = await registerUser(app, { email: "still.works@example.com" });

    const me = await agent.get("/api/auth/me");
    assert.equal(me.status, 200);
    assert.equal(me.body.user.email, body.email);

    const login = await request(app)
        .post("/api/auth/login")
        .send({ email: body.email, password: body.password });
    assert.equal(login.status, 200);
});
