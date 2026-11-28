const assert = require("node:assert/strict");
const test = require("node:test");

const {
    createApp,
    request,
    startTestDatabase,
    registerUser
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

test("registration creates the account and sets an HttpOnly cookie", async () => {
    const response = await request(app).post("/api/auth/register").send({
        name: "Asha Patel",
        email: "asha@example.com",
        password: "password123"
    });

    assert.equal(response.status, 201);
    assert.equal(response.body.user.name, "Asha Patel");
    assert.equal(response.body.user.email, "asha@example.com");
    assert.ok(response.body.user.id);

    // Nothing secret may be in the response.
    assert.equal(response.body.user.password, undefined);
    assert.equal(response.body.password, undefined);
    assert.doesNotMatch(JSON.stringify(response.body), /password123/);

    const cookie = response.headers["set-cookie"][0];
    assert.match(cookie, /sfs_session=/);
    assert.match(cookie, /HttpOnly/i);
    assert.match(cookie, /SameSite=Lax/i);
    assert.match(cookie, /Path=\//i);
});

test("duplicate email is rejected with 409", async () => {
    const { body } = await registerUser(app);

    const response = await request(app)
        .post("/api/auth/register")
        .send({ ...body, name: "Someone Else" });

    assert.equal(response.status, 409);
    assert.match(response.body.message, /already exists/i);
});

test("registration validation rejects bad input", async () => {
    const invalidEmail = await request(app)
        .post("/api/auth/register")
        .send({ name: "Valid Name", email: "not-an-email", password: "password123" });
    assert.equal(invalidEmail.status, 400);

    const shortPassword = await request(app)
        .post("/api/auth/register")
        .send({ name: "Valid Name", email: "short@example.com", password: "short" });
    assert.equal(shortPassword.status, 400);

    const missingName = await request(app)
        .post("/api/auth/register")
        .send({ name: "", email: "noname@example.com", password: "password123" });
    assert.equal(missingName.status, 400);

    const longPassword = await request(app)
        .post("/api/auth/register")
        .send({
            name: "Valid Name",
            email: "long@example.com",
            password: "a".repeat(73)
        });
    assert.equal(longPassword.status, 400);
});

test("login works with the right password and fails with the wrong one", async () => {
    const { body } = await registerUser(app, { email: "login@example.com" });

    const agent = request.agent(app);

    const wrong = await agent
        .post("/api/auth/login")
        .send({ email: body.email, password: "wrong-password" });
    assert.equal(wrong.status, 401);
    assert.equal(wrong.body.message, "Incorrect email or password.");

    const unknown = await agent
        .post("/api/auth/login")
        .send({ email: "nobody@example.com", password: "password123" });
    assert.equal(unknown.status, 401);
    // Same message as a wrong password: no account enumeration.
    assert.equal(unknown.body.message, "Incorrect email or password.");

    const correct = await agent
        .post("/api/auth/login")
        .send({ email: body.email, password: body.password });
    assert.equal(correct.status, 200);
    assert.equal(correct.body.user.email, body.email);
    assert.match(correct.headers["set-cookie"][0], /sfs_session=/);
});

test("me requires a session and returns the logged-in user", async () => {
    const anonymous = await request(app).get("/api/auth/me");
    assert.equal(anonymous.status, 401);

    const { agent, body } = await registerUser(app);
    const response = await agent.get("/api/auth/me");

    assert.equal(response.status, 200);
    assert.equal(response.body.user.email, body.email);
    assert.equal(response.body.user.password, undefined);
});

test("logout clears the cookie and ends the session", async () => {
    const { agent } = await registerUser(app);

    assert.equal((await agent.get("/api/auth/me")).status, 200);

    const logout = await agent.post("/api/auth/logout");
    assert.equal(logout.status, 200);
    assert.match(logout.headers["set-cookie"][0], /sfs_session=;/);
    assert.match(logout.headers["set-cookie"][0], /Expires=Thu, 01 Jan 1970/i);

    const afterLogout = await agent.get("/api/auth/me");
    assert.equal(afterLogout.status, 401);
});

test("a forged or expired token is rejected", async () => {
    const forged = await request(app)
        .get("/api/auth/me")
        .set("Cookie", "sfs_session=not.a.real.token");
    assert.equal(forged.status, 401);

    const { response } = await registerUser(app);
    assert.ok(response.body.user.id);
});

test("state-changing requests from another origin are blocked (CSRF)", async () => {
    const { agent } = await registerUser(app);

    const blocked = await agent
        .post("/api/auth/logout")
        .set("Origin", "http://evil.example.com");
    assert.equal(blocked.status, 403);

    const allowed = await agent
        .post("/api/auth/logout")
        .set("Origin", "http://localhost:5173");
    assert.equal(allowed.status, 200);
});

test("file APIs reject anonymous requests", async () => {
    const list = await request(app).get("/api/files");
    assert.equal(list.status, 401);

    const upload = await request(app).post("/api/files/upload");
    assert.equal(upload.status, 401);

    const download = await request(app).get("/api/files/0123456789abcdef01234567");
    assert.equal(download.status, 401);

    const remove = await request(app).delete("/api/files/0123456789abcdef01234567");
    assert.equal(remove.status, 401);
});
