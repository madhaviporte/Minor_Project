const assert = require("node:assert/strict");
const test = require("node:test");

const {
    createApp,
    request,
    startTestDatabase,
    makeSfs,
    registerUser,
    uploadEncrypted
} = require("./helpers");

let stopDatabase;
let app;

const plainText = Buffer.from("Activity test payload, never stored on the server.");

function binaryParser(res, callback) {
    const chunks = [];
    res.on("data", (chunk) => chunks.push(chunk));
    res.on("end", () => callback(null, Buffer.concat(chunks)));
}

async function upload(agent, name) {
    return uploadEncrypted(agent, makeSfs(plainText, name), {
        originalName: name,
        originalSize: plainText.length
    });
}

test.before(async () => {
    stopDatabase = await startTestDatabase();
    app = createApp();
});

test.after(async () => {
    await stopDatabase();
});

test("upload, download and delete are recorded, newest first", async () => {
    const { agent } = await registerUser(app);

    const first = await upload(agent, "alpha.pdf");
    assert.equal(first.status, 201);

    await new Promise((resolve) => setTimeout(resolve, 10));
    const second = await upload(agent, "beta.png");

    let list = await agent.get("/api/activities");
    assert.equal(list.status, 200);
    assert.deepEqual(
        list.body.activities.map((item) => item.type),
        ["upload", "upload"]
    );
    assert.equal(list.body.activities[0].fileName, "beta.png");

    await new Promise((resolve) => setTimeout(resolve, 10));
    const download = await agent
        .get(`/api/files/${second.body.file.fileId}`)
        .buffer()
        .parse(binaryParser);
    assert.equal(download.status, 200);

    list = await agent.get("/api/activities");
    assert.equal(list.body.activities[0].type, "download");
    assert.equal(list.body.activities[0].fileName, "beta.png");

    await new Promise((resolve) => setTimeout(resolve, 10));
    const deleted = await agent.delete(`/api/files/${first.body.file.fileId}`);
    assert.equal(deleted.status, 200);

    list = await agent.get("/api/activities");
    assert.deepEqual(
        list.body.activities.map((item) => item.type),
        ["delete", "download", "upload", "upload"]
    );
    assert.equal(list.body.activities[0].fileName, "alpha.pdf");
});

test("only the newest five rows are returned by default", async () => {
    const { agent } = await registerUser(app);

    for (const name of ["one.txt", "two.txt", "three.txt", "four.txt", "five.txt", "six.txt"]) {
        await upload(agent, name);
        await new Promise((resolve) => setTimeout(resolve, 5));
    }

    const response = await agent.get("/api/activities");
    assert.equal(response.status, 200);
    assert.equal(response.body.activities.length, 5);
    assert.equal(response.body.activities[0].fileName, "six.txt");
    assert.equal(response.body.activities[4].fileName, "two.txt");

    // The limit can be lowered, and silly values fall back to the default.
    const two = await agent.get("/api/activities").query({ limit: 2 });
    assert.equal(two.body.activities.length, 2);

    const nonsense = await agent.get("/api/activities").query({ limit: "abc" });
    assert.equal(nonsense.body.activities.length, 5);

    const huge = await agent.get("/api/activities").query({ limit: 9999 });
    assert.ok(huge.body.activities.length <= 50);
});

test("a user cannot see another user's activity", async () => {
    const alice = await registerUser(app);
    const bob = await registerUser(app);

    await upload(alice.agent, "alice-secret.pdf");

    const aliceList = await alice.agent.get("/api/activities");
    assert.equal(aliceList.body.activities.length, 1);
    assert.equal(aliceList.body.activities[0].fileName, "alice-secret.pdf");

    const bobList = await bob.agent.get("/api/activities");
    assert.equal(bobList.status, 200);
    assert.deepEqual(bobList.body.activities, []);

    // A failed file operation writes nothing either.
    const fileId = aliceList.body.activities.length
        ? (await alice.agent.get("/api/files")).body.files[0].fileId
        : null;

    if (fileId) {
        await bob.agent.get(`/api/files/${fileId}`);
        const bobAfter = await bob.agent.get("/api/activities");
        assert.deepEqual(bobAfter.body.activities, []);
    }
});

test("activity needs a session and stores no secrets", async () => {
    const anonymous = await request(app).get("/api/activities");
    assert.equal(anonymous.status, 401);

    const { agent } = await registerUser(app);
    await upload(agent, "private-notes.txt");

    const response = await agent.get("/api/activities");
    const activity = response.body.activities[0];

    // Exactly the fields the UI needs - no owner id, no file id, no password.
    assert.deepEqual(Object.keys(activity).sort(), [
        "createdAt",
        "fileName",
        "id",
        "type"
    ]);
    assert.equal(activity.type, "upload");
    assert.ok(Date.parse(activity.createdAt));

    // A failed upload must not create an activity row.
    const before = (await agent.get("/api/activities")).body.activities.length;
    const rejected = await uploadEncrypted(agent, Buffer.from("not an sfs file at all"), {
        originalName: "broken.pdf",
        originalSize: 3
    });
    assert.equal(rejected.status, 400);

    const after = (await agent.get("/api/activities")).body.activities.length;
    assert.equal(after, before);
});
