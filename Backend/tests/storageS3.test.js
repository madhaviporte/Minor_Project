const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { Writable } = require("node:stream");
const test = require("node:test");

const { createFakeS3Client, FakeS3Error } = require("./fakeS3Client");
const {
    buildObjectKey,
    contentDisposition,
    createS3Driver
} = require("../services/storage/s3Driver");

/**
 * Driver-level tests for the S3 storage driver.
 *
 * Every test uses the in-memory fake client: no network, no AWS account and no
 * credentials. The real SDK command objects are still constructed by the
 * driver, so the request shape is covered too.
 */

const BUCKET = "sfs-test-bucket";
const STORED_NAME = "6f1c2b3a-4d5e-4f60-8a9b-0c1d2e3f4a5b.sfs";

function createTempFile(bytes) {
    const directory = fs.mkdtempSync(path.join(os.tmpdir(), "sfs-s3-driver-"));
    const filePath = path.join(directory, STORED_NAME);

    fs.writeFileSync(filePath, bytes);

    return filePath;
}

class FakeResponse extends Writable {
    constructor() {
        super();
        this.chunks = [];
        this.headers = {};
    }

    _write(chunk, encoding, callback) {
        this.chunks.push(Buffer.from(chunk));
        callback();
    }

    setHeader(name, value) {
        this.headers[String(name).toLowerCase()] = String(value);
    }

    get body() {
        return Buffer.concat(this.chunks);
    }
}

function createDriver(overrides = {}) {
    const client = overrides.client || createFakeS3Client();
    const logger = { error() {} };

    return {
        client,
        driver: createS3Driver({
            client,
            bucket: BUCKET,
            prefix: "files",
            logger,
            ...overrides.options
        })
    };
}

test("object keys stay inside the configured prefix and reject unsafe names", () => {
    assert.equal(buildObjectKey("files", STORED_NAME), `files/${STORED_NAME}`);
    assert.equal(buildObjectKey("/files/", STORED_NAME), `files/${STORED_NAME}`);
    assert.equal(buildObjectKey("", STORED_NAME), STORED_NAME);

    for (const unsafe of [
        "../../etc/passwd",
        "6f1c2b3a-4d5e-4f60-8a9b-0c1d2e3f4a5b.sfs/extra",
        "notes.txt",
        "",
        null
    ]) {
        assert.throws(
            () => buildObjectKey("files", unsafe),
            (error) => error.status === 500,
            `unsafe name should be rejected: ${unsafe}`
        );
    }
});

test("uploads the exact encrypted bytes with a binary content type", async () => {
    const encrypted = Buffer.from("SFS1\u0000encrypted-onlynope", "binary");
    const localPath = createTempFile(encrypted);
    const { client, driver } = createDriver({ options: { sse: "AES256" } });

    try {
        await driver.saveUploadedFile(localPath, STORED_NAME);

        const stored = client.objects.get(`files/${STORED_NAME}`);

        assert.ok(stored, "the object should exist in the fake bucket");
        assert.ok(stored.body.equals(encrypted), "stored bytes must match exactly");
        assert.equal(stored.contentType, "application/octet-stream");
        assert.equal(stored.sse, "AES256");
        assert.equal(stored.bucket, BUCKET);

        // The body is streamed, so the driver never holds a second copy.
        const put = client.calls.find((call) => call.command === "PutObject");
        assert.equal(put.input.ContentLength, encrypted.length);
    } finally {
        fs.rmSync(path.dirname(localPath), { recursive: true, force: true });
    }
});

test("exists, delete and idempotent delete behave like a bucket", async () => {
    const localPath = createTempFile(Buffer.from("SFS2encrypted"));
    const { client, driver } = createDriver();

    try {
        assert.equal(await driver.storedFileExists(STORED_NAME), false);

        await driver.saveUploadedFile(localPath, STORED_NAME);
        assert.equal(await driver.storedFileExists(STORED_NAME), true);

        assert.equal(await driver.removeStoredFile(STORED_NAME), true);
        assert.equal(client.objects.size, 0);
        assert.equal(await driver.storedFileExists(STORED_NAME), false);

        // S3 treats deleting a missing key as success, so a retried delete is safe.
        assert.equal(await driver.removeStoredFile(STORED_NAME), true);
    } finally {
        fs.rmSync(path.dirname(localPath), { recursive: true, force: true });
    }
});

test("downloads stream the stored bytes with attachment headers", async () => {
    const encrypted = Buffer.from("SFS1-download-bytes");
    const localPath = createTempFile(encrypted);
    const { driver } = createDriver();

    try {
        await driver.saveUploadedFile(localPath, STORED_NAME);

        const res = new FakeResponse();
        await driver.sendStoredFile(res, STORED_NAME, "quarterly report.pdf.sfs");

        assert.ok(res.body.equals(encrypted), "downloaded bytes must match exactly");
        assert.equal(res.headers["content-type"], "application/octet-stream");
        assert.equal(res.headers["x-content-type-options"], "nosniff");
        assert.equal(res.headers["cache-control"], "no-store");
        assert.equal(res.headers["content-length"], String(encrypted.length));
        assert.match(res.headers["content-disposition"], /^attachment;/);
        assert.match(res.headers["content-disposition"], /filename="quarterly report\.pdf\.sfs"/);
    } finally {
        fs.rmSync(path.dirname(localPath), { recursive: true, force: true });
    }
});

test("a missing object becomes a 404, not a crash", async () => {
    const { driver } = createDriver();

    await assert.rejects(
        () => driver.sendStoredFile(new FakeResponse(), STORED_NAME, "x.sfs"),
        (error) =>
            error.status === 404 &&
            /File not found in storage/.test(error.message)
    );
});

test("a stream that breaks after the headers is cut off, not left hanging", async () => {
    const localPath = createTempFile(Buffer.from("SFS1-partial-download"));
    const { client, driver } = createDriver();

    try {
        await driver.saveUploadedFile(localPath, STORED_NAME);
        client.breakNextDownloadStream();

        const res = new FakeResponse();

        // sendStoredFile must not reject once the response has started.
        await driver.sendStoredFile(res, STORED_NAME, "broken.sfs");

        assert.equal(res.destroyed, true, "the connection should be destroyed");
        assert.ok(res.body.length < 10 + 1, "only the partial bytes can be present");
        assert.match(
            res.headers["content-type"],
            /application\/octet-stream/,
            "headers were already sent before the failure"
        );
    } finally {
        fs.rmSync(path.dirname(localPath), { recursive: true, force: true });
    }
});

test("permission errors are reported normally instead of looking like a missing file", async () => {
    const { client, driver } = createDriver();

    client.failNext("HeadObject", new FakeS3Error("AccessDenied", 403));

    await assert.rejects(() => driver.storedFileExists(STORED_NAME), (error) => {
        assert.equal(error.name, "AccessDenied");
        return true;
    });
});

test("the head reader asks for a bounded range and returns the magic bytes", async () => {
    const encrypted = Buffer.concat([Buffer.from("SFS2", "ascii"), Buffer.alloc(200, 9)]);
    const localPath = createTempFile(encrypted);
    const { client, driver } = createDriver();

    try {
        await driver.saveUploadedFile(localPath, STORED_NAME);

        const head = await driver.readStoredHead(STORED_NAME, 4);

        assert.ok(head, "the head must be readable");
        assert.equal(head.length, 4);
        assert.equal(head.toString("ascii"), "SFS2");

        // Only four bytes were requested: the object is never downloaded whole.
        const get = client
            .calls.filter((call) => call.command === "GetObject")
            .at(-1);
        assert.equal(get.input.Range, "bytes=0-3");
    } finally {
        fs.rmSync(path.dirname(localPath), { recursive: true, force: true });
    }
});

test("the head reader fails closed for missing, denied and broken objects", async () => {
    const localPath = createTempFile(Buffer.from("SFS1 password file"));
    const { client, driver } = createDriver();

    try {
        // Missing object.
        assert.equal(await driver.readStoredHead(STORED_NAME, 4), null);

        await driver.saveUploadedFile(localPath, STORED_NAME);

        // Permission failure: never a guess, never a thrown error.
        client.failNext("GetObject", new FakeS3Error("AccessDenied", 403));
        assert.equal(await driver.readStoredHead(STORED_NAME, 4), null);

        // A stream that breaks mid-read: the body ends before 16 bytes, so the
        // driver answers null instead of handing back a truncated header.
        client.breakNextDownloadStream();
        assert.equal(await driver.readStoredHead(STORED_NAME, 16), null);

        // Unsafe stored name.
        assert.equal(await driver.readStoredHead("../../etc/passwd", 4), null);
    } finally {
        fs.rmSync(path.dirname(localPath), { recursive: true, force: true });
    }
});

test("content-disposition keeps a readable name for non-ASCII files", () => {
    const header = contentDisposition("rapport-\u00e9t\u00e9.pdf.sfs");

    assert.match(header, /^attachment;/);
    assert.match(header, /filename\*=UTF-8''/);
    // The ASCII fallback must not contain raw quotes or non-ASCII bytes.
    assert.match(header, /filename="[^"]*"/);
    assert.equal(/[^\x20-\x7e]/.test(header.split("filename*=")[0]), false);
});
