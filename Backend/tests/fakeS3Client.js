const { Readable } = require("stream");

/**
 * In-memory stand-in for @aws-sdk/client-s3.
 *
 * It accepts the real SDK command objects (PutObjectCommand and friends) and
 * records what the driver asked for, so the tests exercise the actual driver
 * code - key building, streamed bodies, headers, error mapping - without a
 * network, without AWS and without any credentials.
 */

class FakeS3Error extends Error {
    constructor(name, statusCode) {
        super(name);
        this.name = name;
        this.$metadata = { httpStatusCode: statusCode };
    }
}

async function readStream(body) {
    if (!body) {
        return Buffer.alloc(0);
    }

    if (Buffer.isBuffer(body)) {
        return body;
    }

    const chunks = [];

    for await (const chunk of body) {
        chunks.push(Buffer.from(chunk));
    }

    return Buffer.concat(chunks);
}

function createFakeS3Client() {
    /** key -> { body, contentType, sse } */
    const objects = new Map();
    const calls = [];
    const pendingFailures = [];
    let breakNextStream = false;

    return {
        objects,
        calls,

        /** Make the next call of one command fail (e.g. "PutObject"). */
        failNext(commandName, error = new FakeS3Error("InternalError", 500)) {
            pendingFailures.push({ commandName, error });
        },

        /** Send a few bytes and then break the stream, like a dropped socket. */
        breakNextDownloadStream() {
            breakNextStream = true;
        },

        /** Every Key the driver has asked about, in order. */
        keysFor(commandName) {
            return calls
                .filter((call) => call.command === commandName)
                .map((call) => call.input.Key);
        },

        async send(command) {
            const commandName = String(command.constructor.name).replace(/Command$/, "");
            const input = command.input || {};

            calls.push({ command: commandName, input });

            const failureIndex = pendingFailures.findIndex(
                (failure) => failure.commandName === commandName
            );

            if (failureIndex !== -1) {
                const [failure] = pendingFailures.splice(failureIndex, 1);
                throw failure.error;
            }

            const key = input.Key;
            const object = objects.get(key);

            switch (commandName) {
                case "PutObject": {
                    const body = await readStream(input.Body);

                    objects.set(key, {
                        body,
                        contentType: input.ContentType,
                        sse: input.ServerSideEncryption,
                        bucket: input.Bucket
                    });

                    return { ETag: '"fake-etag"', $metadata: { httpStatusCode: 200 } };
                }

                case "HeadObject": {
                    if (!object) {
                        throw new FakeS3Error("NotFound", 404);
                    }

                    return {
                        ContentLength: object.body.length,
                        ContentType: object.contentType,
                        $metadata: { httpStatusCode: 200 }
                    };
                }

                case "GetObject": {
                    if (!object) {
                        throw new FakeS3Error("NoSuchKey", 404);
                    }

                    // A bounded range request, like the real service: only the
                    // requested first bytes come back, with a 206 status.
                    const range =
                        typeof input.Range === "string"
                            ? /^bytes=(\d+)-(\d+)$/.exec(input.Range)
                            : null;

                    if (range && !breakNextStream) {
                        const start = Number(range[1]);
                        const end = Math.min(
                            Number(range[2]),
                            Math.max(object.body.length - 1, 0)
                        );
                        const slice = object.body.subarray(start, end + 1);

                        return {
                            Body: Readable.from([slice]),
                            ContentLength: slice.length,
                            ContentRange: `bytes ${start}-${end}/${object.body.length}`,
                            ContentType: object.contentType,
                            $metadata: { httpStatusCode: 206 }
                        };
                    }

                    if (breakNextStream) {
                        breakNextStream = false;

                        return {
                            Body: Readable.from(
                                (async function* brokenBody() {
                                    yield object.body.subarray(0, 10);
                                    throw new Error("simulated connection loss");
                                })()
                            ),
                            ContentLength: object.body.length,
                            $metadata: { httpStatusCode: 200 }
                        };
                    }

                    return {
                        Body: Readable.from([object.body]),
                        ContentLength: object.body.length,
                        ContentType: object.contentType,
                        $metadata: { httpStatusCode: 200 }
                    };
                }

                case "DeleteObject": {
                    objects.delete(key);
                    return { $metadata: { httpStatusCode: 204 } };
                }

                default:
                    throw new Error(
                        `Fake S3 client received an unexpected command: ${commandName}`
                    );
            }
        }
    };
}

module.exports = { createFakeS3Client, FakeS3Error };
