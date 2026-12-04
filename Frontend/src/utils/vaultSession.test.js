/**
 * Tests for the one-shot vault unlock used by the Decrypt dialog.
 *
 * They run in Node (v20+) with the same Web Crypto API the browser uses:
 *   npm test
 *
 * The real key blob format (SFSK1), the real SFS2 container and the real
 * private-key import are used; only KeyProvider's in-memory slot is replaced by
 * a small object, so "is the key still in memory?" can be asserted directly.
 */
import test from "node:test";
import assert from "node:assert/strict";

import {
    decryptPrivateKey,
    encryptPrivateKey,
    exportPublicKey,
    generateKeyPair
} from "./keyEncryption.js";
import { encryptFileSfs2 } from "./sfs2Encryption.js";
import { FORMAT_SFS2, decryptStoredFile } from "./fileDecryption.js";
import { withVaultKey } from "./vaultSession.js";

const VAULT_PASSWORD = "my-vault-password-2026";
const textDecoder = new TextDecoder();

/** An account key pair plus the blob the server would store for it. */
async function makeAccount() {
    const pair = await generateKeyPair();
    const publicKeyBase64 = await exportPublicKey(pair.publicKey);
    const blob = await encryptPrivateKey(pair.privateKey, VAULT_PASSWORD);

    return { publicKeyBase64, blob };
}

/**
 * Stand-in for KeyProvider: `held` is what application memory holds, `unlock`
 * fills it and `lock` clears it exactly like the provider does.
 */
function makeVault(blob) {
    const vault = {
        held: null,
        unlockedWith: [],
        unlock: async (password) => {
            // Recorded before decrypting, so a rejected attempt is visible too.
            vault.unlockedWith.push(password);
            const privateKey = await decryptPrivateKey(blob, password);
            vault.held = privateKey;
            return privateKey;
        },
        lock: () => {
            vault.held = null;
        }
    };

    return vault;
}

function asSfsFile(bytes) {
    return new File([bytes], "file.sfs", { type: "application/octet-stream" });
}

async function encryptForAccount(account, text, name, mimeType) {
    return encryptFileSfs2(
        new File([text], name, { type: mimeType }),
        account.publicKeyBase64
    );
}

function decryptTask(encrypted, metadata) {
    return (privateKey) =>
        decryptStoredFile(asSfsFile(encrypted.bytes), {
            privateKey,
            expectedMetadata: metadata
        });
}

test("the correct password decrypts one file and the key is then forgotten", async () => {
    const account = await makeAccount();
    const vault = makeVault(account.blob);
    const encrypted = await encryptForAccount(
        account,
        "hybrid secret",
        "notes.txt",
        "text/plain"
    );

    const result = await withVaultKey({
        password: VAULT_PASSWORD,
        unlock: vault.unlock,
        lock: vault.lock,
        task: decryptTask(encrypted, {
            originalName: "notes.txt",
            mimeType: "text/plain",
            fileSize: "hybrid secret".length
        })
    });

    assert.equal(result.format, FORMAT_SFS2);
    assert.equal(result.fileName, "notes.txt");
    assert.equal(textDecoder.decode(result.data), "hybrid secret");
    assert.equal(vault.held, null, "the private key must not stay in memory");
});

test("a wrong password fails with a clear error and unlocks nothing", async () => {
    const account = await makeAccount();
    const vault = makeVault(account.blob);
    const encrypted = await encryptForAccount(
        account,
        "hybrid secret",
        "notes.txt",
        "text/plain"
    );

    await assert.rejects(
        () =>
            withVaultKey({
                password: "wrong-vault-password",
                unlock: vault.unlock,
                lock: vault.lock,
                task: decryptTask(encrypted, {
                    originalName: "notes.txt",
                    mimeType: "text/plain",
                    fileSize: "hybrid secret".length
                })
            }),
        /Wrong vault password/
    );

    assert.equal(vault.held, null);
});

test("a second file needs the password again", async () => {
    const account = await makeAccount();
    const vault = makeVault(account.blob);

    const first = await encryptForAccount(
        account,
        "first secret",
        "first.txt",
        "text/plain"
    );
    const second = await encryptForAccount(
        account,
        "second secret",
        "second.txt",
        "text/plain"
    );

    const firstResult = await withVaultKey({
        password: VAULT_PASSWORD,
        unlock: vault.unlock,
        lock: vault.lock,
        task: decryptTask(first, {
            originalName: "first.txt",
            mimeType: "text/plain",
            fileSize: "first secret".length
        })
    });

    assert.equal(textDecoder.decode(firstResult.data), "first secret");
    assert.equal(vault.held, null, "the key must be cleared after the first file");

    // The next Decrypt click starts from a locked vault: a wrong password is
    // rejected instead of reusing the key from the first decryption.
    await assert.rejects(
        () =>
            withVaultKey({
                password: "wrong-vault-password",
                unlock: vault.unlock,
                lock: vault.lock,
                task: decryptTask(second, {
                    originalName: "second.txt",
                    mimeType: "text/plain",
                    fileSize: "second secret".length
                })
            }),
        /Wrong vault password/
    );

    const secondResult = await withVaultKey({
        password: VAULT_PASSWORD,
        unlock: vault.unlock,
        lock: vault.lock,
        task: decryptTask(second, {
            originalName: "second.txt",
            mimeType: "text/plain",
            fileSize: "second secret".length
        })
    });

    assert.equal(textDecoder.decode(secondResult.data), "second secret");
    assert.deepEqual(vault.unlockedWith, [
        VAULT_PASSWORD,
        "wrong-vault-password",
        VAULT_PASSWORD
    ]);
    assert.equal(vault.held, null);
});

test("an empty password is refused before anything is unlocked", async () => {
    const account = await makeAccount();
    const vault = makeVault(account.blob);

    await assert.rejects(
        () =>
            withVaultKey({
                password: "",
                unlock: vault.unlock,
                lock: vault.lock,
                task: async () => "never"
            }),
        /enter your vault password/
    );

    assert.equal(vault.unlockedWith.length, 0);
    assert.equal(vault.held, null);
});

test("the private key is cleared even when decryption fails", async () => {
    const account = await makeAccount();
    const vault = makeVault(account.blob);

    await assert.rejects(
        () =>
            withVaultKey({
                password: VAULT_PASSWORD,
                unlock: vault.unlock,
                lock: vault.lock,
                task: async () => {
                    throw new Error("integrity check failed");
                }
            }),
        /integrity check failed/
    );

    assert.equal(vault.held, null);
});
