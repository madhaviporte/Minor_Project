/**
 * One-shot vault unlock, used for a single decryption.
 *
 * The account's private key is decrypted with the vault password the user just
 * typed, used for `task`, and then forgotten again through the same `lock`
 * function the vault card uses. Because of that, the next Decrypt click has to
 * ask for the vault password again - the key is never kept around between
 * files.
 *
 * The password is only used here in the browser (keyEncryption.js derives the
 * AES-GCM key from it locally); it is never part of a request.
 *
 * `unlock` and `lock` are the KeyProvider functions, passed in so this helper
 * works with the existing lock/cleanup mechanism and can be tested on its own.
 */
export async function withVaultKey({ password, unlock, lock, task }) {
    if (typeof password !== "string" || !password) {
        throw new Error("Please enter your vault password.");
    }

    const privateKey = await unlock(password);

    try {
        return await task(privateKey);
    } finally {
        // Success or failure, the private key does not stay in memory.
        lock();
    }
}

export default withVaultKey;
