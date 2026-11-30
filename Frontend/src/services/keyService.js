import { postJson, requestJson } from "./api";

/**
 * Key pair calls (Phase 2A).
 *
 * The browser sends the public key and the already-encrypted private key.
 * Neither the vault password nor the decrypted private key is ever part of a
 * request, which is why none of these functions accepts one.
 */

/** Returns the key metadata, or null when the account has no key pair yet. */
export async function getKeyStatus() {
    const body = await requestJson("/api/keys/me");
    return body.keys;
}

/** Store a new key pair. The server refuses a second one with 409. */
export async function saveKeyPair({ publicKey, encryptedPrivateKey }) {
    const body = await postJson("/api/keys", { publicKey, encryptedPrivateKey });
    return body.keys;
}

/** Download the encrypted private key blob so the browser can unlock it. */
export async function getEncryptedPrivateKey() {
    const body = await requestJson("/api/keys/me/private-key");
    return body.encryptedPrivateKey;
}
