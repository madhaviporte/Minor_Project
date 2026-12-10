/**
 * Which container the upload form writes (Phase 6 fix).
 *
 * SFS2 only needs the account's PUBLIC key: the browser makes a fresh AES-256
 * key, encrypts the file, and wraps that key with RSA-OAEP. The private key is
 * not used at all, so a locked vault does not stop a hybrid upload.
 *
 * The old rule asked for an unlocked vault, so a normal login (vault locked)
 * quietly wrote password based SFS1 files. Those files have a stored hash, so
 * the Share button looked ready, and the share dialog refused them later with
 * "Only files encrypted with the hybrid format (SFS2) can be shared."
 *
 * This helper is pure on purpose: the React card stays thin and the decision
 * can be tested without a browser.
 */

/**
 * Is a public key stored for this account and loaded?
 *
 * `keyStatus` is the KeyProvider status: "checking", "none", "locked" or
 * "unlocked". While it is "checking" the metadata is not known yet, so the form
 * must not claim hybrid encryption.
 */
export function hybridUploadAvailable({ keyStatus, metadata }) {
    if (keyStatus === "checking" || keyStatus === "none") {
        return false;
    }

    return Boolean(metadata && metadata.publicKey);
}

/**
 * True when "Encrypt & upload" must write SFS2.
 *
 * The portable copy ("Encrypt & download copy") stays SFS1 by design: it must
 * open with a password on any device, with no key pair.
 */
export function shouldUploadHybrid({ keyStatus, metadata, portableMode = false }) {
    return !portableMode && hybridUploadAvailable({ keyStatus, metadata });
}
