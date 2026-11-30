const User = require("../models/User");
const {
    validatePublicKey,
    validatePrivateKeyBlob,
    describePublicKey
} = require("../utils/keyValidation");

/**
 * The account key pair (Phase 2A).
 *
 * Only three things happen here:
 *   - report whether the account has a key pair,
 *   - store the public key plus the already-encrypted private key,
 *   - hand the encrypted private key back so the browser can unlock it.
 *
 * The vault password and the decrypted private key never reach this server,
 * and nothing in this file ever decrypts the blob.
 */

/** Shape returned to the browser. It never contains the private key. */
function toPublicKeyJSON(user) {
    const { fingerprint, modulusBits } = describePublicKey(user.publicKey);

    return {
        algorithm: "RSA-OAEP",
        hash: "SHA-256",
        modulusBits,
        fingerprint,
        publicKey: user.publicKey,
        keyCreatedAt: user.keyCreatedAt
    };
}

/**
 * GET /api/keys/me
 *
 * { keys: null }               - no key pair yet
 * { keys: { fingerprint, ... } } - a key pair exists (still locked until the
 *                                  browser unlocks it with the vault password)
 */
async function getKeyStatus(req, res) {
    if (!req.user.publicKey) {
        return res.status(200).json({ keys: null });
    }

    return res.status(200).json({ keys: toPublicKeyJSON(req.user) });
}

/**
 * POST /api/keys
 *
 * Body: { publicKey, encryptedPrivateKey }
 *
 * A second key pair is refused with 409. The private key exists only inside
 * that blob, so overwriting it would lock the user out of every file wrapped
 * with the old key, with no way back.
 */
async function saveKeyPair(req, res, next) {
    try {
        const publicKeyResult = validatePublicKey(req.body && req.body.publicKey);

        if (!publicKeyResult.ok) {
            return res.status(400).json({ message: publicKeyResult.message });
        }

        const blobResult = validatePrivateKeyBlob(
            req.body && req.body.encryptedPrivateKey
        );

        if (!blobResult.ok) {
            return res.status(400).json({ message: blobResult.message });
        }

        if (req.user.publicKey) {
            return res.status(409).json({
                message:
                    "This account already has an encryption key pair. It cannot be replaced."
            });
        }

        // The filter `publicKey: null` makes the write atomic: if two requests
        // race, only one of them can store a key.
        const updated = await User.findOneAndUpdate(
            { _id: req.userId, publicKey: null },
            {
                $set: {
                    publicKey: publicKeyResult.values.publicKey,
                    encryptedPrivateKey: blobResult.values.encryptedPrivateKey,
                    keyCreatedAt: new Date()
                }
            },
            { returnDocument: "after" }
        );

        if (!updated) {
            return res.status(409).json({
                message:
                    "This account already has an encryption key pair. It cannot be replaced."
            });
        }

        return res.status(201).json({
            message: "Key pair saved. Keep your vault password safe.",
            keys: toPublicKeyJSON(updated)
        });
    } catch (error) {
        return next(error);
    }
}

/**
 * GET /api/keys/me/private-key
 *
 * Returns the encrypted blob only. The browser decrypts it with the vault
 * password that the user types, and a wrong password simply fails there.
 * `no-store` stops the blob being cached on disk or by a proxy.
 */
async function getEncryptedPrivateKey(req, res, next) {
    try {
        const user = await User.findById(req.userId).select("+encryptedPrivateKey");

        if (!user || !user.encryptedPrivateKey) {
            return res.status(404).json({
                message: "No key pair has been created for this account yet."
            });
        }

        res.set("Cache-Control", "no-store");

        return res.status(200).json({
            encryptedPrivateKey: user.encryptedPrivateKey
        });
    } catch (error) {
        return next(error);
    }
}

module.exports = { getKeyStatus, saveKeyPair, getEncryptedPrivateKey };
