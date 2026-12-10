const User = require("../models/User");
const { describePublicKey } = require("../utils/keyValidation");
const { validateLookupEmail } = require("../utils/shareValidation");

/**
 * Find the recipient of a share (Phase 6).
 *
 * The sender types an email address; this returns that account's PUBLIC key so
 * the browser can wrap the file's AES key for it. Only three fields ever leave
 * the server: the id, the display name and the public key material. The
 * password and the encrypted private key are `select: false` on the model and
 * are never requested here.
 */

// One message for "no such account" and for "account without a key pair".
// Distinguishing them would tell an attacker which addresses are registered.
const NOT_FOUND_MESSAGE =
    "No account with an encryption key matches that email address.";

/**
 * GET /api/users/lookup?email=<exact address>
 *
 * 200 { user: { id, name, email, publicKey, fingerprint, modulusBits } }
 * 400 { message }  the email is not a valid address
 * 404 { message }  unknown account OR an account with no key pair
 *
 * Matching is exact (case-insensitive) only: there is no search or prefix
 * mode, so this endpoint cannot list accounts.
 */
async function lookupRecipient(req, res, next) {
    try {
        const emailResult = validateLookupEmail(req.query && req.query.email);

        if (!emailResult.ok) {
            return res.status(400).json({ message: emailResult.message });
        }

        // The email column is unique and indexed, so this is a single quick
        // lookup. `publicKey` is checked in code (rather than with $ne) because
        // the project enables Mongoose's sanitizeFilter, which rewrites query
        // operators. "No account" and "no key pair" both fall through to the
        // same 404 below.
        const user = await User.findOne({ email: emailResult.values.email });

        if (!user || !user.publicKey) {
            return res.status(404).json({ message: NOT_FOUND_MESSAGE });
        }

        const { fingerprint, modulusBits } = describePublicKey(user.publicKey);

        // A lookup result is per-request data; it must not be cached on disk.
        res.set("Cache-Control", "no-store");

        return res.status(200).json({
            user: {
                id: user._id.toString(),
                name: user.name,
                email: user.email,
                publicKey: user.publicKey,
                fingerprint,
                modulusBits
            }
        });
    } catch (error) {
        return next(error);
    }
}

module.exports = { lookupRecipient, NOT_FOUND_MESSAGE };
