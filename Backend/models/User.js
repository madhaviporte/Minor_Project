const bcrypt = require("bcrypt");
const mongoose = require("mongoose");

const config = require("../config/env");

/**
 * A password is required for a normal account, but not for an account created
 * with Google Sign-In. Written as a normal function (not an arrow function)
 * because Mongoose calls it with `this` set to the document.
 */
function passwordIsRequired() {
    return !this.googleId;
}

/**
 * One registered user.
 *
 * The password is stored only as a bcrypt hash. `select: false` keeps it out
 * of every query unless it is explicitly requested, and toJSON removes it from
 * any accidental JSON response.
 */
const userSchema = new mongoose.Schema(
    {
        name: {
            type: String,
            required: [true, "Name is required."],
            trim: true,
            minlength: 2,
            maxlength: 60
        },

        email: {
            type: String,
            required: [true, "Email is required."],
            trim: true,
            lowercase: true,
            maxlength: 254,
            unique: true,
            match: [/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/, "Email is not valid."]
        },

        password: {
            type: String,
            required: [passwordIsRequired, "Password is required."],
            select: false
        },

        // ---- Google Sign-In (Phase 4) ----
        // Google's stable user id (`sub` claim). Only Google accounts have it.
        // The index is unique so one Google account cannot map to two users,
        // and sparse so the many password-only accounts (which have no value
        // here) do not collide with each other. There is deliberately no
        // `default` - a default of null would fill the field and break the
        // sparse index.
        googleId: {
            type: String,
            trim: true,
            index: { unique: true, sparse: true }
        },

        // ---- key pair (Phase 2A) ----
        // Public key as base64 DER (SPKI). Safe to store and to show.
        publicKey: {
            type: String,
            default: null
        },

        // The private key, encrypted in the browser with the user's vault
        // password. The server never has that password, so this value is
        // useless to anyone reading the database. `select: false` keeps it out
        // of normal queries; only the explicit private-key endpoint reads it.
        encryptedPrivateKey: {
            type: String,
            default: null,
            select: false
        },

        keyCreatedAt: {
            type: Date,
            default: null
        }
    },
    {
        timestamps: true,
        toJSON: {
            transform(doc, ret) {
                delete ret.password;
                // Never let the encrypted private key leave the server by
                // accident (for example through a future JSON response).
                delete ret.encryptedPrivateKey;
                delete ret.__v;
                return ret;
            }
        }
    }
);

// Hash the password whenever it is set (registration, or a future password change).
userSchema.pre("save", async function hashPassword() {
    // A Google account has no password, so there is nothing to hash.
    if (!this.isModified("password") || !this.password) {
        return;
    }

    this.password = await bcrypt.hash(this.password, config.bcryptRounds);
});

/** Compare a plain password with the stored hash. */
userSchema.methods.verifyPassword = function verifyPassword(plainPassword) {
    return bcrypt.compare(plainPassword, this.password);
};

/** The only user fields that may ever leave the server. */
userSchema.methods.toPublicJSON = function toPublicJSON() {
    return {
        id: this._id.toString(),
        name: this.name,
        email: this.email,
        createdAt: this.createdAt
    };
};

module.exports = mongoose.model("User", userSchema);
