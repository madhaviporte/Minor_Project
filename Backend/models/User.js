const bcrypt = require("bcrypt");
const mongoose = require("mongoose");

const config = require("../config/env");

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
            required: [true, "Password is required."],
            select: false
        }
    },
    {
        timestamps: true,
        toJSON: {
            transform(doc, ret) {
                delete ret.password;
                delete ret.__v;
                return ret;
            }
        }
    }
);

// Hash the password whenever it is set (registration, or a future password change).
userSchema.pre("save", async function hashPassword() {
    if (!this.isModified("password")) {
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
