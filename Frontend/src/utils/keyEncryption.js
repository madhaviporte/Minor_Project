/**
 * Key pair encryption for Secure File Storage (Phase 2A).
 *
 * Everything here runs in the browser with the Web Crypto API. The vault
 * password is typed by the user, used locally, and never sent anywhere.
 *
 * What happens when the user creates their keys:
 *
 *   1. generateKeyPair()  - a new RSA-OAEP 2048-bit key pair is created here.
 *   2. exportPublicKey()  - the public key becomes base64 DER, which is the only
 *                           part uploaded to the server.
 *   3. encryptPrivateKey()- the private key is exported once and locked with a
 *                           key derived from the vault password.
 *
 * The result of step 3 is the SFSK1 blob that the server stores:
 *
 *   "SFSK1" (5 bytes) | version (1 byte) | PBKDF2 iterations (4 bytes, big-endian)
 *   | salt (16 bytes) | iv (12 bytes)
 *   | AES-256-GCM(PKCS#8 private key) + 16 byte authentication tag
 *
 * The first 10 header bytes are passed to AES-GCM as `additionalData`, so the
 * version and iteration count are authenticated too: changing them makes
 * decryption fail instead of producing a wrong key.
 *
 * The private key is exported once (at creation) and imported as a
 * non-extractable key when it is unlocked again, so a script on the page
 * cannot copy it out after unlocking.
 */

const RSA_MODULUS_LENGTH = 2048;
const PBKDF2_ITERATIONS = 310000;
const MIN_VAULT_PASSWORD_LENGTH = 8;

const SALT_LENGTH = 16;
const IV_LENGTH = 12;
const GCM_TAG_LENGTH = 16;
const GCM_TAG_LENGTH_BITS = 128;

const VAULT_MAGIC = "SFSK1";
const VAULT_VERSION = 1;
const HEADER_LENGTH = 10; // "SFSK1" + version + iterations
const MIN_BLOB_LENGTH = HEADER_LENGTH + SALT_LENGTH + IV_LENGTH + GCM_TAG_LENGTH;

// Same range the server accepts, so both sides reject the same values.
const MIN_ITERATIONS = 100000;
const MAX_ITERATIONS = 1000000;

const RSA_ALGORITHM = { name: "RSA-OAEP", hash: "SHA-256" };
const AES_ALGORITHM = { name: "AES-GCM", length: 256 };

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

/* ---------- small byte helpers (the browser has no Buffer) ---------- */

function bytesToBase64(bytes) {
    let binary = "";
    const chunkSize = 0x8000; // keep the argument list of fromCharCode small

    for (let offset = 0; offset < bytes.length; offset += chunkSize) {
        binary += String.fromCharCode(
            ...bytes.subarray(offset, offset + chunkSize)
        );
    }

    return btoa(binary);
}

function base64ToBytes(text) {
    const binary = atob(text);
    const bytes = new Uint8Array(binary.length);

    for (let index = 0; index < binary.length; index += 1) {
        bytes[index] = binary.charCodeAt(index);
    }

    return bytes;
}

function readUint32BE(bytes, offset) {
    // Multiplication for the top byte: a bit shift would overflow 32 bits.
    return (
        bytes[offset] * 0x1000000 +
        (bytes[offset + 1] << 16) +
        (bytes[offset + 2] << 8) +
        bytes[offset + 3]
    );
}

/* ---------- key pair ---------- */

/**
 * Create a new RSA-OAEP 2048-bit key pair.
 * Both keys are extractable at this point because the public key must be
 * exported and the private key must be exported exactly once, to be encrypted.
 */
export async function generateKeyPair() {
    return crypto.subtle.generateKey(
        {
            name: "RSA-OAEP",
            modulusLength: RSA_MODULUS_LENGTH,
            publicExponent: new Uint8Array([1, 0, 1]),
            hash: "SHA-256"
        },
        true,
        ["encrypt", "decrypt"]
    );
}

/** Export the public key as base64 DER (SPKI) - this is what the server stores. */
export async function exportPublicKey(publicKey) {
    const der = await crypto.subtle.exportKey("spki", publicKey);
    return bytesToBase64(new Uint8Array(der));
}

/* ---------- vault password -> encryption key ---------- */

/**
 * Turn the vault password into a non-extractable AES-256-GCM key.
 * PBKDF2-SHA256 with 310,000 iterations is deliberately slow, which makes
 * guessing the vault password from a stolen blob expensive.
 */
async function deriveVaultKey(password, salt, iterations) {
    const passwordKey = await crypto.subtle.importKey(
        "raw",
        textEncoder.encode(password),
        "PBKDF2",
        false,
        ["deriveKey"]
    );

    return crypto.subtle.deriveKey(
        {
            name: "PBKDF2",
            salt,
            iterations,
            hash: "SHA-256"
        },
        passwordKey,
        AES_ALGORITHM,
        false,
        ["encrypt", "decrypt"]
    );
}

function buildVaultHeader() {
    const header = new Uint8Array(HEADER_LENGTH);

    header.set(textEncoder.encode(VAULT_MAGIC), 0);
    header[5] = VAULT_VERSION;
    new DataView(header.buffer).setUint32(6, PBKDF2_ITERATIONS, false);

    return header;
}

/* ---------- private key -> SFSK1 blob ---------- */

/**
 * Encrypt the private key with the vault password and return the base64 blob.
 * This is the only time the private key exists in the clear, and it is
 * discarded as soon as the function returns.
 */
export async function encryptPrivateKey(privateKey, vaultPassword) {
    if (
        typeof vaultPassword !== "string" ||
        vaultPassword.length < MIN_VAULT_PASSWORD_LENGTH
    ) {
        throw new Error(
            `Choose a vault password with at least ${MIN_VAULT_PASSWORD_LENGTH} characters.`
        );
    }

    const pkcs8 = new Uint8Array(
        await crypto.subtle.exportKey("pkcs8", privateKey)
    );

    const salt = crypto.getRandomValues(new Uint8Array(SALT_LENGTH));
    const iv = crypto.getRandomValues(new Uint8Array(IV_LENGTH));
    const header = buildVaultHeader();

    const key = await deriveVaultKey(vaultPassword, salt, PBKDF2_ITERATIONS);

    const ciphertext = await crypto.subtle.encrypt(
        {
            name: "AES-GCM",
            iv,
            additionalData: header,
            tagLength: GCM_TAG_LENGTH_BITS
        },
        key,
        pkcs8
    );

    const blob = new Uint8Array(
        header.length + SALT_LENGTH + IV_LENGTH + ciphertext.byteLength
    );

    let offset = 0;
    blob.set(header, offset);
    offset += header.length;
    blob.set(salt, offset);
    offset += salt.length;
    blob.set(iv, offset);
    offset += iv.length;
    blob.set(new Uint8Array(ciphertext), offset);

    return bytesToBase64(blob);
}

/* ---------- SFSK1 blob -> private key ---------- */

/**
 * Decrypt the stored blob with the vault password.
 *
 * Returns a non-extractable RSA-OAEP private key usable for decryption only.
 * A wrong password (or a modified blob) fails the AES-GCM tag check, so it
 * produces a clear error instead of a broken key.
 */
export async function decryptPrivateKey(blobBase64, vaultPassword) {
    if (typeof blobBase64 !== "string" || !blobBase64.trim()) {
        throw new Error("There is no encrypted key stored for this account.");
    }

    if (typeof vaultPassword !== "string" || !vaultPassword) {
        throw new Error("Please enter your vault password.");
    }

    let bytes;

    try {
        bytes = base64ToBytes(blobBase64.trim());
    } catch {
        throw new Error("The stored key blob is not valid base64.");
    }

    if (bytes.length < MIN_BLOB_LENGTH) {
        throw new Error("The stored key blob is too short to be valid.");
    }

    if (textDecoder.decode(bytes.subarray(0, 5)) !== VAULT_MAGIC) {
        throw new Error(`The stored key blob is not an ${VAULT_MAGIC} blob.`);
    }

    const version = bytes[5];

    if (version !== VAULT_VERSION) {
        throw new Error(`Unsupported key blob version (${version}).`);
    }

    const iterations = readUint32BE(bytes, 6);

    if (iterations < MIN_ITERATIONS || iterations > MAX_ITERATIONS) {
        throw new Error("The stored key blob has an invalid iteration count.");
    }

    const header = bytes.slice(0, HEADER_LENGTH);
    const salt = bytes.slice(HEADER_LENGTH, HEADER_LENGTH + SALT_LENGTH);
    const iv = bytes.slice(
        HEADER_LENGTH + SALT_LENGTH,
        HEADER_LENGTH + SALT_LENGTH + IV_LENGTH
    );
    const ciphertext = bytes.slice(HEADER_LENGTH + SALT_LENGTH + IV_LENGTH);

    const key = await deriveVaultKey(vaultPassword, salt, iterations);

    let pkcs8;

    try {
        pkcs8 = await crypto.subtle.decrypt(
            {
                name: "AES-GCM",
                iv,
                additionalData: header,
                tagLength: GCM_TAG_LENGTH_BITS
            },
            key,
            ciphertext
        );
    } catch {
        throw new Error(
            "Wrong vault password, or the stored key has been modified."
        );
    }

    // extractable = false: once unlocked, the key can decrypt but cannot be
    // copied out again by any script running on the page.
    return crypto.subtle.importKey("pkcs8", pkcs8, RSA_ALGORITHM, false, [
        "decrypt"
    ]);
}

export {
    RSA_MODULUS_LENGTH,
    PBKDF2_ITERATIONS,
    MIN_VAULT_PASSWORD_LENGTH,
    VAULT_MAGIC,
    VAULT_VERSION,
    HEADER_LENGTH,
    SALT_LENGTH,
    IV_LENGTH,
    GCM_TAG_LENGTH
};
