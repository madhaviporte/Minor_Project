import { useCallback, useEffect, useMemo, useState } from "react";

import { useAuth } from "./authContext";
import { KeyContext } from "./keyContext";
import {
    getEncryptedPrivateKey,
    getKeyStatus,
    saveKeyPair
} from "../services/keyService";
import {
    decryptPrivateKey,
    encryptPrivateKey,
    exportPublicKey,
    generateKeyPair
} from "../utils/keyEncryption";

// No user, no key pair, no private key in memory.
const EMPTY_VAULT = { userId: null, metadata: null, privateKey: null };

/**
 * Keeps the account key pair for the signed-in user.
 *
 * The server stores only the public key and the encrypted private key. This
 * provider holds the decrypted private key in memory after the user unlocks it
 * with their vault password, and throws it away when:
 *
 *   - the user presses "Lock",
 *   - the user logs out,
 *   - a different account signs in,
 *   - the session expires (AuthProvider clears the user on a 401).
 *
 * The stored values are tagged with the user id they belong to. When the
 * signed-in user changes, the tag no longer matches, so the previous account's
 * key is hidden on that very render (before any network call) and the effect
 * then drops it from memory entirely.
 *
 * Nothing is ever written to localStorage or sessionStorage, so a reload starts
 * locked again.
 */
export function KeyProvider({ children }) {
    const { user } = useAuth();
    const [vault, setVault] = useState(EMPTY_VAULT);

    const userId = user ? user.id : null;

    // Only show values that belong to the account that is signed in right now.
    const belongsToCurrentUser = vault.userId !== null && vault.userId === userId;
    const metadata = belongsToCurrentUser ? vault.metadata : null;
    const privateKey = belongsToCurrentUser ? vault.privateKey : null;

    // We have a user but no answer for them yet.
    const checking = Boolean(userId) && vault.userId !== userId;

    // This one effect covers login, logout and account switching. Every state
    // update happens after an await, never synchronously inside the effect.
    useEffect(() => {
        let active = true;

        async function load() {
            await Promise.resolve();

            if (!active) return;

            if (!userId) {
                // Logged out: forget the previous account's private key.
                setVault(EMPTY_VAULT);
                return;
            }

            try {
                const keys = await getKeyStatus();

                if (active) {
                    setVault({ userId, metadata: keys, privateKey: null });
                }
            } catch {
                // A failed status check leaves the card in its "no keys" state.
                // The server still enforces everything.
                if (active) {
                    setVault({ userId, metadata: null, privateKey: null });
                }
            }
        }

        load();

        return () => {
            active = false;
        };
    }, [userId]);

    /**
     * Create a key pair. The private key is encrypted with the vault password
     * here in the browser; only the public key and the blob are uploaded.
     * The new key stays unlocked for this session.
     */
    const createKeys = useCallback(
        async (vaultPassword) => {
            const pair = await generateKeyPair();
            const publicKey = await exportPublicKey(pair.publicKey);
            const encryptedPrivateKey = await encryptPrivateKey(
                pair.privateKey,
                vaultPassword
            );

            const saved = await saveKeyPair({ publicKey, encryptedPrivateKey });

            setVault({ userId, metadata: saved, privateKey: pair.privateKey });

            return saved;
        },
        [userId]
    );

    /** Download the blob and unlock it with the vault password, in the browser. */
    const unlock = useCallback(
        async (vaultPassword) => {
            const blob = await getEncryptedPrivateKey();
            const unlocked = await decryptPrivateKey(blob, vaultPassword);

            setVault({ userId, metadata, privateKey: unlocked });

            return unlocked;
        },
        [userId, metadata]
    );

    /** Forget the private key. The encrypted copy on the server is untouched. */
    const lock = useCallback(() => {
        setVault((current) => ({ ...current, privateKey: null }));
    }, []);

    const status = checking
        ? "checking"
        : !metadata
          ? "none"
          : privateKey
            ? "unlocked"
            : "locked";

    const value = useMemo(
        () => ({
            status,
            metadata,
            privateKey,
            createKeys,
            unlock,
            lock
        }),
        [status, metadata, privateKey, createKeys, unlock, lock]
    );

    return <KeyContext.Provider value={value}>{children}</KeyContext.Provider>;
}

export default KeyProvider;
