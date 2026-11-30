import { createContext, useContext } from "react";

/**
 * The account key pair, shared by every page.
 * The value is provided by KeyProvider.
 *
 * `status` is one of:
 *   "checking" - asking the API whether a key pair exists
 *   "none"     - no key pair yet
 *   "locked"   - a key pair exists, but the private key is not in memory
 *   "unlocked" - the private key is in memory (until lock/logout)
 */
export const KeyContext = createContext(null);

export function useKeys() {
    const context = useContext(KeyContext);

    if (!context) {
        throw new Error("useKeys must be used inside a KeyProvider.");
    }

    return context;
}
