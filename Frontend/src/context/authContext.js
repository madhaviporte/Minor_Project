import { createContext, useContext } from "react";

/**
 * The logged-in user, shared by every page.
 * The value is provided by AuthProvider.
 */
export const AuthContext = createContext(null);

export function useAuth() {
    const context = useContext(AuthContext);

    if (!context) {
        throw new Error("useAuth must be used inside an AuthProvider.");
    }

    return context;
}
