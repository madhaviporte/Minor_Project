import { useCallback, useEffect, useMemo, useState } from "react";

import {
    getCurrentUser,
    googleLogin,
    loginUser,
    logoutUser,
    registerUser
} from "../services/authService";
import { AuthContext } from "./authContext";

/**
 * Loads and keeps the current session.
 *
 * On first load the app asks the API who is signed in. The answer comes from
 * the HttpOnly session cookie, so it survives a reload and cannot be read or
 * changed from JavaScript.
 */
export function AuthProvider({ children }) {
    const [user, setUser] = useState(null);
    const [loading, setLoading] = useState(true);

    useEffect(() => {
        let active = true;

        getCurrentUser()
            .then((currentUser) => {
                if (active) setUser(currentUser);
            })
            .catch(() => {
                // 401 simply means "not logged in".
                if (active) setUser(null);
            })
            .finally(() => {
                if (active) setLoading(false);
            });

        return () => {
            active = false;
        };
    }, []);

    // The API client fires this when a request comes back 401 (session ended).
    useEffect(() => {
        function handleUnauthorized() {
            setUser(null);
        }

        window.addEventListener("sfs:unauthorized", handleUnauthorized);

        return () => {
            window.removeEventListener("sfs:unauthorized", handleUnauthorized);
        };
    }, []);

    const login = useCallback(async ({ email, password }) => {
        const loggedInUser = await loginUser({ email, password });
        setUser(loggedInUser);
        return loggedInUser;
    }, []);

    const loginWithGoogle = useCallback(async (credential) => {
        const loggedInUser = await googleLogin(credential);
        setUser(loggedInUser);
        return loggedInUser;
    }, []);

    const register = useCallback(async ({ name, email, password }) => {
        const newUser = await registerUser({ name, email, password });
        setUser(newUser);
        return newUser;
    }, []);

    const logout = useCallback(async () => {
        try {
            await logoutUser();
        } finally {
            setUser(null);
        }
    }, []);

    const value = useMemo(
        () => ({ user, loading, login, loginWithGoogle, register, logout }),
        [user, loading, login, loginWithGoogle, register, logout]
    );

    return <AuthContext.Provider value={value}>{children}</AuthContext.Provider>;
}

export default AuthProvider;
