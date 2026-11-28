import { postJson, requestJson } from "./api";

/**
 * Authentication calls.
 *
 * The session lives in an HttpOnly cookie set by the server, so none of these
 * functions handle a token: the browser attaches it automatically.
 */

export async function registerUser({ name, email, password }) {
    const body = await postJson("/api/auth/register", { name, email, password });
    return body.user;
}

export async function loginUser({ email, password }) {
    const body = await postJson("/api/auth/login", { email, password });
    return body.user;
}

export async function logoutUser() {
    await postJson("/api/auth/logout", {});
}

/** Returns the logged-in user, or throws a 401 error when there is no session. */
export async function getCurrentUser() {
    const body = await requestJson("/api/auth/me");
    return body.user;
}
