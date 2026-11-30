import { requestJson } from "./api";

/**
 * Fetch the newest activity rows of the logged-in user.
 * Returns { activities } where each row is { id, type, fileName, createdAt }.
 * The server decides which rows belong to the user - no user id is sent.
 */
export async function getActivities(limit = 5) {
    return requestJson(`/api/activities?limit=${encodeURIComponent(limit)}`);
}
